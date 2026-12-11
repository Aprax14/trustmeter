//! Evidence that a product with known CVEs runs on an asset.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use futures::{StreamExt, stream};

use super::cpe::{self, Cpe};
use super::distro::evidence::{self, DistroEvidence};
use super::nvd::NvdClient;
use super::product_map::{Mapping, ProductMap};
use super::product_resolver::{self, ResolveReport};
use crate::checks::web::WebProbe;
use crate::context::ScanContext;
use crate::model::vuln::{CveRecord, VulnOrigin};
use crate::model::{Inventory, Outcome};

/// CVEs possibly affecting one asset.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub asset: String,
    pub origin: VulnOrigin,
    /// The product the CVEs were looked up for (nmap, banners). InternetDB
    /// lists CVEs per IP: [`split_internetdb`] attributes them to products
    /// once the CVE records are known; `None` when no product matches.
    pub product: Option<Cpe>,
    /// Products Shodan saw on the IP, used to attribute InternetDB CVEs.
    pub known_products: Vec<Cpe>,
    pub cve_ids: Vec<String>,
    /// The banner shows a Debian/Ubuntu package (nmap, HTTP banners).
    pub distro: Option<DistroEvidence>,
}

pub async fn collect(
    ctx: &ScanContext,
    nvd: &NvdClient<'_>,
    inv: &Inventory,
    web: &[WebProbe],
    products: &mut ProductMap,
) -> (Vec<Candidate>, ResolveReport) {
    let mut out = Vec::new();

    // 1. Shodan InternetDB CVEs (passive).
    for rec in inv.ips.values() {
        let Some(intel) = &rec.intel else { continue };
        if intel.vulns.is_empty() {
            continue;
        }
        out.push(Candidate {
            asset: rec.label(),
            origin: VulnOrigin::InternetDb,
            product: None,
            known_products: intel.cpes.iter().filter_map(|c| Cpe::parse(c)).collect(),
            cve_ids: intel.vulns.clone(),
            distro: None,
        });
    }

    // 2. Versioned products from nmap and HTTP banners → NVD CPE match.
    let mut lookups: Vec<(String, VulnOrigin, Cpe, Option<DistroEvidence>)> = Vec::new();
    for rec in inv.ips.values() {
        for svc in &rec.services {
            for c in svc.cpes.iter().filter_map(|c| Cpe::parse(c)) {
                if c.part != "a" {
                    continue;
                }
                let Some(version) = c.version.clone() else {
                    continue;
                };
                let ev = evidence::detect(
                    &version,
                    svc.version.as_deref().unwrap_or(&version),
                    svc.extrainfo.as_deref().unwrap_or_default(),
                );
                lookups.push((rec.label(), VulnOrigin::Nmap, upstream_cpe(c, &ev), ev));
            }
        }
    }
    // (host, whole header value, product found in it)
    let banners: Vec<(String, String, cpe::BannerProduct)> = web
        .iter()
        .flat_map(|probe| {
            [probe.https.as_ref(), probe.http.as_ref()]
                .into_iter()
                .flatten()
                .flat_map(|r| {
                    ["server", "x-powered-by"]
                        .into_iter()
                        .filter_map(|h| r.header(h))
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .flat_map(|value| {
                    cpe::banner_products(value)
                        .into_iter()
                        .map(|found| (probe.host.clone(), value.to_string(), found))
                })
                .collect::<Vec<_>>()
        })
        .collect();
    // Names never seen before: map them through the NVD dictionary first.
    let seen: BTreeMap<String, String> = banners
        .iter()
        .map(|(_, _, b)| (b.name.clone(), b.version.clone()))
        .collect();
    let name_report = product_resolver::resolve_new(nvd, products, &seen).await;
    for (host, header, found) in banners {
        if let Mapping::Product { vendor, product } = products.lookup(&found.name) {
            let c = Cpe::new(&vendor, &product, &found.version);
            let ev = evidence::detect(&found.version, &found.token, &header);
            lookups.push((host, VulnOrigin::HttpBanner, c, ev));
        }
    }
    lookups.sort();
    lookups.dedup();

    let unique: BTreeSet<Cpe> = lookups.iter().map(|(_, _, c, _)| c.clone()).collect();
    let total = unique.len();
    let results: Vec<(Cpe, anyhow::Result<Vec<String>>)> = stream::iter(unique)
        .map(|c| async move {
            let ids = lookup_cpe(nvd, &c).await;
            (c, ids)
        })
        .buffer_unordered(4)
        .collect()
        .await;
    let mut resolved: BTreeMap<Cpe, Vec<String>> = BTreeMap::new();
    for (c, ids) in results {
        match ids {
            Ok(ids) => {
                resolved.insert(c, ids);
            }
            Err(e) => tracing::warn!("NVD lookup for {c} failed: {e}"),
        }
    }
    for (asset, origin, c, distro) in lookups {
        if let Some(ids) = resolved.get(&c).filter(|ids| !ids.is_empty()) {
            out.push(Candidate {
                asset,
                origin,
                cve_ids: ids.clone(),
                product: Some(c),
                known_products: Vec::new(),
                distro,
            });
        }
    }

    if total > 0 {
        let failed = total - resolved.len();
        ctx.coverage.record(
            "Product version → CVE match (NVD)",
            if failed == 0 {
                Outcome::Ok
            } else {
                Outcome::Partial
            },
            format!("{total} product versions looked up ({failed} failed)"),
        );
    }
    (out, name_report)
}

/// Split each InternetDB candidate (CVEs per IP) into one per product the
/// CVEs name among those Shodan saw on the IP, so they are grouped and
/// checked against distribution data like nmap's and the banners' products.
pub fn split_internetdb(
    candidates: Vec<Candidate>,
    records: &HashMap<String, CveRecord>,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    for cand in candidates {
        if cand.origin != VulnOrigin::InternetDb || cand.product.is_some() {
            out.push(cand);
            continue;
        }
        let mut by_product: BTreeMap<Option<Cpe>, Vec<String>> = BTreeMap::new();
        for id in &cand.cve_ids {
            let product = records
                .get(id)
                .and_then(|r| attribute(&r.products, &cand.known_products))
                .cloned();
            by_product.entry(product).or_default().push(id.clone());
        }
        for (product, cve_ids) in by_product {
            out.push(Candidate {
                asset: cand.asset.clone(),
                origin: cand.origin,
                product,
                known_products: cand.known_products.clone(),
                cve_ids,
                distro: None,
            });
        }
    }
    out
}

/// One package seen several times on an IP (nmap on two ports, Shodan)
/// often shows its distribution in only one banner: `Apache/2.4.52
/// (Ubuntu)` on 443, `Apache/2.4.52` on 80. Every sighting of the same
/// product and version on the same asset takes the best evidence found
/// (with the package revision if any banner shows it), else the
/// distribution of Shodan's OS CPE for the IP.
pub fn share_distro_evidence(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    let mut best: HashMap<(String, Cpe), DistroEvidence> = HashMap::new();
    let mut os: HashMap<String, Vec<Cpe>> = HashMap::new();
    for c in &candidates {
        if c.origin == VulnOrigin::InternetDb {
            os.entry(c.asset.clone())
                .or_default()
                .extend(c.known_products.iter().filter(|k| k.part == "o").cloned());
        }
        let (Some(p), Some(ev)) = (&c.product, &c.distro) else {
            continue;
        };
        let slot = best
            .entry((c.asset.clone(), p.clone()))
            .or_insert_with(|| ev.clone());
        if slot.revision.is_none() && ev.revision.is_some() {
            *slot = ev.clone();
        }
    }
    for c in &mut candidates {
        let Some(p) = c.product.as_ref().filter(|p| p.part == "a") else {
            continue;
        };
        let Some(upstream) = p.version.as_deref() else {
            continue;
        };
        if let Some(b) = best.get(&(c.asset.clone(), p.clone())) {
            let better = match &c.distro {
                None => true,
                Some(own) => {
                    own.revision.is_none() && b.revision.is_some() && own.distro == b.distro
                }
            };
            if better {
                c.distro = Some(b.clone());
            }
        } else if c.distro.is_none() {
            c.distro = os
                .get(&c.asset)
                .into_iter()
                .flatten()
                .find_map(|o| evidence::from_os_cpe(o, upstream));
        }
    }
    candidates
}

/// Pick the detected product (with version) that the CVE lists as affected.
fn attribute<'a>(affected: &BTreeSet<String>, known: &'a [Cpe]) -> Option<&'a Cpe> {
    let matching: Vec<&Cpe> = known
        .iter()
        .filter(|k| affected.contains(&k.vendor_product()))
        .collect();
    matching
        .iter()
        .find(|k| k.version.is_some())
        .or(matching.first())
        .copied()
}

/// nmap writes some package versions whole into the CPE
/// ("mysql:8.0.39-0ubuntu0.22.04.1"): NVD knows only the upstream part.
fn upstream_cpe(mut c: Cpe, ev: &Option<DistroEvidence>) -> Cpe {
    if let Some(ev) = ev
        && c.version.as_deref() != Some(ev.upstream.as_str())
    {
        c.version = Some(ev.upstream.clone());
    }
    c
}

async fn lookup_cpe(nvd: &NvdClient<'_>, c: &Cpe) -> anyhow::Result<Vec<String>> {
    let records = nvd.cves_for_cpe(c).await?;
    Ok(records.into_iter().map(|r| r.id).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str, product: &str) -> (String, CveRecord) {
        let rec = CveRecord {
            id: id.into(),
            description: String::new(),
            cvss: None,
            published: None,
            products: [product.to_string()].into(),
            kev: None,
            epss: None,
        };
        (id.to_string(), rec)
    }

    #[test]
    fn internetdb_cves_take_product_and_distribution() {
        let ssh = Cpe::parse("cpe:/a:openbsd:openssh:8.9p1").unwrap();
        let shodan = Candidate {
            asset: "203.0.113.1".into(),
            origin: VulnOrigin::InternetDb,
            product: None,
            known_products: [
                "cpe:/a:openbsd:openssh:8.9p1",
                "cpe:/a:php:php:8.1.2",
                "cpe:/o:canonical:ubuntu_linux",
            ]
            .iter()
            .filter_map(|c| Cpe::parse(c))
            .collect(),
            cve_ids: vec!["CVE-SSH".into(), "CVE-PHP".into(), "CVE-X".into()],
            distro: None,
        };
        let nmap = Candidate {
            asset: "203.0.113.1".into(),
            origin: VulnOrigin::Nmap,
            product: Some(ssh.clone()),
            known_products: Vec::new(),
            cve_ids: vec!["CVE-SSH".into()],
            distro: evidence::detect("8.9p1", "8.9p1 Ubuntu 3ubuntu0.10", ""),
        };
        let records: HashMap<String, CveRecord> = [
            record("CVE-SSH", "openbsd:openssh"),
            record("CVE-PHP", "php:php"),
            record("CVE-X", "other:thing"),
        ]
        .into();
        let out = share_distro_evidence(split_internetdb(vec![shodan, nmap], &records));
        let find = |id: &str| {
            out.iter()
                .find(|c| c.origin == VulnOrigin::InternetDb && c.cve_ids.contains(&id.to_string()))
                .unwrap()
        };
        // Same product as nmap on the IP: its revision is reused.
        let s = find("CVE-SSH");
        assert_eq!(s.product.as_ref(), Some(&ssh));
        assert_eq!(
            s.distro.as_ref().unwrap().revision.as_deref(),
            Some("3ubuntu0.10")
        );
        // Only Shodan's OS CPE: distribution known, revision not.
        let p = find("CVE-PHP");
        assert_eq!(p.distro.as_ref().unwrap().revision, None);
        assert_eq!(p.distro.as_ref().unwrap().upstream, "8.1.2");
        // No product named by the CVE: left unattributed.
        let x = find("CVE-X");
        assert!(x.product.is_none() && x.distro.is_none());
    }
}
