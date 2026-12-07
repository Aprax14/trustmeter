//! Evidence that a product with known CVEs runs on an asset.

use std::collections::{BTreeMap, BTreeSet};

use futures::{StreamExt, stream};

use super::cpe::{self, Cpe};
use super::nvd::NvdClient;
use super::product_map::{Mapping, ProductMap};
use super::product_resolver::{self, ResolveReport};
use crate::checks::web::WebProbe;
use crate::context::ScanContext;
use crate::model::vuln::VulnOrigin;
use crate::model::{Inventory, Outcome};

/// CVEs possibly affecting one asset.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub asset: String,
    pub origin: VulnOrigin,
    /// The product the CVEs were looked up for (nmap, banners). For
    /// InternetDB the CVE list is per IP, so the product is resolved later.
    pub product: Option<Cpe>,
    /// Products Shodan saw on the IP, used to attribute InternetDB CVEs.
    pub known_products: Vec<Cpe>,
    pub cve_ids: Vec<String>,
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
        });
    }

    // 2. Versioned products from nmap and HTTP banners → NVD CPE match.
    let mut lookups: Vec<(String, VulnOrigin, Cpe)> = Vec::new();
    for rec in inv.ips.values() {
        for svc in &rec.services {
            for c in svc.cpes.iter().filter_map(|c| Cpe::parse(c)) {
                if c.version.is_some() && c.part == "a" {
                    lookups.push((rec.label(), VulnOrigin::Nmap, c));
                }
            }
        }
    }
    let banners: Vec<(String, cpe::BannerProduct)> = web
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
                .flat_map(cpe::banner_products)
                .map(|found| (probe.host.clone(), found))
                .collect::<Vec<_>>()
        })
        .collect();
    // Names never seen before: map them through the NVD dictionary first.
    let seen: BTreeMap<String, String> = banners
        .iter()
        .map(|(_, b)| (b.name.clone(), b.version.clone()))
        .collect();
    let name_report = product_resolver::resolve_new(nvd, products, &seen).await;
    for (host, found) in banners {
        if let Mapping::Product { vendor, product } = products.lookup(&found.name) {
            let c = Cpe::new(&vendor, &product, &found.version);
            lookups.push((host, VulnOrigin::HttpBanner, c));
        }
    }
    lookups.sort();
    lookups.dedup();

    let unique: BTreeSet<Cpe> = lookups.iter().map(|(_, _, c)| c.clone()).collect();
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
    for (asset, origin, c) in lookups {
        if let Some(ids) = resolved.get(&c).filter(|ids| !ids.is_empty()) {
            out.push(Candidate {
                asset,
                origin,
                cve_ids: ids.clone(),
                product: Some(c),
                known_products: Vec::new(),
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

/// Exact version first; fall back to the base version (e.g. OpenSSH 8.9p1 → 8.9).
async fn lookup_cpe(nvd: &NvdClient<'_>, c: &Cpe) -> anyhow::Result<Vec<String>> {
    let mut records = nvd.cves_for_cpe(c).await?;
    if records.is_empty()
        && let Some(base) = c.base_version()
    {
        records = nvd.cves_for_cpe(&base).await?;
    }
    Ok(records.into_iter().map(|r| r.id).collect())
}
