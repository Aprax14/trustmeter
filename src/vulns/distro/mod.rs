//! Linux distribution backports. Debian and Ubuntu keep a release's
//! upstream version (OpenSSH 8.9p1 for all of Ubuntu 22.04) and apply
//! security fixes to it, so upstream CVE lists overstate their exposure.
//!
//! For each product whose banner shows a distribution package:
//! 1. map the product to its source package (`data/distro.json`) and find
//!    the release, from the revision ("+deb12u3", "0ubuntu0.22.04.1") or
//!    from the upstream version the release ships;
//! 2. read the distribution's advisories for that package and release
//!    from OSV.dev;
//! 3. settle each upstream CVE: fixed in the installed package, fix not
//!    installed, no fix, or, when the banner hides the revision, probably
//!    fixed.

mod catalog;
pub mod evidence;
mod osv;
mod verdict;
mod version;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use futures::{StreamExt, stream};
use jiff::Timestamp;
use jiff::civil::Date;

use self::catalog::{Catalog, Release};
use self::evidence::{Distro, DistroEvidence};
use self::verdict::{Installed, ReleaseData};
use self::version::DebVersion;
use super::candidates::Candidate;
use crate::context::ScanContext;
use crate::model::vuln::{CveRecord, DistroContext, DistroVerdict, VulnBucket};
use crate::model::{Confidence, Finding, Outcome, RuleId};

/// Releases queried at the same time when the release must be found.
const CONCURRENCY: usize = 4;

/// What the distribution data says for one candidate.
#[derive(Debug, Clone)]
pub struct DistroAssessment {
    pub context: DistroContext,
    /// Per CVE of the candidate.
    pub verdicts: HashMap<String, DistroVerdict>,
    /// The banner shows the full package revision.
    pub exact: bool,
    /// The single matching release is past its free security support.
    pub end_of_life: Option<(String, Date)>,
}

#[derive(Debug, Clone)]
struct Resolved {
    package: String,
    releases: Vec<ReleaseData>,
    installed: Installed,
}

#[derive(Debug, Clone)]
enum Unresolved {
    /// `data/distro.json` has no source package for the product.
    NoPackage,
    /// The distribution has no data for the package names tried.
    NoData,
    /// Data exists, but no release ships this upstream version.
    NoRelease,
    /// The revision names a release missing from `data/distro.json`.
    UnknownRelease(String),
    Failed(String),
}

/// Key for reusing one resolution across hosts with the same banner.
type MemoKey = (Distro, String, Option<String>, Option<String>, bool, String);

/// One entry per candidate, `None` where no distribution evidence applies.
pub async fn assess(
    ctx: &ScanContext,
    candidates: &[Candidate],
    records: &HashMap<String, CveRecord>,
    at: Timestamp,
) -> Vec<Option<DistroAssessment>> {
    let mut out = vec![None; candidates.len()];
    if candidates.iter().all(|c| c.distro.is_none()) {
        return out;
    }
    let catalog = match Catalog::load() {
        Ok(c) => c,
        Err(e) => {
            ctx.coverage.record(
                "Distribution security data (OSV.dev)",
                Outcome::Failed,
                format!("data/distro.json: {e}"),
            );
            return out;
        }
    };

    let mut memo: HashMap<MemoKey, Result<Resolved, Unresolved>> = HashMap::new();
    let mut checked: BTreeSet<String> = BTreeSet::new();
    let mut skipped: BTreeMap<String, String> = BTreeMap::new();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    for (i, cand) in candidates.iter().enumerate() {
        let (Some(ev), Some(product)) = (&cand.distro, &cand.product) else {
            continue;
        };
        let vp = product.vendor_product();
        let key: MemoKey = (
            ev.distro,
            ev.upstream.clone(),
            ev.revision.clone(),
            ev.release.clone(),
            ev.esm,
            vp.clone(),
        );
        if !memo.contains_key(&key) {
            let r = resolve(ctx, &catalog, ev, &vp, at).await;
            memo.insert(key.clone(), r);
        }
        let what = format!("{product} ({})", ev.distro);
        let resolved = match &memo[&key] {
            Ok(r) => r,
            Err(why) => {
                let reason = match why {
                    Unresolved::NoPackage => {
                        format!("no source package for {vp} in data/distro.json")
                    }
                    Unresolved::NoData => "no distribution data for the package".to_string(),
                    Unresolved::NoRelease => format!(
                        "no supported {} release ships version {}",
                        ev.distro, ev.upstream
                    ),
                    Unresolved::UnknownRelease(r) => format!(
                        "{} {r} is not in data/distro.json (older than the releases checked?)",
                        ev.distro
                    ),
                    Unresolved::Failed(e) => format!("OSV.dev query failed: {e}"),
                };
                skipped.insert(what, reason);
                continue;
            }
        };

        let mut verdicts = HashMap::new();
        for id in &cand.cve_ids {
            let published = records.get(id).and_then(|r| r.published_at());
            let v = resolved
                .releases
                .iter()
                .map(|d| verdict::judge(id, d, &resolved.installed, ev.esm, published, at))
                .max_by_key(|v| v.status.rank())
                .expect("a resolution has at least one release");
            *counts
                .entry(match v.status.bucket() {
                    None => "fixed by backports or not affected",
                    Some(VulnBucket::Open) => "still open",
                    Some(VulnBucket::ProbablyPatched) => "probably fixed or not applicable",
                })
                .or_default() += 1;
            verdicts.insert(id.clone(), v);
        }
        let context = DistroContext {
            distro: ev.distro,
            releases: resolved
                .releases
                .iter()
                .map(|d| d.release.short_label())
                .collect(),
            package: resolved.package.clone(),
            installed: resolved.installed.exact().map(DebVersion::to_string),
            seen: ev.seen.clone(),
        };
        let end_of_life = match resolved.releases.as_slice() {
            [only] if only.release.is_end_of_life(at) && !ev.esm => {
                Some((only.release.label(), only.release.supported_until))
            }
            _ => None,
        };
        checked.insert(format!("{product} → {}", context.label()));
        out[i] = Some(DistroAssessment {
            context,
            verdicts,
            exact: resolved.installed.exact().is_some(),
            end_of_life,
        });
    }

    record_coverage(ctx, &checked, &skipped, &counts);
    out
}

async fn resolve(
    ctx: &ScanContext,
    catalog: &Catalog,
    ev: &DistroEvidence,
    vendor_product: &str,
    at: Timestamp,
) -> Result<Resolved, Unresolved> {
    let names = catalog.package_names(vendor_product, &ev.upstream);
    if names.is_empty() {
        return Err(Unresolved::NoPackage);
    }
    let releases: Vec<Release> = match &ev.release {
        Some(r) => vec![
            catalog
                .release(ev.distro, r)
                .cloned()
                .ok_or_else(|| Unresolved::UnknownRelease(r.clone()))?,
        ],
        None => catalog.releases(ev.distro).cloned().collect(),
    };

    let mut found_data = false;
    for name in names {
        let fetched: Vec<(Release, Result<Vec<osv::Advisory>, String>)> =
            stream::iter(releases.iter().cloned())
                .map(|rel| {
                    let name = name.clone();
                    async move {
                        let r = osv::package_advisories(ctx, &rel.ecosystem(), &name)
                            .await
                            .map_err(|e| e.to_string());
                        (rel, r)
                    }
                })
                .buffer_unordered(CONCURRENCY)
                .collect()
                .await;
        let mut data = Vec::new();
        for (release, r) in fetched {
            let advisories = r.map_err(Unresolved::Failed)?;
            if !advisories.is_empty() {
                data.push(ReleaseData {
                    release,
                    advisories,
                    pro: Vec::new(),
                });
            }
        }
        if data.is_empty() {
            continue;
        }
        found_data = true;
        let mut matched = if ev.release.is_some() {
            data
        } else {
            pick_releases(data, &ev.upstream)
        };
        if matched.is_empty() {
            continue;
        }
        matched.sort_by(|a, b| a.release.version.cmp(&b.release.version));
        for d in &mut matched {
            let needs_pro = ev.esm || d.release.is_end_of_life(at);
            if let Some(pro) = d.release.pro_ecosystem().filter(|_| needs_pro) {
                d.pro = osv::package_advisories(ctx, &pro, &name)
                    .await
                    .map_err(|e| Unresolved::Failed(e.to_string()))?;
            }
        }
        // Banners omit the epoch; the release's own versions carry it.
        let epoch = matched
            .iter()
            .filter_map(ReleaseData::newest_fix)
            .map(|v| v.epoch)
            .max()
            .unwrap_or(0);
        let version = DebVersion {
            epoch,
            upstream: ev.upstream.clone(),
            revision: ev.revision.clone().unwrap_or_default(),
        };
        let installed = if ev.revision.is_some() {
            Installed::Exact(version)
        } else {
            Installed::UpstreamOnly(version)
        };
        return Ok(Resolved {
            package: name,
            releases: matched,
            installed,
        });
    }
    Err(if found_data {
        Unresolved::NoRelease
    } else {
        Unresolved::NoData
    })
}

/// Releases that ship `upstream`: first those whose newest fix has that
/// upstream version (what the release ships today), otherwise any release
/// that published a fix for it.
fn pick_releases(data: Vec<ReleaseData>, upstream: &str) -> Vec<ReleaseData> {
    let current: Vec<ReleaseData> = data
        .iter()
        .filter(|d| d.newest_fix().is_some_and(|v| v.same_upstream(upstream)))
        .cloned()
        .collect();
    if !current.is_empty() {
        return current;
    }
    data.into_iter()
        .filter(|d| d.ships_upstream(upstream))
        .collect()
}

/// `end_of_life_software` findings for distribution releases past their
/// free security support.
pub fn eol_findings(
    candidates: &[Candidate],
    assessments: &[Option<DistroAssessment>],
) -> Vec<Finding> {
    candidates
        .iter()
        .zip(assessments)
        .filter_map(|(cand, a)| {
            let a = a.as_ref()?;
            let (label, until) = a.end_of_life.as_ref()?;
            Some(
                Finding::new(RuleId::EndOfLifeSoftware, cand.asset.clone())
                    .with_title(format!("{label}: free security support ended on {until}"))
                    .with_detail(format!(
                        "The {} package shows a {label} system. Since {until} the release gets \
                         security fixes only through paid extended support (Ubuntu Pro, \
                         Debian ELTS), and this package is not one of those builds.",
                        a.context.package
                    ))
                    .with_evidence(a.context.seen.clone())
                    .with_confidence(if a.exact {
                        Confidence::Likely
                    } else {
                        Confidence::VersionMatch
                    })
                    .with_group(format!("eol-distro:{label}")),
            )
        })
        .collect()
}

fn record_coverage(
    ctx: &ScanContext,
    checked: &BTreeSet<String>,
    skipped: &BTreeMap<String, String>,
    counts: &BTreeMap<&'static str, usize>,
) {
    let mut notes = Vec::new();
    if !checked.is_empty() {
        notes.push(format!(
            "checked: {}",
            checked.iter().cloned().collect::<Vec<_>>().join("; ")
        ));
    }
    if !counts.is_empty() {
        notes.push(format!(
            "CVEs: {}",
            counts
                .iter()
                .map(|(k, n)| format!("{n} {k}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !skipped.is_empty() {
        notes.push(format!(
            "not checked (upstream CVE list kept): {}",
            skipped
                .iter()
                .map(|(what, why)| format!("{what}: {why}"))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    let outcome = if skipped.is_empty() {
        Outcome::Ok
    } else {
        Outcome::Partial
    };
    ctx.coverage.record(
        "Distribution security data (OSV.dev)",
        outcome,
        notes.join("; "),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{ApiKeys, ScanMode, Settings};
    use crate::dns::DnsClient;
    use crate::model::Coverage;
    use crate::model::vuln::{DistroStatus, NoFixReason, VulnOrigin};
    use crate::net::{DiskCache, HttpClients};
    use crate::vulns::cpe::Cpe;

    fn candidate(cpe: Cpe, text: &str, context: &str, cves: &[&str]) -> Candidate {
        let version = cpe.version.clone().unwrap();
        Candidate {
            asset: "203.0.113.1".into(),
            origin: VulnOrigin::Nmap,
            distro: evidence::detect(&version, text, context),
            product: Some(cpe),
            known_products: Vec::new(),
            cve_ids: cves.iter().map(|c| c.to_string()).collect(),
        }
    }

    /// Needs network: queries OSV.dev for real Ubuntu and Debian packages.
    #[tokio::test]
    #[ignore = "network"]
    async fn real_distribution_data() {
        let ctx = ScanContext {
            mode: ScanMode::Passive,
            http: HttpClients::new().unwrap(),
            dns: DnsClient::system().unwrap(),
            cache: DiskCache::new(false),
            keys: ApiKeys::default(),
            settings: Settings {
                max_hosts: 1,
                concurrency: 1,
                nmap_ports: None,
                exploitdb_path: Default::default(),
            },
            coverage: Coverage::default(),
        };
        let ssh = Cpe::new("openbsd", "openssh", "8.9p1");
        let cands = vec![
            candidate(
                ssh.clone(),
                "8.9p1 Ubuntu 3ubuntu0.4",
                "",
                &["CVE-2024-6387"],
            ),
            candidate(
                ssh,
                "8.9p1 Ubuntu 3ubuntu0.10",
                "",
                &["CVE-2024-6387", "CVE-2016-20012"],
            ),
            candidate(
                Cpe::new("openbsd", "openssh", "9.2p1"),
                "9.2p1 Debian 2+deb12u2",
                "",
                &["CVE-2024-6387"],
            ),
            candidate(
                Cpe::new("apache", "http_server", "2.4.52"),
                "2.4.52",
                "(Ubuntu)",
                &["CVE-2024-38474"],
            ),
            candidate(
                Cpe::new("openbsd", "openssh", "7.6p1"),
                "7.6p1 Ubuntu 4ubuntu0.5",
                "",
                &["CVE-2024-6387", "CVE-2023-38408"],
            ),
        ];
        let records: HashMap<String, CveRecord> = [
            ("CVE-2024-6387", "2024-07-01T13:15:00.000"),
            ("CVE-2023-38408", "2023-07-20T03:15:00.000"),
            ("CVE-2016-20012", "2021-09-15T20:15:00.000"),
            ("CVE-2024-38474", "2024-07-01T19:15:00.000"),
        ]
        .into_iter()
        .map(|(id, published)| {
            let rec = CveRecord {
                id: id.into(),
                description: String::new(),
                cvss: None,
                published: Some(published.into()),
                products: Default::default(),
                kev: None,
                epss: None,
            };
            (id.to_string(), rec)
        })
        .collect();
        let at: Timestamp = "2026-12-10T00:00:00Z".parse().unwrap();
        let out = assess(&ctx, &cands, &records, at).await;
        for s in ctx.coverage.snapshot() {
            eprintln!("{}: {}", s.source, s.detail);
        }
        let status = |i: usize, cve: &str| out[i].as_ref().unwrap().verdicts[cve].status.clone();

        let old = out[0].as_ref().unwrap();
        assert_eq!(old.context.releases, vec!["22.04 LTS"]);
        assert_eq!(old.context.installed.as_deref(), Some("1:8.9p1-3ubuntu0.4"));
        assert_eq!(
            status(0, "CVE-2024-6387"),
            DistroStatus::PatchMissing {
                fixed_in: "1:8.9p1-3ubuntu0.10".into()
            }
        );
        assert_eq!(
            status(1, "CVE-2024-6387"),
            DistroStatus::Patched {
                fixed_in: "1:8.9p1-3ubuntu0.10".into()
            }
        );
        assert_eq!(
            status(1, "CVE-2016-20012"),
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed
            }
        );
        assert!(out[1].as_ref().unwrap().verdicts["CVE-2016-20012"].is_minor());
        let debian = out[2].as_ref().unwrap();
        assert_eq!(debian.context.releases, vec!["12"]);
        assert_eq!(
            status(2, "CVE-2024-6387"),
            DistroStatus::PatchMissing {
                fixed_in: "1:9.2p1-2+deb12u3".into()
            }
        );
        let apache = out[3].as_ref().unwrap();
        assert_eq!(apache.context.releases, vec!["22.04 LTS"]);
        assert!(!apache.exact);
        assert!(matches!(
            status(3, "CVE-2024-38474"),
            DistroStatus::ProbablyPatched { .. }
        ));
        // Ubuntu 18.04, past free support: regreSSHion never affected
        // 7.6p1 (missing from the free and the Pro data); CVE-2023-38408 is
        // fixed only in Ubuntu Pro.
        let bionic = out[4].as_ref().unwrap();
        assert_eq!(bionic.context.releases, vec!["18.04 LTS"]);
        assert_eq!(status(4, "CVE-2024-6387"), DistroStatus::NotListed);
        assert_eq!(
            status(4, "CVE-2023-38408"),
            DistroStatus::NoFix {
                reason: NoFixReason::OnlyInUbuntuPro
            }
        );
    }
}
