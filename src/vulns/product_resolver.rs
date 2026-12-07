//! Automatic mapping of product names never seen before in HTTP headers to
//! official CPE names, using the NVD CPE dictionary and CVE API.
//!
//! Gentle by design: every request goes through the shared NVD rate limiter,
//! at most `MAX_NEW_NAMES_PER_SCAN` new names per scan, and it stops at the
//! first failure. Names it could not query are left out of the file and
//! retried at the next scan.
//!
//! Order of attempts for a name `n` seen at version `v`:
//! 1. `n:n` has CVEs at `v` → that is the name (covers most products);
//! 2. otherwise the dictionary entries for `n`, without deprecated names and
//!    keeping those whose product contains `n`: one → that one; a few → the
//!    only one with CVEs at `v`; else left for a human to choose.

use std::collections::{BTreeMap, BTreeSet};

use super::cpe::Cpe;
use super::nvd::{CpeEntry, NvdClient};
use super::product_map::ProductMap;

pub const MAX_NEW_NAMES_PER_SCAN: usize = 3;
/// Above this many candidates the name is too generic to decide on.
const MAX_CANDIDATES_TO_COUNT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolution {
    Mapped(String),
    Ambiguous(Vec<String>),
    NotFound,
}

/// What happened to the new names of this scan, for the coverage log.
#[derive(Debug, Default)]
pub struct ResolveReport {
    pub mapped: Vec<(String, String)>,
    pub ambiguous: Vec<(String, Vec<String>)>,
    pub not_found: Vec<String>,
    /// Query failed (timeout, error): retried at the next scan.
    pub failed: Vec<String>,
    /// Not looked up in this scan (per-scan limit reached, or an earlier
    /// lookup failed): resolved at the next scan.
    pub deferred: Vec<String>,
}

/// Resolve the names (with a version seen in this scan) that the map does
/// not know yet, and record the outcome in the map.
pub async fn resolve_new(
    nvd: &NvdClient<'_>,
    map: &mut ProductMap,
    seen: &BTreeMap<String, String>,
) -> ResolveReport {
    let mut report = ResolveReport::default();
    let new: Vec<(&String, &String)> = seen.iter().filter(|(n, _)| !map.contains(n)).collect();
    let mut stopped = false;
    for (i, (name, version)) in new.into_iter().enumerate() {
        if stopped || i >= MAX_NEW_NAMES_PER_SCAN {
            report.deferred.push(name.clone());
            continue;
        }
        match resolve(nvd, name, version).await {
            Ok(Resolution::Mapped(vp)) => {
                map.set(name, Some(vp.clone()));
                report.mapped.push((name.clone(), vp));
            }
            Ok(Resolution::Ambiguous(candidates)) => {
                map.set(name, None);
                report.ambiguous.push((name.clone(), candidates));
            }
            Ok(Resolution::NotFound) => {
                map.set(name, None);
                report.not_found.push(name.clone());
            }
            Err(e) => {
                // NVD unreachable or over its limit: try again next scan.
                tracing::warn!("NVD lookup of product {name:?} failed: {e}");
                report.failed.push(name.clone());
                stopped = true;
            }
        }
    }
    report
}

async fn resolve(
    nvd: &NvdClient<'_>,
    name: &str,
    version: &str,
) -> Result<Resolution, crate::net::http::HttpError> {
    if nvd.cve_count(&Cpe::new(name, name, version)).await? > 0 {
        return Ok(Resolution::Mapped(format!("{name}:{name}")));
    }
    let entries = nvd.search_cpes(name).await?;
    let candidates = candidates_for_version(&relevant(&entries, name), version);
    match candidates.len() {
        0 => Ok(Resolution::NotFound),
        1 => Ok(Resolution::Mapped(candidates[0].clone())),
        n if n > MAX_CANDIDATES_TO_COUNT => Ok(Resolution::Ambiguous(candidates)),
        _ => {
            // Several vendors use this product name: keep the one whose
            // version actually has CVEs, if exactly one does.
            let mut with_cves = Vec::new();
            for vp in &candidates {
                let (vendor, product) = vp.split_once(':').unwrap_or_default();
                if nvd.cve_count(&Cpe::new(vendor, product, version)).await? > 0 {
                    with_cves.push(vp.clone());
                }
            }
            Ok(match with_cves.as_slice() {
                [only] => Resolution::Mapped(only.clone()),
                _ => Resolution::Ambiguous(candidates),
            })
        }
    }
}

/// Dictionary entries worth considering: not deprecated, and whose product
/// name contains the header name ("varnish" → "varnish_cache"), since the
/// keyword search also matches titles of unrelated products.
fn relevant(entries: &[CpeEntry], name: &str) -> Vec<Cpe> {
    let needle = normalize(name);
    entries
        .iter()
        .filter(|e| !e.deprecated && normalize(&e.cpe.product).contains(&needle))
        .map(|e| e.cpe.clone())
        .collect()
}

/// "Phusion-Passenger" and "phusion_passenger" compare equal.
fn normalize(s: &str) -> String {
    s.to_ascii_lowercase().replace(['-', ' '], "_")
}

/// Distinct application `vendor:product` names among `cpes`, keeping only
/// those that list `version` when at least one does.
fn candidates_for_version(cpes: &[Cpe], version: &str) -> Vec<String> {
    let apps: Vec<&Cpe> = cpes.iter().filter(|c| c.part == "a").collect();
    let with_version: BTreeSet<String> = apps
        .iter()
        .filter(|c| c.version.as_deref() == Some(version))
        .map(|c| c.vendor_product())
        .collect();
    if !with_version.is_empty() {
        return with_version.into_iter().collect();
    }
    apps.iter()
        .map(|c| c.vendor_product())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpes(list: &[&str]) -> Vec<Cpe> {
        list.iter().filter_map(|c| Cpe::parse(c)).collect()
    }

    #[test]
    fn candidates_are_narrowed_by_version() {
        let found = cpes(&[
            "cpe:2.3:a:varnish-cache:varnish_cache:6.0.8",
            "cpe:2.3:a:varnish-software:varnish_cache:6.0.8",
            "cpe:2.3:a:varnish_cache_project:varnish_cache:7.0.0",
            "cpe:2.3:o:varnish_cache_project:varnish_cache:7.0.0",
        ]);
        assert_eq!(
            candidates_for_version(&found, "7.0.0"),
            ["varnish_cache_project:varnish_cache"]
        );
        assert_eq!(
            candidates_for_version(&found, "6.0.8"),
            [
                "varnish-cache:varnish_cache",
                "varnish-software:varnish_cache"
            ]
        );
        // No entry lists the version: every application vendor stays.
        assert_eq!(candidates_for_version(&found, "9.9.9").len(), 3);
    }

    #[test]
    fn deprecated_and_unrelated_entries_are_dropped() {
        let entry = |c: &str, deprecated| CpeEntry {
            cpe: Cpe::parse(c).unwrap(),
            deprecated,
        };
        let entries = vec![
            entry("cpe:2.3:a:varnish-cache:varnish:6.0.0", true),
            entry("cpe:2.3:a:varnish_cache_project:varnish_cache:6.0.0", false),
            entry("cpe:2.3:a:wordpress:some_plugin:1.0", false),
        ];
        let kept: Vec<String> = relevant(&entries, "varnish")
            .iter()
            .map(|c| c.vendor_product())
            .collect();
        assert_eq!(kept, vec!["varnish_cache_project:varnish_cache"]);
    }
}
