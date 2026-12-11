//! Attribute CVEs to products and build one finding per product version.
//! When distribution data settled a package's CVEs, the fixed ones leave
//! the finding (listed as resolved) and the probably-fixed ones get a
//! finding of their own, so they weigh less and never cap the grade.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::candidates::Candidate;
use super::distro::DistroAssessment;
use crate::model::vuln::{
    DistroContext, DistroStatus, EnrichedCve, ResolvedCve, VulnBucket, VulnGroup, VulnOrigin,
};
use crate::model::{Confidence, Finding, RuleId};

struct Group {
    product: String,
    assets: BTreeSet<String>,
    origins: BTreeSet<VulnOrigin>,
    cves: BTreeMap<String, EnrichedCve>,
    distro: Option<DistroContext>,
    exact: bool,
}

pub fn into_findings(
    candidates: &[Candidate],
    assessments: &[Option<DistroAssessment>],
    cves: &HashMap<String, EnrichedCve>,
) -> Vec<Finding> {
    let mut groups: BTreeMap<(String, VulnBucket), Group> = BTreeMap::new();
    let mut resolved: BTreeMap<String, BTreeMap<String, ResolvedCve>> = BTreeMap::new();

    for (cand, assessment) in candidates.iter().zip(assessments) {
        for id in &cand.cve_ids {
            let Some(cve) = cves.get(id) else { continue };
            let product = cand
                .product
                .as_ref()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "other software (product not attributed)".to_string());
            let label = match assessment {
                Some(a) => format!("{product}, {}", a.context.label()),
                None => product.clone(),
            };
            let verdict = assessment.as_ref().and_then(|a| a.verdicts.get(id));
            let bucket = match verdict.map(|v| v.status.bucket()) {
                Some(None) => {
                    let v = verdict.expect("checked above").clone();
                    resolved.entry(label).or_default().insert(
                        id.clone(),
                        ResolvedCve {
                            id: id.clone(),
                            verdict: v,
                        },
                    );
                    continue;
                }
                Some(Some(b)) => b,
                None => VulnBucket::Open,
            };
            let g = groups.entry((label, bucket)).or_insert_with(|| Group {
                product: product.clone(),
                assets: BTreeSet::new(),
                origins: BTreeSet::new(),
                cves: BTreeMap::new(),
                distro: assessment.as_ref().map(|a| a.context.clone()),
                exact: assessment.as_ref().is_some_and(|a| a.exact),
            });
            g.assets.insert(cand.asset.clone());
            g.origins.insert(cand.origin);
            g.cves.entry(id.clone()).or_insert_with(|| {
                let mut c = cve.clone();
                c.distro = verdict.cloned();
                c
            });
        }
    }

    // Resolved CVEs are shown with the open finding of the same package,
    // or else with the probably-fixed one.
    let mut out = Vec::new();
    let keys: Vec<(String, VulnBucket)> = groups.keys().cloned().collect();
    for (label, bucket) in keys {
        let g = groups.remove(&(label.clone(), bucket)).expect("key exists");
        let other_open = bucket == VulnBucket::ProbablyPatched
            && groups.contains_key(&(label.clone(), VulnBucket::Open));
        let done = if other_open {
            Vec::new()
        } else {
            resolved
                .remove(&label)
                .map(|m| m.into_values().collect())
                .unwrap_or_default()
        };
        out.push(build(label, bucket, g, done));
    }
    out
}

fn build(label: String, bucket: VulnBucket, g: Group, resolved: Vec<ResolvedCve>) -> Finding {
    let group = VulnGroup {
        product: label.clone(),
        origins: g.origins,
        cves: g.cves.into_values().collect(),
        bucket,
        distro: g.distro,
        resolved,
    };
    let confidence = match (bucket, &group.distro) {
        (VulnBucket::ProbablyPatched, _) => Confidence::Unverified,
        (VulnBucket::Open, Some(_)) if g.exact => Confidence::Likely,
        _ if group.origins.iter().any(|o| *o != VulnOrigin::InternetDb) => Confidence::VersionMatch,
        _ => Confidence::Unverified,
    };
    let n = group.cves.len();
    let plural = if n == 1 { "" } else { "s" };
    let unlisted = group
        .cves
        .iter()
        .filter(|c| {
            c.distro
                .as_ref()
                .is_some_and(|v| v.status == DistroStatus::NotListed)
        })
        .count();
    let title = match (bucket, &group.distro) {
        (VulnBucket::ProbablyPatched, Some(d)) if unlisted == 0 => format!(
            "{}: {n} CVE{plural} probably fixed by {} backports (package revision not shown)",
            g.product, d.distro
        ),
        (VulnBucket::ProbablyPatched, _) => {
            format!("{label}: {n} CVE{plural} probably fixed or not applicable")
        }
        (VulnBucket::Open, _) => format!(
            "{label}: {n} {}CVE{plural}{}{}{}",
            if group.distro.is_some() {
                "open "
            } else {
                "known "
            },
            match group.kev_count() {
                0 => String::new(),
                k => format!(", {k} actively exploited (CISA KEV)"),
            },
            match group.exploit_count() {
                0 => String::new(),
                k => format!(", {k} with public exploit"),
            },
            match (group.resolved.len(), &group.distro) {
                (0, _) | (_, None) => String::new(),
                (r, Some(d)) => format!(", {r} more fixed by {} backports", d.distro),
            },
        ),
    };
    let origins = group
        .origins
        .iter()
        .map(|o| o.label())
        .collect::<Vec<_>>()
        .join(", ");
    let mut detail = format!("Version evidence from: {origins}.");
    if let Some(d) = &group.distro {
        detail.push_str(&format!(
            " The banner shows a {} package (`{}`): {}, source package `{}`{}. \
             CVE status from the {} security data (via OSV.dev).",
            d.distro,
            d.seen,
            d.releases
                .iter()
                .map(|r| format!("{} {r}", d.distro))
                .collect::<Vec<_>>()
                .join(" or "),
            d.package,
            d.installed
                .as_deref()
                .map(|v| format!(", installed version {v}"))
                .unwrap_or_default(),
            d.distro,
        ));
        if bucket == VulnBucket::ProbablyPatched && unlisted < n {
            detail.push_str(&format!(
                " {} published fixes for {} as patches to this same version \
                 (backports), but the banner does not show the package revision, so \
                 whether they are installed cannot be seen from outside. Ask the partner \
                 for the installed version (`dpkg -l {}`).",
                d.distro,
                if unlisted == 0 {
                    "these CVEs"
                } else {
                    "some of these CVEs"
                },
                d.package
            ));
        }
        if bucket == VulnBucket::ProbablyPatched && unlisted > 0 {
            detail.push_str(&format!(
                " {unlisted} CVE{} public for over a month {} not listed by {} for this \
                 release: the distribution usually leaves out CVEs that do not affect its \
                 package (other platform, feature not built), so the upstream version \
                 match is likely a false positive.",
                if unlisted == 1 { "" } else { "s" },
                if unlisted == 1 { "is" } else { "are" },
                d.distro
            ));
        }
    }
    let mut f = Finding::new(
        RuleId::VulnerableSoftware,
        g.assets.iter().next().cloned().unwrap_or_default(),
    )
    .with_title(title)
    .with_confidence(confidence)
    .with_group(format!("{label}|{bucket:?}"))
    .with_detail(detail);
    if let Some(d) = &group.distro {
        f = f.with_evidence(d.seen.clone());
    }
    f.assets = g.assets;
    f.with_vuln(group)
}
