//! Attribute CVEs to products and build one finding per product version.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::candidates::Candidate;
use super::cpe::Cpe;
use crate::model::vuln::{EnrichedCve, VulnGroup, VulnOrigin};
use crate::model::{Confidence, Finding, RuleId};

struct Group {
    assets: BTreeSet<String>,
    origins: BTreeSet<VulnOrigin>,
    cves: BTreeMap<String, EnrichedCve>,
}

pub fn into_findings(
    candidates: &[Candidate],
    cves: &HashMap<String, EnrichedCve>,
) -> Vec<Finding> {
    let mut groups: BTreeMap<String, Group> = BTreeMap::new();

    for cand in candidates {
        for id in &cand.cve_ids {
            let Some(cve) = cves.get(id) else { continue };
            let product = match &cand.product {
                Some(p) => p.to_string(),
                None => attribute(&cve.cve.products, &cand.known_products)
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "other software (product not attributed)".to_string()),
            };
            let g = groups.entry(product).or_insert_with(|| Group {
                assets: BTreeSet::new(),
                origins: BTreeSet::new(),
                cves: BTreeMap::new(),
            });
            g.assets.insert(cand.asset.clone());
            g.origins.insert(cand.origin);
            g.cves.entry(id.clone()).or_insert_with(|| cve.clone());
        }
    }

    groups
        .into_iter()
        .map(|(product, g)| {
            let group = VulnGroup {
                product: product.clone(),
                origins: g.origins,
                cves: g.cves.into_values().collect(),
            };
            let confidence = if group.origins.iter().any(|o| *o != VulnOrigin::InternetDb) {
                Confidence::VersionMatch
            } else {
                Confidence::Unverified
            };
            let title = format!(
                "{product}: {} known CVE{}{}{}",
                group.cves.len(),
                if group.cves.len() == 1 { "" } else { "s" },
                match group.kev_count() {
                    0 => String::new(),
                    n => format!(", {n} actively exploited (CISA KEV)"),
                },
                match group.exploit_count() {
                    0 => String::new(),
                    n => format!(", {n} with public exploit"),
                },
            );
            let origins = group
                .origins
                .iter()
                .map(|o| o.label())
                .collect::<Vec<_>>()
                .join(", ");
            let mut f = Finding::new(
                RuleId::VulnerableSoftware,
                g.assets.iter().next().cloned().unwrap_or_default(),
            )
            .with_title(title)
            .with_confidence(confidence)
            .with_group(product)
            .with_detail(format!("Version evidence from: {origins}."));
            f.assets = g.assets;
            f.with_vuln(group)
        })
        .collect()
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
