//! Shodan InternetDB tags: "eol-product", "eol-os", "compromised".

use crate::model::{Confidence, Finding, Inventory, RuleId};
use crate::vulns::cpe::Cpe;

pub fn assess(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    for rec in inv.ips.values() {
        let Some(intel) = &rec.intel else { continue };
        let label = rec.label();
        for tag in &intel.tags {
            let rule = match tag.as_str() {
                "eol-product" | "eol-os" => RuleId::EndOfLifeSoftware,
                "compromised" => RuleId::CompromisedHost,
                _ => continue,
            };
            out.push(
                Finding::new(rule, &label)
                    .with_confidence(Confidence::Unverified)
                    .with_evidence(format!(
                        "{}: Shodan tag \"{tag}\"; versioned products seen: {}",
                        rec.ip,
                        versioned(&intel.cpes)
                    )),
            );
        }
    }
    out
}

/// "OpenSSL 3.0.2, nginx 1.22.1" from the CPEs that carry a version.
fn versioned(cpes: &[String]) -> String {
    let list: Vec<String> = cpes
        .iter()
        .filter_map(|c| Cpe::parse(c))
        .filter(|c| c.version.is_some())
        .map(|c| c.to_string())
        .collect();
    if list.is_empty() {
        "none reported".into()
    } else {
        list.join(", ")
    }
}
