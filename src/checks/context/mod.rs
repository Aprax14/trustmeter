//! Supply-chain context (informational): hosting location relative to the
//! EU/EEA and IPs shared with unrelated domains.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::model::{Confidence, Finding, Inventory, IpRecord, RuleId};

/// EU member states plus Iceland, Liechtenstein, Norway; "EU" is used by
/// some registries for pan-European allocations.
const EEA: &[&str] = &[
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO", "EU",
];

pub fn run(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    for rec in inv.ips.values() {
        if let Some(net) = &rec.network
            && let Some(cc) = net.country.as_deref().filter(|cc| !EEA.contains(cc))
        {
            out.push(
                Finding::new(RuleId::HostingOutsideEea, rec.label())
                    .with_confidence(Confidence::Likely)
                    .with_evidence(format!(
                        "{}: {cc}, AS{} {}",
                        rec.ip,
                        net.asn.map(|a| a.to_string()).unwrap_or_else(|| "?".into()),
                        net.as_name.as_deref().unwrap_or("")
                    )),
            );
        }
        let foreign = foreign_hostnames(rec, inv);
        if !foreign.is_empty() {
            out.push(
                Finding::new(RuleId::SharedHosting, rec.label())
                    .with_confidence(Confidence::Unverified)
                    .with_evidence(format!(
                        "{} also serves: {}",
                        rec.ip,
                        foreign
                            .iter()
                            .take(5)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
            );
        }
    }
    out
}

/// Hostnames Shodan associates with the IP that are outside the partner's
/// domains and are not just the provider's reverse-DNS name.
fn foreign_hostnames(rec: &IpRecord, inv: &Inventory) -> BTreeSet<String> {
    let Some(intel) = &rec.intel else {
        return BTreeSet::new();
    };
    let ip_patterns: Vec<String> = match rec.ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            vec![
                format!("{}-{}", o[2], o[3]),
                format!("{}-{}", o[3], o[2]),
                format!("{}.{}", o[2], o[3]),
                format!("{}-{}-{}-{}", o[0], o[1], o[2], o[3]),
            ]
        }
        IpAddr::V6(_) => Vec::new(),
    };
    intel
        .hostnames
        .iter()
        .filter(|h| !inv.in_scope(h))
        .filter(|h| !ip_patterns.iter().any(|p| h.contains(p.as_str())))
        .cloned()
        .collect()
}
