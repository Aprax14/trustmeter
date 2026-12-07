//! Findings for risky services reachable from the Internet (see `catalog`).

use super::catalog::classify;
use crate::model::{Confidence, Finding, Inventory, ServiceSource};

pub fn assess(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    for rec in inv.ips.values() {
        let label = rec.label();
        for svc in &rec.services {
            let Some(risk) = classify(svc) else { continue };
            let confidence = match svc.source {
                ServiceSource::Nmap => Confidence::Confirmed,
                // Shodan saw it open recently; it may have been closed since.
                ServiceSource::InternetDb => Confidence::Likely,
            };
            out.push(
                Finding::new(risk.rule, &label)
                    .with_confidence(confidence)
                    .with_evidence(format!("{}: {} — {}", rec.ip, svc.describe(), risk.label)),
            );
        }
    }
    out
}
