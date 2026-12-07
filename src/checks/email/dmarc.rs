//! DMARC (RFC 7489): presence, policy, coverage and reporting.

use std::collections::HashMap;

use crate::dns::{DnsClient, RecordKind};
use crate::model::{Finding, RuleId};

pub struct DmarcResult {
    pub record: Option<String>,
    pub findings: Vec<Finding>,
}

pub async fn check(dns: &DnsClient, domain: &str) -> DmarcResult {
    let name = format!("_dmarc.{domain}");
    let record = dns
        .txt(&name)
        .await
        .values(RecordKind::Txt)
        .into_iter()
        .find(|t| t.trim_start().to_ascii_lowercase().starts_with("v=dmarc1"));

    let mut findings = Vec::new();
    let Some(rec) = &record else {
        findings.push(
            Finding::new(RuleId::DmarcMissing, domain)
                .with_evidence(format!("no DMARC record at {name}")),
        );
        return DmarcResult { record, findings };
    };

    let tags = parse_tags(rec);
    let evidence = format!("{name}: \"{rec}\"");
    match tags.get("p").map(String::as_str) {
        Some("reject") | Some("quarantine") => {}
        _ => findings
            .push(Finding::new(RuleId::DmarcPolicyNone, domain).with_evidence(evidence.clone())),
    }
    if let Some(pct) = tags.get("pct").and_then(|p| p.parse::<u8>().ok())
        && pct < 100
    {
        findings.push(
            Finding::new(RuleId::DmarcPartialCoverage, domain).with_evidence(evidence.clone()),
        );
    }
    if !tags.contains_key("rua") {
        findings.push(Finding::new(RuleId::DmarcNoReporting, domain).with_evidence(evidence));
    }
    DmarcResult { record, findings }
}

/// "v=DMARC1; p=none; rua=mailto:x" → {v, p, rua}, keys lower-cased.
pub fn parse_tags(record: &str) -> HashMap<String, String> {
    record
        .split(';')
        .filter_map(|part| {
            let (k, v) = part.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_tags;

    #[test]
    fn parses_tags() {
        let t = parse_tags("v=DMARC1; p=Reject; rua=mailto:a@b.c; pct=50");
        assert_eq!(t["p"], "reject");
        assert_eq!(t["pct"], "50");
        assert!(t.contains_key("rua"));
    }
}
