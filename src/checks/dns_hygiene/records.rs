//! DNSSEC (DS record at the parent) and CAA.

use crate::dns::{DnsClient, DnsOutcome, RecordKind};
use crate::model::{Finding, RuleId};

pub struct DnssecResult {
    /// None when the lookup failed and we cannot tell.
    pub enabled: Option<bool>,
    pub findings: Vec<Finding>,
}

pub async fn dnssec(dns: &DnsClient, domain: &str) -> DnssecResult {
    let ds = dns.query(domain, RecordKind::Ds).await;
    let enabled = match &ds {
        DnsOutcome::Records(_) => Some(!ds.values(RecordKind::Ds).is_empty()),
        DnsOutcome::NoRecords | DnsOutcome::NxDomain => Some(false),
        DnsOutcome::Error(_) => None,
    };
    let findings = if enabled == Some(false) {
        vec![
            Finding::new(RuleId::DnssecMissing, domain)
                .with_evidence(format!("no DS record for {domain} at the parent zone")),
        ]
    } else {
        Vec::new()
    };
    DnssecResult { enabled, findings }
}

pub struct CaaResult {
    pub records: Vec<String>,
    pub findings: Vec<Finding>,
}

pub async fn caa(dns: &DnsClient, domain: &str) -> CaaResult {
    let out = dns.query(domain, RecordKind::Caa).await;
    let records = out.values(RecordKind::Caa);
    let findings = if records.is_empty() && !out.is_error() {
        vec![
            Finding::new(RuleId::CaaMissing, domain).with_evidence(format!(
                "no CAA record at {domain}: any CA may issue certificates"
            )),
        ]
    } else {
        Vec::new()
    };
    CaaResult { records, findings }
}
