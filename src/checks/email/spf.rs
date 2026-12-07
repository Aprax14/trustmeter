//! SPF (RFC 7208): presence, uniqueness, the `all` qualifier and the
//! 10-DNS-lookup limit.

use std::future::Future;
use std::pin::Pin;

use crate::dns::{DnsClient, RecordKind};
use crate::model::{Confidence, Finding, RuleId};

const LOOKUP_LIMIT: usize = 10;
const MAX_DEPTH: usize = 10;

pub struct SpfResult {
    pub records: Vec<String>,
    pub lookups: Option<usize>,
    pub findings: Vec<Finding>,
}

pub async fn check(dns: &DnsClient, domain: &str) -> SpfResult {
    let records = spf_records(dns, domain).await;
    let mut findings = Vec::new();

    let lookups = match records.as_slice() {
        [] => {
            findings.push(
                Finding::new(RuleId::SpfMissing, domain)
                    .with_evidence(format!("no TXT record starting with v=spf1 at {domain}")),
            );
            None
        }
        [record] => {
            match all_qualifier(record) {
                Some('+') => findings.push(
                    Finding::new(RuleId::SpfPermissive, domain)
                        .with_evidence(format!("{domain}: \"{record}\"")),
                ),
                Some('?') | None if !record.contains("redirect=") => findings.push(
                    Finding::new(RuleId::SpfNeutral, domain)
                        .with_evidence(format!("{domain}: \"{record}\"")),
                ),
                _ => {}
            }
            let count = count_lookups(dns, record.clone(), 0).await;
            if count > LOOKUP_LIMIT {
                findings.push(
                    Finding::new(RuleId::SpfTooManyLookups, domain)
                        .with_confidence(Confidence::Likely)
                        .with_evidence(format!(
                            "{domain}: {count} DNS-querying terms (limit {LOOKUP_LIMIT})"
                        )),
                );
            }
            Some(count)
        }
        many => {
            findings.push(
                Finding::new(RuleId::SpfMultipleRecords, domain).with_evidence(format!(
                    "{domain}: {} SPF records: {}",
                    many.len(),
                    many.join(" | ")
                )),
            );
            None
        }
    };

    SpfResult {
        records,
        lookups,
        findings,
    }
}

async fn spf_records(dns: &DnsClient, name: &str) -> Vec<String> {
    dns.txt(name)
        .await
        .values(RecordKind::Txt)
        .into_iter()
        .filter(|t| t.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
        .collect()
}

/// Qualifier of the `all` mechanism: '+', '-', '~', '?' or None if absent.
pub fn all_qualifier(record: &str) -> Option<char> {
    record.split_whitespace().find_map(|term| {
        let t = term.to_ascii_lowercase();
        match t.as_str() {
            "all" | "+all" => Some('+'),
            "-all" => Some('-'),
            "~all" => Some('~'),
            "?all" => Some('?'),
            _ => None,
        }
    })
}

/// Count DNS-querying terms recursively (include, a, mx, ptr, exists, redirect).
fn count_lookups<'a>(
    dns: &'a DnsClient,
    record: String,
    depth: usize,
) -> Pin<Box<dyn Future<Output = usize> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DEPTH {
            return 0;
        }
        let mut count = 0;
        for term in record.split_whitespace().skip(1) {
            let t = term
                .trim_start_matches(['+', '-', '~', '?'])
                .to_ascii_lowercase();
            let target = t
                .strip_prefix("include:")
                .or_else(|| t.strip_prefix("redirect="))
                .map(str::to_string);
            let is_lookup = target.is_some()
                || t == "a"
                || t.starts_with("a:")
                || t.starts_with("a/")
                || t == "mx"
                || t.starts_with("mx:")
                || t.starts_with("mx/")
                || t == "ptr"
                || t.starts_with("ptr:")
                || t.starts_with("exists:");
            if is_lookup {
                count += 1;
            }
            if let Some(name) = target
                && let Some(nested) = spf_records(dns, &name).await.into_iter().next()
            {
                count += count_lookups(dns, nested, depth + 1).await;
            }
        }
        count
    })
}

#[cfg(test)]
mod tests {
    use super::all_qualifier;

    #[test]
    fn qualifiers() {
        assert_eq!(all_qualifier("v=spf1 mx -all"), Some('-'));
        assert_eq!(all_qualifier("v=spf1 mx ~all"), Some('~'));
        assert_eq!(all_qualifier("v=spf1 +all"), Some('+'));
        assert_eq!(all_qualifier("v=spf1 all"), Some('+'));
        assert_eq!(all_qualifier("v=spf1 include:x.com"), None);
    }
}
