//! Subdomain discovery from Certificate Transparency logs.
//!
//! Sources: ctlogs.dev (certificates of the last 90 days) and crt.sh
//! (full history, which surfaces forgotten hosts).
//! Every hostname that ever appeared on a public certificate is a candidate
//! asset; DNS resolution later tells which ones are live.

mod crtsh;
mod ctlogs;

use std::collections::{BTreeMap, BTreeSet};

use crate::context::ScanContext;
use crate::model::asset::DiscoverySource;
use crate::model::{HostRecord, Inventory, Outcome};

/// Result of a single CT source.
pub struct SourceResult {
    pub source: DiscoverySource,
    pub names: Vec<String>,
    /// True when the source stopped early (rate limit, page cap).
    pub truncated: bool,
}

/// Discover the hosts of every partner domain into one inventory.
pub async fn discover(ctx: &ScanContext, domains: &[String]) -> Inventory {
    let mut inv = Inventory::new(domains.to_vec());
    // One domain at a time: ctlogs.dev allows one anonymous request at a time.
    for domain in domains {
        for (name, sources) in discover_domain(ctx, domain).await {
            inv.hosts
                .entry(name.clone())
                .or_insert_with(|| HostRecord::new(name))
                .sources
                .extend(sources);
        }
    }
    inv
}

/// Hostnames under one domain, capped at `--max-hosts`.
async fn discover_domain(
    ctx: &ScanContext,
    domain: &str,
) -> Vec<(String, BTreeSet<DiscoverySource>)> {
    let (ctlogs, crtsh) = tokio::join!(ctlogs::fetch(ctx, domain), crtsh::fetch(ctx, domain));

    let mut found: BTreeMap<String, BTreeSet<DiscoverySource>> = BTreeMap::new();
    for name in [domain.to_string(), format!("www.{domain}")] {
        found
            .entry(name)
            .or_default()
            .insert(DiscoverySource::Input);
    }

    for (label, result) in [("ctlogs.dev", ctlogs), ("crt.sh", crtsh)] {
        let source = format!("CT logs: {label} ({domain})");
        match result {
            Ok(res) => {
                let before = found.len();
                for raw in &res.names {
                    if let Some(name) = normalize(raw, domain) {
                        found.entry(name).or_default().insert(res.source);
                    }
                }
                let (outcome, note) = if res.truncated {
                    (
                        Outcome::Partial,
                        " (results truncated: rate limit or page cap)",
                    )
                } else {
                    (Outcome::Ok, "")
                };
                ctx.coverage.record(
                    source,
                    outcome,
                    format!(
                        "{} names, {} new{note}",
                        res.names.len(),
                        found.len() - before
                    ),
                );
            }
            Err(e) => ctx.coverage.record(source, Outcome::Failed, e.to_string()),
        }
    }

    let total = found.len();
    if total > ctx.settings.max_hosts {
        ctx.coverage.record(
            format!("Host cap ({domain})"),
            Outcome::Partial,
            format!(
                "{total} hostnames found, only {} assessed (--max-hosts)",
                ctx.settings.max_hosts
            ),
        );
    }
    // Keep the most-corroborated names first when capping.
    let mut ranked: Vec<_> = found.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    ranked.truncate(ctx.settings.max_hosts);
    ranked
}

/// Lower-case, strip wildcard labels, keep only names inside `domain`.
pub fn normalize(raw: &str, domain: &str) -> Option<String> {
    let mut name = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    while let Some(rest) = name.strip_prefix("*.") {
        name = rest.to_string();
    }
    let valid_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    let in_scope = name == domain || name.ends_with(&format!(".{domain}"));
    (valid_chars && in_scope && !name.contains("..")).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn normalizes_names() {
        assert_eq!(
            normalize("*.Foo.Example.test.", "example.test").as_deref(),
            Some("foo.example.test")
        );
        assert_eq!(
            normalize("example.test", "example.test").as_deref(),
            Some("example.test")
        );
        assert_eq!(normalize("badexample.test", "example.test"), None);
        assert_eq!(normalize("user@example.test", "example.test"), None);
    }
}
