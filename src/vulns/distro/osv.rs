//! OSV.dev (https://google.github.io/osv.dev/api/): every advisory a
//! distribution published for one source package in one release, e.g.
//! `openssh` in `Ubuntu:22.04:LTS`. Only the package name and ecosystem are
//! sent, never anything about the target. Answers are reduced to what the
//! verdicts need and cached for 24 h.
//!
//! Data licenses (https://google.github.io/osv.dev/data/): Ubuntu CC BY-SA
//! 4.0, Debian CC BY 4.0; attribution is in NOTICE and in the report.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::net::http::{HttpError, post_json};

const QUERY_URL: &str = "https://api.osv.dev/v1/query";
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Cache namespace (bump when `Advisory` changes shape).
const NS: &str = "osv-pkg-v1";
/// Safety net against a pagination loop.
const MAX_PAGES: usize = 50;

/// One advisory as it applies to one package in one ecosystem.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Advisory {
    /// "UBUNTU-CVE-2024-6387", "USN-6859-1", "DSA-5724-1"…
    pub id: String,
    pub cves: Vec<String>,
    /// Affected ranges for this package in this ecosystem.
    pub ranges: Vec<Vec<Event>>,
    /// The distribution's own priority: Ubuntu "negligible"…"critical",
    /// Debian urgency "unimportant", "low", "not yet assigned"…
    pub priority: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
}

impl Advisory {
    pub fn fixed_versions(&self) -> impl Iterator<Item = &str> {
        self.ranges.iter().flatten().filter_map(|e| match e {
            Event::Fixed(v) => Some(v.as_str()),
            _ => None,
        })
    }
}

#[derive(Serialize)]
struct Query<'a> {
    package: Package<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}

#[derive(Serialize)]
struct Package<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Deserialize)]
struct QueryResponse {
    #[serde(default)]
    vulns: Vec<RawVuln>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct RawVuln {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    upstream: Vec<String>,
    #[serde(default)]
    severity: Vec<RawSeverity>,
    #[serde(default)]
    affected: Vec<RawAffected>,
}

#[derive(Deserialize)]
struct RawSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Deserialize)]
struct RawAffected {
    package: Option<RawPackage>,
    #[serde(default)]
    ranges: Vec<RawRange>,
    ecosystem_specific: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawPackage {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<RawEvent>,
}

#[derive(Deserialize)]
struct RawEvent {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
}

/// Every advisory for `package` in `ecosystem` (empty when OSV knows none,
/// which also happens when the package name is wrong).
pub async fn package_advisories(
    ctx: &ScanContext,
    ecosystem: &str,
    package: &str,
) -> Result<Vec<Advisory>, HttpError> {
    let key = format!("{ecosystem}_{package}");
    if let Some(cached) = ctx.cache.get::<Vec<Advisory>>(NS, &key, CACHE_TTL) {
        return Ok(cached);
    }
    let mut out = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let query = Query {
            package: Package {
                name: package,
                ecosystem,
            },
            page_token: token.as_deref(),
        };
        let resp: QueryResponse = post_json(&ctx.http.api, QUERY_URL, &query).await?;
        out.extend(
            resp.vulns
                .into_iter()
                .filter_map(|v| reduce(v, ecosystem, package)),
        );
        token = resp.next_page_token.filter(|t| !t.is_empty());
        if token.is_none() {
            break;
        }
    }
    ctx.cache.put(NS, &key, &out);
    Ok(out)
}

fn reduce(v: RawVuln, ecosystem: &str, package: &str) -> Option<Advisory> {
    let mut cves: Vec<String> = std::iter::once(&v.id)
        .chain(&v.aliases)
        .chain(&v.upstream)
        .filter(|id| id.starts_with("CVE-"))
        .cloned()
        .collect();
    cves.sort();
    cves.dedup();
    if cves.is_empty() {
        return None;
    }
    let mut ranges = Vec::new();
    let mut urgency = None;
    for a in v.affected {
        let Some(p) = a.package else { continue };
        if p.ecosystem != ecosystem || p.name != package {
            continue;
        }
        urgency = urgency.or_else(|| {
            a.ecosystem_specific
                .as_ref()
                .and_then(|e| e.get("urgency"))
                .and_then(|u| u.as_str())
                .map(str::to_string)
        });
        for r in a.ranges.into_iter().filter(|r| r.kind == "ECOSYSTEM") {
            let events: Vec<Event> = r
                .events
                .into_iter()
                .filter_map(|e| {
                    e.introduced
                        .map(Event::Introduced)
                        .or(e.fixed.map(Event::Fixed))
                        .or(e.last_affected.map(Event::LastAffected))
                })
                .collect();
            if !events.is_empty() {
                ranges.push(events);
            }
        }
    }
    if ranges.is_empty() {
        return None;
    }
    let ubuntu_priority = v
        .severity
        .into_iter()
        .find(|s| s.kind == "Ubuntu")
        .map(|s| s.score);
    Some(Advisory {
        id: v.id,
        cves,
        ranges,
        priority: ubuntu_priority.or(urgency),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduces_an_ubuntu_record() {
        let raw: RawVuln = serde_json::from_str(
            r#"{
              "id": "UBUNTU-CVE-2024-6387",
              "upstream": ["CVE-2024-6387"],
              "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"},
                           {"type": "Ubuntu", "score": "high"}],
              "affected": [
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:22.04:LTS"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [
                   {"introduced": "0"}, {"fixed": "1:8.9p1-3ubuntu0.10"}]}]},
                {"package": {"name": "openssh", "ecosystem": "Ubuntu:24.04:LTS"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [
                   {"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.3"}]}]}
              ]
            }"#,
        )
        .unwrap();
        let a = reduce(raw, "Ubuntu:22.04:LTS", "openssh").unwrap();
        assert_eq!(a.cves, vec!["CVE-2024-6387"]);
        assert_eq!(a.priority.as_deref(), Some("high"));
        assert_eq!(
            a.ranges,
            vec![vec![
                Event::Introduced("0".into()),
                Event::Fixed("1:8.9p1-3ubuntu0.10".into())
            ]]
        );
    }

    #[test]
    fn reduces_a_debian_record_and_skips_other_packages() {
        let raw: RawVuln = serde_json::from_str(
            r#"{
              "id": "DSA-5724-1",
              "upstream": ["CVE-2024-6387", "DEBIAN-CVE-2024-6387"],
              "affected": [
                {"package": {"name": "openssh", "ecosystem": "Debian:12"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [
                   {"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}]}],
                 "ecosystem_specific": {"urgency": "high"}}
              ]
            }"#,
        )
        .unwrap();
        let a = reduce(raw, "Debian:12", "openssh").unwrap();
        assert_eq!(a.cves, vec!["CVE-2024-6387"]);
        assert_eq!(a.priority.as_deref(), Some("high"));
        let raw: RawVuln = serde_json::from_str(
            r#"{"id": "DSA-1", "upstream": ["CVE-1"], "affected": [
                {"package": {"name": "openssl", "ecosystem": "Debian:12"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}"#,
        )
        .unwrap();
        assert!(reduce(raw, "Debian:12", "openssh").is_none());
    }
}
