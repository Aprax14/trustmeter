//! Subdomain-takeover fingerprints, fetched at scan time from the
//! can-i-take-over-xyz project (CC BY 4.0) so they never go stale:
//! https://github.com/EdOverflow/can-i-take-over-xyz
//!
//! Only entries marked vulnerable are kept, and only those the check can
//! use: at least one CNAME suffix, and either "the target is NXDOMAIN" or a
//! text the unclaimed page serves. Status-code-only fingerprints
//! (`HTTP_STATUS=…`) are dropped: a status code alone is too generic.

use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::net::http::get_json;

pub const SOURCE_URL: &str =
    "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json";
const CACHE_KEY: &str = "takeover-fingerprints";
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Used only when the source cannot be reached.
const STALE_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// One entry of `fingerprints.json`, as published.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    service: String,
    #[serde(default)]
    cname: Vec<String>,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    nxdomain: bool,
    #[serde(default)]
    vulnerable: bool,
}

pub struct Fingerprint {
    pub service: String,
    cname_suffixes: Vec<String>,
    /// Text (a regular expression upstream) served when the resource is unclaimed.
    pub body: Option<Regex>,
    /// Takeover possible when the CNAME target is NXDOMAIN.
    pub nxdomain_vulnerable: bool,
}

impl Fingerprint {
    pub fn matches(&self, target: &str) -> bool {
        self.cname_suffixes
            .iter()
            .any(|s| target == s || target.ends_with(&format!(".{s}")))
    }
}

pub struct Loaded {
    pub fingerprints: Vec<Fingerprint>,
    /// "fetched", "cached" or "stale cache (…)", for the coverage log.
    pub origin: String,
}

/// Fresh cache, else the source, else a stale cache. `Err` when none works.
pub async fn load(ctx: &ScanContext) -> anyhow::Result<Loaded> {
    let loaded = |entries: Vec<Entry>, origin: String| Loaded {
        fingerprints: usable(entries),
        origin,
    };
    if let Some(entries) = ctx.cache.get("feeds", CACHE_KEY, CACHE_TTL) {
        return Ok(loaded(entries, "cached".into()));
    }
    match get_json::<Vec<Entry>>(&ctx.http.api, SOURCE_URL, None, &[]).await {
        Ok(entries) => {
            ctx.cache.put("feeds", CACHE_KEY, &entries);
            Ok(loaded(entries, "fetched".into()))
        }
        Err(e) => match ctx.cache.get("feeds", CACHE_KEY, STALE_TTL) {
            Some(entries) => Ok(loaded(entries, format!("stale cache, source failed: {e}"))),
            None => Err(e.into()),
        },
    }
}

fn usable(entries: Vec<Entry>) -> Vec<Fingerprint> {
    entries.into_iter().filter_map(convert).collect()
}

fn convert(e: Entry) -> Option<Fingerprint> {
    if !e.vulnerable {
        return None;
    }
    // IP addresses in `cname` cannot match a CNAME target.
    let cname_suffixes: Vec<String> = e
        .cname
        .iter()
        .map(|c| c.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|c| !c.is_empty() && c.parse::<std::net::IpAddr>().is_err())
        .collect();
    if cname_suffixes.is_empty() {
        return None;
    }
    let text = e.fingerprint.trim();
    let nxdomain_vulnerable = e.nxdomain || text == "NXDOMAIN";
    let body = if nxdomain_vulnerable || text.is_empty() || text.starts_with("HTTP_STATUS=") {
        None
    } else {
        // Upstream escapes `|` for its Markdown table.
        let pattern = text.replace("&#124;", "|");
        Some(Regex::new(&pattern).unwrap_or_else(|_| {
            Regex::new(&regex::escape(&pattern)).expect("escaped text is a valid regex")
        }))
    };
    if !nxdomain_vulnerable && body.is_none() {
        return None;
    }
    Some(Fingerprint {
        service: e.service,
        cname_suffixes,
        body,
        nxdomain_vulnerable,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
      {"service": "AWS/S3", "cname": ["s3.amazonaws.com"], "fingerprint": "The specified bucket does not exist", "nxdomain": false, "vulnerable": true, "status": "Vulnerable"},
      {"service": "Microsoft Azure", "cname": ["azurewebsites.net"], "fingerprint": "NXDOMAIN", "nxdomain": true, "vulnerable": true},
      {"service": "Ngrok", "cname": ["ngrok.io"], "fingerprint": "Tunnel .*.ngrok.io not found", "nxdomain": false, "vulnerable": true},
      {"service": "Ghost", "cname": ["ghost.io"], "fingerprint": "Site unavailable\\.&#124;Failed to resolve DNS path", "nxdomain": false, "vulnerable": true},
      {"service": "GitHub", "cname": ["github.io"], "fingerprint": "There isn't a GitHub Pages site here.", "nxdomain": false, "vulnerable": false},
      {"service": "No CNAME", "cname": [], "fingerprint": "gone", "nxdomain": false, "vulnerable": true},
      {"service": "IP only", "cname": ["52.16.160.97"], "fingerprint": "gone", "nxdomain": false, "vulnerable": true},
      {"service": "Status only", "cname": ["helprace.com"], "fingerprint": "HTTP_STATUS=301", "nxdomain": false, "vulnerable": true},
      {"service": "Broken regex", "cname": ["x.example"], "fingerprint": "unbalanced (paren", "vulnerable": true}
    ]"#;

    fn sample() -> Vec<Fingerprint> {
        usable(serde_json::from_str(SAMPLE).unwrap())
    }

    #[test]
    fn keeps_only_usable_vulnerable_entries() {
        let names: Vec<String> = sample().into_iter().map(|f| f.service).collect();
        assert_eq!(
            names,
            [
                "AWS/S3",
                "Microsoft Azure",
                "Ngrok",
                "Ghost",
                "Broken regex"
            ]
        );
    }

    /// Needs network: the published file still parses and yields usable entries.
    #[tokio::test]
    #[ignore = "network"]
    async fn live_source_parses() {
        let client = reqwest::Client::new();
        let entries: Vec<Entry> = get_json(&client, SOURCE_URL, None, &[]).await.unwrap();
        let usable = usable(entries);
        assert!(
            usable.len() >= 10,
            "only {} usable fingerprints",
            usable.len()
        );
    }

    #[test]
    fn interprets_fingerprints() {
        let fps = sample();
        let by = |name: &str| fps.iter().find(|f| f.service == name).unwrap();

        let azure = by("Microsoft Azure");
        assert!(azure.nxdomain_vulnerable && azure.body.is_none());
        assert!(azure.matches("partner-app.azurewebsites.net"));
        assert!(!azure.matches("notazurewebsites.net"));

        let ngrok = by("Ngrok").body.as_ref().unwrap();
        assert!(ngrok.is_match("Tunnel abc.ngrok.io not found"));

        let ghost = by("Ghost").body.as_ref().unwrap();
        assert!(ghost.is_match("Failed to resolve DNS path for this host"));

        // An invalid regex falls back to a literal match.
        let broken = by("Broken regex").body.as_ref().unwrap();
        assert!(broken.is_match("... unbalanced (paren ..."));
    }
}
