//! CISA Known Exploited Vulnerabilities catalog: one JSON feed, cached 24 h.
//! https://www.cisa.gov/known-exploited-vulnerabilities-catalog

use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::context::ScanContext;
use crate::model::vuln::KevInfo;
use crate::net::http::get_json;

const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Deserialize)]
struct Feed {
    vulnerabilities: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "vulnerabilityName", default)]
    name: String,
    #[serde(rename = "dateAdded", default)]
    date_added: String,
    #[serde(rename = "knownRansomwareCampaignUse", default)]
    ransomware: String,
}

pub type KevCatalog = HashMap<String, KevInfo>;

pub async fn load(ctx: &ScanContext) -> anyhow::Result<KevCatalog> {
    if let Some(cached) = ctx.cache.get::<KevCatalog>("feeds", "kev", CACHE_TTL) {
        return Ok(cached);
    }
    let feed: Feed = get_json(&ctx.http.api, URL, None, &[]).await?;
    let catalog: KevCatalog = feed
        .vulnerabilities
        .into_iter()
        .map(|e| {
            let info = KevInfo {
                date_added: e.date_added,
                name: e.name,
                ransomware: e.ransomware.eq_ignore_ascii_case("known"),
            };
            (e.cve_id, info)
        })
        .collect();
    ctx.cache.put("feeds", "kev", &catalog);
    Ok(catalog)
}
