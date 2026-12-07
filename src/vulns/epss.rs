//! FIRST EPSS (https://www.first.org/epss/): probability that a CVE is
//! exploited in the next 30 days. Batched requests, cached per CVE for 24 h.

use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::context::ScanContext;
use crate::model::vuln::EpssInfo;
use crate::net::http::get_json;

const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
const BATCH: usize = 80;

#[derive(Debug, Deserialize)]
struct Response {
    data: Vec<Row>,
}

#[derive(Debug, Deserialize)]
struct Row {
    cve: String,
    epss: String,
    percentile: String,
}

pub async fn load(ctx: &ScanContext, ids: &[String]) -> anyhow::Result<HashMap<String, EpssInfo>> {
    let mut out = HashMap::new();
    let mut missing = Vec::new();
    for id in ids {
        match ctx.cache.get::<Option<EpssInfo>>("epss", id, CACHE_TTL) {
            Some(Some(e)) => {
                out.insert(id.clone(), e);
            }
            Some(None) => {}
            None => missing.push(id.clone()),
        }
    }
    for chunk in missing.chunks(BATCH) {
        let url = format!(
            "https://api.first.org/data/v1/epss?cve={}&limit={BATCH}",
            chunk.join(",")
        );
        let resp: Response = get_json(&ctx.http.api, &url, None, &[]).await?;
        let mut found: HashMap<String, EpssInfo> = resp
            .data
            .into_iter()
            .filter_map(|r| {
                let info = EpssInfo {
                    score: r.epss.parse().ok()?,
                    percentile: r.percentile.parse().ok()?,
                };
                Some((r.cve, info))
            })
            .collect();
        for id in chunk {
            let entry = found.remove(id);
            ctx.cache.put("epss", id, &entry);
            if let Some(e) = entry {
                out.insert(id.clone(), e);
            }
        }
    }
    Ok(out)
}
