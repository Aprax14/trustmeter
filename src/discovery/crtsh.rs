//! crt.sh JSON endpoint (Sectigo). Includes historical certificates, which
//! surface forgotten hosts. Frequently slow or overloaded: failures are
//! recorded in the coverage log and do not stop the scan.

use serde::Deserialize;

use super::SourceResult;
use crate::context::ScanContext;
use crate::model::asset::DiscoverySource;
use crate::net::http::get_json;

#[derive(Debug, Deserialize)]
struct Entry {
    name_value: String,
}

pub async fn fetch(ctx: &ScanContext, domain: &str) -> anyhow::Result<SourceResult> {
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let entries: Vec<Entry> = get_json(&ctx.http.api, &url, None, &[]).await?;
    let names = entries
        .into_iter()
        .flat_map(|e| e.name_value.lines().map(str::to_string).collect::<Vec<_>>())
        .collect();
    Ok(SourceResult {
        source: DiscoverySource::CrtSh,
        names,
        truncated: false,
    })
}
