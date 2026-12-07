//! ctlogs.dev: `/v1/hosts/{domain}` returns one row per hostname with a
//! certificate valid now or expired in the last 90 days.
//! Anonymous: 200 requests/day, first page (100 rows) only. With a key:
//! paging via `?after=<next_cursor>`.

use serde::Deserialize;

use super::SourceResult;
use crate::context::ScanContext;
use crate::model::asset::DiscoverySource;
use crate::net::http::get_json;

const BASE: &str = "https://api.ctlogs.dev/v1/hosts";
const MAX_PAGES: usize = 50;

#[derive(Debug, Deserialize)]
struct HostList {
    hosts: Option<Vec<HostRow>>,
    #[serde(default)]
    has_next: bool,
    #[serde(default)]
    next_cursor: String,
}

#[derive(Debug, Deserialize)]
struct HostRow {
    host: String,
}

pub async fn fetch(ctx: &ScanContext, domain: &str) -> anyhow::Result<SourceResult> {
    let key = ctx.keys.ctlogs.as_deref();
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    let mut truncated = false;

    for page in 0..MAX_PAGES {
        let url = match &cursor {
            Some(c) => format!("{BASE}/{domain}?after={}", url_encode(c)),
            None => format!("{BASE}/{domain}"),
        };
        let list: HostList = get_json(&ctx.http.api, &url, key, &[]).await?;
        names.extend(list.hosts.unwrap_or_default().into_iter().map(|r| r.host));

        if !list.has_next || list.next_cursor.is_empty() {
            break;
        }
        if key.is_none() || page + 1 == MAX_PAGES {
            // Paging needs an API key.
            truncated = true;
            break;
        }
        cursor = Some(list.next_cursor);
    }

    Ok(SourceResult {
        source: DiscoverySource::Ctlogs,
        names,
        truncated,
    })
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}
