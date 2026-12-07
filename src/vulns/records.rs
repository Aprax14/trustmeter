//! Fetch CVE details: local cache first, then NVD (rate-limited).

use std::collections::HashMap;

use futures::{StreamExt, stream};

use super::nvd::{self, NvdClient};
use crate::context::ScanContext;
use crate::model::Outcome;
use crate::model::vuln::CveRecord;

/// Requests waiting on the shared NVD limiter at the same time.
const CONCURRENCY: usize = 4;

enum Fetched {
    Cached(CveRecord),
    Fresh(CveRecord),
    Missing,
    Failed,
}

pub async fn fetch_all(
    ctx: &ScanContext,
    nvd_client: &NvdClient<'_>,
    ids: &[String],
) -> HashMap<String, CveRecord> {
    let uncached = ids
        .iter()
        .filter(|id| {
            ctx.cache
                .get::<CveRecord>(nvd::CVE_NS, id, nvd::CACHE_TTL)
                .is_none()
        })
        .count();
    if uncached > 0 {
        let per_second = if nvd_client.has_key() {
            50.0 / 33.0
        } else {
            5.0 / 33.0
        };
        tracing::info!(
            "fetching {uncached} CVEs from NVD (about {:.0} s{})",
            uncached as f64 / per_second,
            if nvd_client.has_key() {
                ""
            } else {
                "; set NVD_API_KEY to go 10× faster"
            }
        );
    }

    let results: Vec<(String, Fetched)> = stream::iter(ids.iter().cloned())
        .map(|id| async move {
            if let Some(rec) = ctx.cache.get::<CveRecord>(nvd::CVE_NS, &id, nvd::CACHE_TTL) {
                return (id, Fetched::Cached(rec));
            }
            match nvd_client.cve(&id).await {
                Ok(Some(rec)) => {
                    ctx.cache.put(nvd::CVE_NS, &id, &rec);
                    (id, Fetched::Fresh(rec))
                }
                Ok(None) => (id, Fetched::Missing),
                Err(e) => {
                    tracing::debug!("NVD {id}: {e}");
                    (id, Fetched::Failed)
                }
            }
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;

    let (mut cached, mut fresh, mut missing, mut failed) = (0, 0, 0, 0);
    let mut out = HashMap::new();
    for (id, f) in results {
        match f {
            Fetched::Cached(r) => {
                cached += 1;
                out.insert(id, r);
            }
            Fetched::Fresh(r) => {
                fresh += 1;
                out.insert(id, r);
            }
            Fetched::Missing => missing += 1,
            Fetched::Failed => failed += 1,
        }
    }
    ctx.coverage.record(
        "CVE details (NVD)",
        if failed == 0 { Outcome::Ok } else { Outcome::Partial },
        format!(
            "{} CVEs: {cached} cached, {fresh} fetched, {missing} unknown or rejected, {failed} failed{}",
            ids.len(),
            if nvd_client.has_key() { "" } else { " (no NVD API key: slower)" }
        ),
    );
    out
}
