//! Per-IP enrichment: network owner (RIPEstat) and Shodan InternetDB (open
//! ports, CPEs, tags and CVEs already observed by Shodan).

mod internetdb;
mod ripestat;

use futures::{StreamExt, stream};

use crate::context::ScanContext;
use crate::model::{Inventory, Outcome};

pub use internetdb::services_from_intel;

pub async fn enrich(ctx: &ScanContext, inv: &mut Inventory) {
    let ips: Vec<_> = inv.ips.keys().copied().collect();

    let results: Vec<_> = stream::iter(ips)
        .map(|ip| async move {
            let (net, intel) = tokio::join!(ripestat::lookup(ctx, ip), internetdb::lookup(ctx, ip));
            (ip, net, intel)
        })
        .buffer_unordered(ctx.settings.concurrency.min(6))
        .collect()
        .await;

    let (mut mapped, mut idb_ok, mut idb_err) = (0, 0, 0);
    for (ip, net, intel) in results {
        let Some(rec) = inv.ips.get_mut(&ip) else {
            continue;
        };
        match net {
            Ok(n) => {
                mapped += 1;
                rec.network = Some(n);
            }
            Err(e) => tracing::debug!("RIPEstat {ip}: {e}"),
        }
        match intel {
            Ok(data) => {
                idb_ok += 1;
                rec.intel = data;
            }
            Err(e) => {
                idb_err += 1;
                tracing::debug!("InternetDB {ip}: {e}");
            }
        }
    }

    let total = inv.ips.len();
    ctx.coverage.record(
        "IP owner (RIPEstat)",
        if mapped == total {
            Outcome::Ok
        } else {
            Outcome::Partial
        },
        format!("{mapped}/{total} IPs mapped to a network"),
    );
    ctx.coverage.record(
        "Shodan InternetDB",
        if idb_err == 0 {
            Outcome::Ok
        } else {
            Outcome::Partial
        },
        format!("{idb_ok}/{total} IPs queried ({idb_err} errors)"),
    );
}
