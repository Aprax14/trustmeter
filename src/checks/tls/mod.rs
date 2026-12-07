//! TLS: certificate validity/trust/strength for every HTTPS host (both
//! modes) and protocol/cipher weaknesses from nmap (active mode).

mod assess;
mod cert;
mod probe;

use futures::{StreamExt, stream};
use serde::Serialize;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory, Outcome};

pub use probe::CertProbe;

#[derive(Debug, Serialize)]
pub struct TlsReport {
    pub probes: Vec<CertProbe>,
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

pub async fn run(ctx: &ScanContext, inv: &Inventory) -> TlsReport {
    let mut targets: Vec<(String, u16)> = inv
        .resolved_hosts()
        .map(|h| (h.name.clone(), 443))
        .collect();

    // Extra TLS ports found by nmap, probed with the IP's first hostname as SNI.
    for rec in inv.ips.values() {
        let Some(host) = rec.hostnames.iter().next() else {
            continue;
        };
        for svc in rec.services.iter().filter(|s| s.tls && s.port != 443) {
            targets.push((host.clone(), svc.port));
        }
    }
    targets.sort();
    targets.dedup();

    let probes: Vec<CertProbe> = stream::iter(targets)
        .map(|(host, port)| async move { probe::probe(&host, port).await })
        .buffer_unordered(ctx.settings.concurrency)
        .filter_map(|p| async move { p })
        .collect()
        .await;

    let mut findings = assess::certificates(&probes);
    findings.extend(assess::protocols(inv));

    ctx.coverage.record(
        "TLS certificates",
        Outcome::Ok,
        format!("{} TLS endpoints inspected", probes.len()),
    );
    TlsReport { probes, findings }
}
