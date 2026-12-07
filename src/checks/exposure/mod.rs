//! Network exposure: risky services reachable from the Internet, hosts
//! flagged by Shodan (end-of-life software, compromise) and, in active mode,
//! sensitive files on web servers.

mod catalog;
mod ports;
mod sensitive_files;
mod tags;

/// Ports of the risky-service catalog, which nmap always scans.
pub use catalog::all_ports as risky_ports;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory, Outcome};

pub async fn run(
    ctx: &ScanContext,
    inv: &Inventory,
    web_bases: &[(String, String)],
) -> Vec<Finding> {
    let mut findings = ports::assess(inv);
    findings.extend(tags::assess(inv));

    if ctx.mode.is_active() {
        let (found, probed) = sensitive_files::probe(ctx, web_bases).await;
        ctx.coverage.record(
            "Exposed files",
            Outcome::Ok,
            format!("{probed} web hosts probed"),
        );
        findings.extend(found);
    } else {
        ctx.coverage
            .record("Exposed files", Outcome::Skipped, "passive mode");
    }
    findings
}
