//! Security checks. Each submodule examines one area and returns typed
//! observations plus unscored findings; scoring happens later.

pub mod context;
pub mod dns_hygiene;
pub mod email;
pub mod exposure;
pub mod reputation;
pub mod takeover;
pub mod tls;
pub mod web;

use serde::Serialize;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory};

/// Observations from all checks (serialised into the raw JSON output).
#[derive(Debug, Serialize)]
pub struct CheckReports {
    pub tls: tls::TlsReport,
    pub web: web::WebReport,
    /// One entry per partner domain.
    pub email: Vec<email::EmailReport>,
    /// One entry per partner domain.
    pub dns: Vec<dns_hygiene::DnsHygieneReport>,
}

pub async fn run_all(ctx: &ScanContext, inv: &Inventory) -> (CheckReports, Vec<Finding>) {
    let (mut tls, mut web, mut email, mut dns, reputation) = tokio::join!(
        tls::run(ctx, inv),
        web::run(ctx, inv),
        email::run(ctx, inv),
        dns_hygiene::run(ctx, inv),
        reputation::run(ctx, inv),
    );
    // These reuse what the web check fetched.
    let takeover = takeover::run(ctx, inv, &web.probes).await;
    let exposure = exposure::run(ctx, inv, &web.live_bases()).await;

    let mut findings = Vec::new();
    findings.append(&mut tls.findings);
    findings.append(&mut web.findings);
    for report in &mut email {
        findings.append(&mut report.findings);
    }
    for report in &mut dns {
        findings.append(&mut report.findings);
    }
    findings.extend(takeover);
    findings.extend(reputation);
    findings.extend(exposure);
    findings.extend(context::run(inv));

    (
        CheckReports {
            tls,
            web,
            email,
            dns,
        },
        findings,
    )
}
