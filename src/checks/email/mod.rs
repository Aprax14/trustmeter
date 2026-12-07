//! Email authentication and transport security of each partner domain:
//! SPF, DMARC, DKIM, MTA-STS and TLS-RPT. Weak settings let attackers send
//! convincing mail in the partner's name (invoice fraud, phishing).

mod dkim;
mod dmarc;
mod spf;
mod transport;

use futures::future::join_all;
use serde::Serialize;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory, Outcome};

#[derive(Debug, Serialize)]
pub struct EmailReport {
    pub domain: String,
    pub mail_hosts: Vec<String>,
    pub spf: Vec<String>,
    pub spf_lookups: Option<usize>,
    pub dmarc: Option<String>,
    pub dkim_selectors: Vec<String>,
    pub mta_sts: Option<String>,
    pub tls_rpt: Option<String>,
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

/// Email checks for every partner domain.
pub async fn run(ctx: &ScanContext, inv: &Inventory) -> Vec<EmailReport> {
    join_all(inv.domains.iter().map(|d| run_domain(ctx, inv, d))).await
}

async fn run_domain(ctx: &ScanContext, inv: &Inventory, domain: &str) -> EmailReport {
    let mail_hosts: Vec<String> = inv
        .mail_hosts
        .get(domain)
        .map(|m| m.iter().cloned().collect())
        .unwrap_or_default();
    let receives_mail = !mail_hosts.is_empty();

    let (spf, dmarc, dkim, transport) = tokio::join!(
        spf::check(&ctx.dns, domain),
        dmarc::check(&ctx.dns, domain),
        dkim::check(&ctx.dns, domain),
        transport::check(ctx, domain, receives_mail),
    );

    let mut findings = Vec::new();
    findings.extend(spf.findings);
    findings.extend(dmarc.findings);
    findings.extend(dkim.findings);
    findings.extend(transport.findings);

    ctx.coverage.record(
        format!("Email security ({domain})"),
        Outcome::Ok,
        format!(
            "MX: {}; DKIM selectors found: {}",
            if receives_mail {
                mail_hosts.join(", ")
            } else {
                "none".into()
            },
            if dkim.selectors.is_empty() {
                "none".into()
            } else {
                dkim.selectors.join(", ")
            }
        ),
    );

    EmailReport {
        domain: domain.to_string(),
        mail_hosts,
        spf: spf.records,
        spf_lookups: spf.lookups,
        dmarc: dmarc.record,
        dkim_selectors: dkim.selectors,
        mta_sts: transport.mta_sts,
        tls_rpt: transport.tls_rpt,
        findings,
    }
}
