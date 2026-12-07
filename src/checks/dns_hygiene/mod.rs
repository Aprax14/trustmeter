//! DNS and domain hygiene of each partner domain: DNSSEC, CAA, nameserver
//! redundancy, zone transfer (active only) and registration (RDAP).

mod axfr;
mod nameservers;
mod records;
mod registration;

use futures::future::join_all;
use serde::Serialize;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory, Outcome, RuleId};

pub use registration::Registration;

#[derive(Debug, Serialize)]
pub struct DnsHygieneReport {
    pub domain: String,
    pub dnssec: Option<bool>,
    pub caa: Vec<String>,
    pub nameservers: Vec<nameservers::NameServer>,
    pub zone_transfer_open: Vec<String>,
    pub registration: Option<Registration>,
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

/// DNS hygiene checks for every partner domain.
pub async fn run(ctx: &ScanContext, inv: &Inventory) -> Vec<DnsHygieneReport> {
    join_all(inv.domains.iter().map(|d| run_domain(ctx, inv, d))).await
}

async fn run_domain(ctx: &ScanContext, inv: &Inventory, domain: &str) -> DnsHygieneReport {
    let (dnssec, caa, ns, registration) = tokio::join!(
        records::dnssec(&ctx.dns, domain),
        records::caa(&ctx.dns, domain),
        nameservers::check(&ctx.dns, domain),
        registration::lookup(ctx, domain),
    );

    let mut findings = Vec::new();
    findings.extend(dnssec.findings);
    findings.extend(caa.findings);
    findings.extend(ns.findings);

    let zone_transfer_open = if ctx.mode.is_active() {
        let names: Vec<String> = ns.servers.iter().map(|s| s.name.clone()).collect();
        let open = axfr::test(domain, &names).await;
        for server in &open {
            findings.push(
                Finding::new(RuleId::ZoneTransferAllowed, domain)
                    .with_evidence(format!("dig AXFR {domain} @{server} returned the zone")),
            );
        }
        ctx.coverage.record(
            format!("Zone transfer ({domain})"),
            Outcome::Ok,
            format!("{} nameservers tested", names.len()),
        );
        open
    } else {
        ctx.coverage.record(
            format!("Zone transfer ({domain})"),
            Outcome::Skipped,
            "passive mode",
        );
        Vec::new()
    };

    let registration = match registration {
        Ok(reg) => {
            findings.extend(registration::assess(domain, &reg));
            ctx.coverage.record(
                format!("Domain registration ({domain})"),
                Outcome::Ok,
                reg.summary(),
            );
            Some(reg)
        }
        Err(e) => {
            ctx.coverage.record(
                format!("Domain registration ({domain})"),
                Outcome::Skipped,
                e.to_string(),
            );
            None
        }
    };

    if inv.wildcard_domains.contains(domain) {
        findings.push(
            Finding::new(RuleId::WildcardDns, domain)
                .with_evidence(format!("random names under {domain} resolve")),
        );
    }

    DnsHygieneReport {
        domain: domain.to_string(),
        dnssec: dnssec.enabled,
        caa: caa.records,
        nameservers: ns.servers,
        zone_transfer_open,
        registration,
        findings,
    }
}
