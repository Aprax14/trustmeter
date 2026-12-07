//! Web: HTTPS enforcement, security headers, cookie flags, version banners,
//! admin interfaces and directory listings visible on the home page,
//! security.txt.
//! Only ordinary GET requests, as any visitor would make: `/` on every host
//! (HTTP and HTTPS) and `/.well-known/security.txt` on each partner domain.

mod assess;
mod cookies;
mod probe;

use std::collections::BTreeMap;

use futures::{StreamExt, stream};
use serde::Serialize;

use crate::context::ScanContext;
use crate::model::{Finding, Inventory, Outcome, RuleId};

pub use probe::{WebProbe, get as probe_get};

#[derive(Debug, Serialize)]
pub struct WebReport {
    pub probes: Vec<WebProbe>,
    /// security.txt content per partner domain (None = not published).
    pub security_txt: BTreeMap<String, Option<String>>,
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

impl WebReport {
    /// Base URLs that answered, for the exposed-file probes (active mode).
    pub fn live_bases(&self) -> Vec<(String, String)> {
        self.probes
            .iter()
            .filter_map(|p| {
                if p.https.is_some() {
                    Some((p.host.clone(), format!("https://{}", p.host)))
                } else {
                    p.http
                        .as_ref()
                        .map(|_| (p.host.clone(), format!("http://{}", p.host)))
                }
            })
            .collect()
    }
}

pub async fn run(ctx: &ScanContext, inv: &Inventory) -> WebReport {
    let hosts: Vec<String> = inv.resolved_hosts().map(|h| h.name.clone()).collect();
    let probes: Vec<WebProbe> = stream::iter(hosts)
        .map(|host| async move {
            let limit = if is_homepage(inv, &host) {
                probe::HOMEPAGE_BODY_LIMIT
            } else {
                probe::DEFAULT_BODY_LIMIT
            };
            probe::probe(&ctx.http.probe, &host, limit).await
        })
        .buffer_unordered(ctx.settings.concurrency)
        .collect()
        .await;

    let mut security_txt = BTreeMap::new();
    for domain in &inv.domains {
        let found = probe::fetch_security_txt(&ctx.http.probe, domain).await;
        security_txt.insert(domain.clone(), found);
    }

    let mut findings = assess::assess(&probes);
    for (domain, found) in &security_txt {
        if found.is_none() {
            findings.push(
                Finding::new(RuleId::SecurityTxtMissing, domain)
                    .with_evidence(format!(
                        "https://{domain}/.well-known/security.txt not found"
                    ))
                    .with_reference("https://www.rfc-editor.org/rfc/rfc9116"),
            );
        }
    }

    let answering = probes
        .iter()
        .filter(|p| p.http.is_some() || p.https.is_some())
        .count();
    ctx.coverage.record(
        "Web probes",
        Outcome::Ok,
        format!("{answering}/{} hosts answer HTTP(S)", probes.len()),
    );
    WebReport {
        probes,
        security_txt,
        findings,
    }
}

/// The partner's own home pages: each domain and its www.
pub fn is_homepage(inv: &Inventory, host: &str) -> bool {
    inv.domains
        .iter()
        .any(|d| host == d || host == format!("www.{d}"))
}
