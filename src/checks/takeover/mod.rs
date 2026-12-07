//! Dangling CNAMEs and subdomain takeover: a CNAME pointing at a cloud
//! resource that no longer exists can be claimed by anyone.
//!
//! Without the fingerprints (source and cache unavailable) only dangling
//! CNAMEs are reported, and the coverage log says so.

mod fingerprints;

use std::collections::HashMap;

use super::web::WebProbe;
use crate::context::ScanContext;
use crate::model::{Confidence, Finding, HostRecord, Inventory, Outcome, ResolveStatus, RuleId};
use fingerprints::Fingerprint;

/// `pages`: home pages already fetched by the web check, reused here to
/// look for "unclaimed resource" fingerprints without new requests.
pub async fn run(ctx: &ScanContext, inv: &Inventory, pages: &[WebProbe]) -> Vec<Finding> {
    let (fingerprints, outcome, note) = match fingerprints::load(ctx).await {
        Ok(l) => {
            let note = format!(
                "{} fingerprints from can-i-take-over-xyz ({})",
                l.fingerprints.len(),
                l.origin
            );
            (l.fingerprints, Outcome::Ok, note)
        }
        Err(e) => (
            Vec::new(),
            Outcome::Partial,
            format!(
                "fingerprints unavailable ({e}): only dangling CNAMEs checked, not takeover of claimable services"
            ),
        ),
    };
    let pages: HashMap<&str, &WebProbe> = pages.iter().map(|p| (p.host.as_str(), p)).collect();
    let with_cname: Vec<&HostRecord> = inv
        .hosts
        .values()
        .filter(|h| !h.cname_chain.is_empty())
        .collect();
    let findings = with_cname
        .iter()
        .filter_map(|host| check_host(host, pages.get(host.name.as_str()).copied(), &fingerprints))
        .collect();
    ctx.coverage.record(
        "Subdomain takeover",
        outcome,
        format!("{} CNAMEs checked; {note}", with_cname.len()),
    );
    findings
}

fn check_host(
    host: &HostRecord,
    page: Option<&WebProbe>,
    fingerprints: &[Fingerprint],
) -> Option<Finding> {
    let target = host.cname_chain.last()?;
    let service = fingerprints.iter().find(|f| f.matches(target));
    let chain = format!("{} → {}", host.name, host.cname_chain.join(" → "));

    match (&host.status, service) {
        (ResolveStatus::NxDomain | ResolveStatus::NoAddress, Some(fp))
            if fp.nxdomain_vulnerable =>
        {
            Some(
                Finding::new(RuleId::SubdomainTakeover, &host.name)
                    .with_confidence(Confidence::Likely)
                    .with_evidence(format!("{chain} ({}): target does not resolve", fp.service))
                    .with_reference("https://github.com/EdOverflow/can-i-take-over-xyz"),
            )
        }
        (ResolveStatus::NxDomain, _) => Some(
            Finding::new(RuleId::DanglingCname, &host.name)
                .with_evidence(format!("{chain}: target does not exist (NXDOMAIN)")),
        ),
        (ResolveStatus::Resolved, Some(fp)) => body_fingerprint(page?, fp).map(|evidence| {
            Finding::new(RuleId::SubdomainTakeover, &host.name)
                .with_confidence(Confidence::Likely)
                .with_evidence(format!("{chain} ({}): {evidence}", fp.service))
                .with_reference("https://github.com/EdOverflow/can-i-take-over-xyz")
        }),
        _ => None,
    }
}

fn body_fingerprint(page: &WebProbe, fp: &Fingerprint) -> Option<String> {
    let pattern = fp.body.as_ref()?;
    [page.https.as_ref(), page.http.as_ref()]
        .into_iter()
        .flatten()
        .find_map(|resp| pattern.find(&resp.body_head))
        .map(|m| {
            let text: String = m.as_str().chars().take(120).collect();
            format!("page contains \"{text}\"")
        })
}
