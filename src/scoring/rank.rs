//! Deterministic ranking of findings, most critical first:
//! 1. actively exploited (CISA KEV) first,
//! 2. public exploit available,
//! 3. score (0–10),
//! 4. confidence,
//! 5. highest EPSS,
//! 6. affects a primary asset (apex, www, mail),
//! 7. number of affected assets,
//! 8. rule key and title (stable tie-break).

use std::cmp::Ordering;

use crate::model::{Finding, Inventory};

pub fn rank(findings: &mut [Finding], inv: &Inventory) {
    findings.sort_by(|a, b| compare(a, b, inv));
}

fn compare(a: &Finding, b: &Finding, inv: &Inventory) -> Ordering {
    let kev = |f: &Finding| f.vuln.as_ref().is_some_and(|v| v.open_kev_count() > 0);
    let exploit = |f: &Finding| f.vuln.as_ref().is_some_and(|v| v.exploit_count() > 0);
    let epss = |f: &Finding| f.vuln.as_ref().map(|v| v.max_epss()).unwrap_or(0.0);
    let primary = |f: &Finding| f.assets.iter().any(|a| inv.is_primary_asset(a));

    kev(b)
        .cmp(&kev(a))
        .then(exploit(b).cmp(&exploit(a)))
        .then(b.score.total_cmp(&a.score))
        .then(b.confidence.cmp(&a.confidence))
        .then(epss(b).total_cmp(&epss(a)))
        .then(primary(b).cmp(&primary(a)))
        .then(b.assets.len().cmp(&a.assets.len()))
        .then(a.rule.key().cmp(b.rule.key()))
        .then(a.title.cmp(&b.title))
}
