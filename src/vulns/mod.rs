//! Known-vulnerability assessment:
//! 1. collect product/version evidence (InternetDB CVEs, nmap CPEs, HTTP banners),
//! 2. fetch CVE details from NVD (rate-limited, cached), CISA KEV status
//!    and FIRST EPSS from their official feeds,
//! 3. add public exploits from Exploit-DB,
//! 4. where a banner shows a Debian/Ubuntu package, settle each CVE with
//!    the distribution's security data (backports, see `distro`),
//! 5. group by product into `VulnerableSoftware` findings.

mod candidates;
pub mod cpe;
mod distro;
mod epss;
mod exploitdb;
mod group;
mod kev;
mod nvd;
mod product_map;
mod product_resolver;
mod records;
mod vercmp;

use std::collections::{BTreeSet, HashMap};

use jiff::Timestamp;

use crate::checks::web::WebProbe;
use crate::context::ScanContext;
use crate::model::vuln::EnrichedCve;
use crate::model::{Finding, Inventory, Outcome};

pub async fn assess(
    ctx: &ScanContext,
    inv: &Inventory,
    web: &[WebProbe],
    scanned_at: Timestamp,
) -> Vec<Finding> {
    let nvd_client = nvd::NvdClient::new(ctx);
    let mut products = product_map::ProductMap::load();
    let (candidates, resolved) =
        candidates::collect(ctx, &nvd_client, inv, web, &mut products).await;
    record_product_map(ctx, &products, &resolved);

    let ids: BTreeSet<String> = candidates
        .iter()
        .flat_map(|c| c.cve_ids.iter().cloned())
        .collect();
    if ids.is_empty() {
        ctx.coverage
            .record("CVE enrichment", Outcome::Ok, "no CVE candidates found");
        return Vec::new();
    }
    let ids: Vec<String> = ids.into_iter().collect();

    let (mut records, kev, epss) = tokio::join!(
        records::fetch_all(ctx, &nvd_client, &ids),
        kev::load(ctx),
        epss::load(ctx, &ids),
    );
    let kev = kev.unwrap_or_else(|e| {
        ctx.coverage
            .record("CISA KEV", Outcome::Failed, e.to_string());
        HashMap::new()
    });
    if !kev.is_empty() {
        ctx.coverage.record(
            "CISA KEV",
            Outcome::Ok,
            format!("{} catalog entries", kev.len()),
        );
    }
    let epss = epss.unwrap_or_else(|e| {
        ctx.coverage
            .record("FIRST EPSS", Outcome::Failed, e.to_string());
        HashMap::new()
    });
    if !epss.is_empty() {
        ctx.coverage.record(
            "FIRST EPSS",
            Outcome::Ok,
            format!("{} CVEs scored", epss.len()),
        );
    }
    for (id, rec) in records.iter_mut() {
        rec.kev = kev.get(id).cloned();
        rec.epss = epss.get(id).copied();
    }
    let candidates =
        candidates::share_distro_evidence(candidates::split_internetdb(candidates, &records));
    let assessments = distro::assess(ctx, &candidates, &records, scanned_at).await;
    let exploits = match exploitdb::load(&ctx.settings.exploitdb_path) {
        Ok(idx) => {
            ctx.coverage.record(
                "Exploit-DB",
                Outcome::Ok,
                format!("{} CVEs with public exploits indexed", idx.len()),
            );
            idx
        }
        Err(e) => {
            ctx.coverage.record(
                "Exploit-DB",
                Outcome::Failed,
                format!(
                    "{}: {e} (install the exploitdb package or pass --exploitdb-path)",
                    ctx.settings.exploitdb_path.display()
                ),
            );
            HashMap::new()
        }
    };

    let enriched: HashMap<String, EnrichedCve> = records
        .into_iter()
        .map(|(id, cve)| {
            let e = EnrichedCve {
                exploits: exploits.get(&id).cloned().unwrap_or_default(),
                distro: None,
                adjusted_score: 0.0,
                cve,
            };
            (id, e)
        })
        .collect();

    let mut findings = group::into_findings(&candidates, &assessments, &enriched);
    findings.extend(distro::eol_findings(&candidates, &assessments));
    findings
}

/// Coverage entry for product names found in HTTP headers: what was mapped
/// automatically, what still needs a human, and whether the file was saved.
fn record_product_map(
    ctx: &ScanContext,
    products: &product_map::ProductMap,
    resolved: &product_resolver::ResolveReport,
) {
    let mut notes: Vec<String> = Vec::new();
    if !resolved.mapped.is_empty() {
        let list: Vec<String> = resolved
            .mapped
            .iter()
            .map(|(n, vp)| format!("{n} → {vp}"))
            .collect();
        notes.push(format!(
            "mapped automatically via the NVD dictionary (review in git diff): {}",
            list.join(", ")
        ));
    }
    let unreviewed = products.unreviewed_seen();
    if !unreviewed.is_empty() {
        notes.push(format!(
            "not mapped, so their CVEs were not checked: {}",
            unreviewed.join(", ")
        ));
    }
    for (name, candidates) in &resolved.ambiguous {
        notes.push(format!(
            "{name}: several official names possible ({}), choose one in the file",
            candidates.join(", ")
        ));
    }
    if !resolved.not_found.is_empty() {
        notes.push(format!(
            "no official name found for: {}",
            resolved.not_found.join(", ")
        ));
    }
    if !resolved.failed.is_empty() {
        notes.push(format!(
            "lookup failed, retried next scan: {}",
            resolved.failed.join(", ")
        ));
    }
    if !resolved.deferred.is_empty() {
        notes.push(format!(
            "not looked up in this scan (limit of {} new names, or an earlier lookup failed), resolved next scan: {}",
            product_resolver::MAX_NEW_NAMES_PER_SCAN,
            resolved.deferred.join(", ")
        ));
    }
    match products.save() {
        product_map::SaveOutcome::NothingNew => {}
        product_map::SaveOutcome::Saved { path, added } => {
            notes.push(format!("{} updated: {}", path.display(), added.join(", ")))
        }
        product_map::SaveOutcome::NotWritable { reason, added } => {
            notes.push(format!("could not save {} ({reason})", added.join(", ")))
        }
    }
    let outcome = if unreviewed.is_empty() {
        Outcome::Ok
    } else {
        Outcome::Partial
    };
    let detail = if notes.is_empty() {
        "every product name found in HTTP headers is mapped".to_string()
    } else {
        notes.join("; ")
    };
    ctx.coverage.record(
        "HTTP header products (data/product_map.json)",
        outcome,
        detail,
    );
}
