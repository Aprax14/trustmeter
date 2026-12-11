//! The scan pipeline, stage by stage:
//! discovery → DNS → IP intelligence → services (nmap | InternetDB) →
//! checks → vulnerabilities → scoring → report.

use std::path::PathBuf;

use anyhow::bail;
use jiff::Timestamp;

use crate::active_scan;
use crate::checks;
use crate::cli::ScanArgs;
use crate::context::{ApiKeys, ScanContext, ScanMode, Settings};
use crate::discovery;
use crate::dns::{self, DnsClient};
use crate::ip_intel;
use crate::model::Coverage;
use crate::net::{DiskCache, HttpClients};
use crate::related;
use crate::report::{self, ScanResult};
use crate::scoring::{self, RuleBook};
use crate::vulns;

pub async fn run(args: ScanArgs) -> anyhow::Result<()> {
    let domains = normalize_domains(&args.domains)?;
    let book = RuleBook::load(args.rules.as_deref())?;
    let mode = if args.active {
        ScanMode::Active
    } else {
        ScanMode::Passive
    };
    let started_at = Timestamp::now();
    let out_dir = args.out.unwrap_or_else(|| {
        let name = match domains.len() {
            1 => domains[0].clone(),
            n => format!("{}+{}", domains[0], n - 1),
        };
        let parent = PathBuf::from("reports").join(args.tag.unwrap_or_default());
        parent.join(format!("{name}-{}", started_at.strftime("%Y%m%d-%H%M%S")))
    });

    let ctx = ScanContext {
        mode,
        http: HttpClients::new()?,
        dns: DnsClient::system()?,
        cache: DiskCache::new(!args.no_cache),
        keys: ApiKeys {
            nvd: non_empty(args.nvd_api_key),
            ctlogs: non_empty(args.ctlogs_api_key),
        },
        settings: Settings {
            max_hosts: args.max_hosts,
            concurrency: args.concurrency.max(1),
            nmap_ports: args.ports,
            exploitdb_path: args.exploitdb_path,
        },
        coverage: Coverage::default(),
    };
    tracing::info!(
        "scanning {} in {} mode",
        domains.join(", "),
        ctx.mode.label()
    );
    tracing::info!(
        "NVD API key: {}",
        if ctx.keys.nvd.is_some() {
            "set (50 requests / 30 s)"
        } else {
            "not set (5 requests / 30 s): add NVD_API_KEY to .env"
        }
    );

    tracing::info!("[1/7] discovering subdomains from CT logs");
    let mut inv = discovery::discover(&ctx, &domains).await;

    tracing::info!("[2/7] resolving {} hostnames", inv.hosts.len());
    dns::resolve::resolve_inventory(&ctx, &mut inv).await;

    tracing::info!("[3/7] IP intelligence for {} IPs", inv.ips.len());
    ip_intel::enrich(&ctx, &mut inv).await;

    tracing::info!(
        "[4/7] services ({})",
        if ctx.mode.is_active() {
            "nmap"
        } else {
            "Shodan InternetDB"
        }
    );
    active_scan::collect_services(&ctx, &mut inv).await;

    tracing::info!("[5/7] security checks (TLS, web, email, DNS, takeover, exposure, reputation)");
    let (reports, mut findings) = checks::run_all(&ctx, &inv).await;

    tracing::info!("[6/7] known vulnerabilities (NVD, CISA KEV, FIRST EPSS, Exploit-DB)");
    findings.extend(vulns::assess(&ctx, &inv, &reports.web.probes, started_at).await);
    let related_domains = related::from_homepages(&inv, &reports.web.probes);

    tracing::info!("[7/7] scoring and writing the report");
    let scored = scoring::score_all(&book, &inv, findings, started_at);

    let result = ScanResult {
        tool_version: env!("CARGO_PKG_VERSION"),
        mode: ctx.mode.clone(),
        started_at,
        finished_at: Timestamp::now(),
        grade: scored.grade,
        findings: scored.findings,
        inventory: inv,
        related_domains,
        checks: reports,
        coverage: ctx.coverage.snapshot(),
    };
    let written = report::write(&result, &out_dir)?;

    println!(
        "\nGrade {:?} ({} / 100) for {} — {} findings",
        result.grade.grade,
        result.grade.score,
        result.inventory.domains.join(", "),
        result.findings.len()
    );
    println!("Report: {}", written.markdown.display());
    println!("Raw data: {}", written.json.display());
    Ok(())
}

/// An empty key (e.g. `NVD_API_KEY=` in `.env`) counts as no key.
fn non_empty(key: Option<String>) -> Option<String> {
    key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

/// Normalise every domain, drop empty entries and duplicates (order kept).
fn normalize_domains(inputs: &[String]) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for input in inputs.iter().filter(|d| !d.trim().is_empty()) {
        let d = normalize_domain(input)?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        bail!("no domain given");
    }
    Ok(out)
}

/// Accept "Example.COM", "https://example.com/path" or "example.com." and
/// return "example.com".
fn normalize_domain(input: &str) -> anyhow::Result<String> {
    let s = input.trim().to_ascii_lowercase();
    let s = s.split("://").last().unwrap_or(&s);
    let s = s.split('/').next().unwrap_or(s).trim_end_matches('.');
    let valid = s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    if !valid {
        bail!("`{input}` is not a valid domain name");
    }
    Ok(s.to_string())
}

#[cfg(test)]
mod tests {
    use super::normalize_domains;

    #[test]
    fn normalizes_domain_lists() {
        let input: Vec<String> = ["https://Example.COM/x", " example.com. ", "", "example.net"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            normalize_domains(&input).unwrap(),
            ["example.com", "example.net"]
        );
        for bad in ["not a domain", "localhost", ""] {
            assert!(normalize_domains(&[bad.to_string()]).is_err(), "{bad:?}");
        }
    }
}
