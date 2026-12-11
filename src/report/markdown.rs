//! Markdown report, written for a reader deciding whether to onboard a
//! partner: verdict first, ranked findings, then evidence and method.

use std::fmt::Write;

use super::ScanResult;
use crate::context::ScanMode;
use crate::model::vuln::{VulnGroup, days_between};
use crate::model::{Category, Finding, Inventory, NmapStatus, PortSource, ResolveStatus, Severity};

const TOP_N: usize = 10;
const MAX_ASSETS: usize = 15;
const MAX_EVIDENCE: usize = 12;
const MAX_CVES: usize = 15;

pub fn render(r: &ScanResult) -> String {
    let mut md = String::new();
    header(&mut md, r);
    summary(&mut md, r);
    nis2(&mut md, r);
    details(&mut md, r);
    informational(&mut md, r);
    inventory(&mut md, r);
    coverage(&mut md, r);
    methodology(&mut md, r);
    md
}

fn header(md: &mut String, r: &ScanResult) {
    let g = &r.grade;
    let live = r.inventory.resolved_hosts().count();
    let counts = Severity::DESCENDING
        .iter()
        .map(|s| {
            format!(
                "{} {}",
                s.badge(),
                g.severity_counts.get(s).copied().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join(" · ");
    let mode = match &r.mode {
        ScanMode::Passive => "passive (public sources, no port scanning)".to_string(),
        ScanMode::Active => "active (nmap, zone transfer, exposed-file probes)".to_string(),
    };
    let grade_line = match g.uncapped_grade {
        Some(natural) => format!(
            "**{:?}** — {} / 100 (score alone gives {natural:?}; capped because a CISA KEV vulnerability is present)",
            g.grade, g.score
        ),
        None => format!("**{:?}** — {} / 100", g.grade, g.score),
    };

    let domains = &r.inventory.domains;
    let title = domains
        .iter()
        .map(|d| format!("`{d}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(md, "# Partner security rating — {title}\n");
    let _ = writeln!(md, "| | |\n|---|---|");
    let _ = writeln!(md, "| **Grade** | {grade_line} |");
    let _ = writeln!(md, "| Findings | {counts} |");
    let _ = writeln!(
        md,
        "| Attack surface | {} hostnames discovered, {live} resolve, {} unique IPs |",
        r.inventory.hosts.len(),
        r.inventory.ips.len()
    );
    let _ = writeln!(md, "| Possible related domains | {} |", related_line(r));
    let _ = writeln!(md, "| Mode | {mode} |");
    let _ = writeln!(
        md,
        "| **Port & version data** | {} |",
        port_data_line(&r.inventory)
    );
    let _ = writeln!(
        md,
        "| Scan time | {} → {} (UTC) |",
        r.started_at.strftime("%Y-%m-%d %H:%M"),
        r.finished_at.strftime("%H:%M")
    );
    let _ = writeln!(
        md,
        "| Tool | trustmeter {} · rules: {} |\n",
        r.tool_version, g.rules_source
    );
    let _ = writeln!(
        md,
        "{}> External view only: this report shows what anyone on the Internet can observe. It does not \
         replace the partner's own evidence (certifications, audits, questionnaires) required for a NIS2 \
         supply-chain assessment. Findings marked *version match* or *unverified* need confirmation from the partner.\n",
        staleness_warning(&r.inventory)
    );
}

/// Other domains linked from the partner's home pages, as a suggestion.
fn related_line(r: &ScanResult) -> String {
    if r.related_domains.is_empty() {
        return "none linked from the home pages".to_string();
    }
    let list: Vec<&str> = r
        .related_domains
        .iter()
        .map(|d| d.domain.as_str())
        .collect();
    format!(
        "{} — linked from the home page, **not scanned**: verify they belong to the partner \
         before adding them to the domain list",
        list.join(", ")
    )
}

/// Where open ports and versions come from, so the reader knows whether
/// they reflect the current state (nmap, this run) or possibly stale
/// third-party data (Shodan, scan date unknown).
fn port_data_line(inv: &Inventory) -> String {
    let total = inv.ips.len();
    let nmap = inv.ips_with_port_source(PortSource::Nmap);
    let fallback = inv.ips_with_port_source(PortSource::InternetDbFallback);
    let none = inv.ips_with_port_source(PortSource::None);
    let no_data = match none {
        0 => String::new(),
        1 => "; no port data for 1 IP".to_string(),
        n => format!("; no port data for {n} IPs"),
    };

    match &inv.nmap {
        NmapStatus::NotRun => format!(
            "⚠️ **Shodan InternetDB only** (passive mode): ports and versions from Shodan's last scan, \
             date unknown, may be out of sync with the current state{no_data}"
        ),
        NmapStatus::Failed { error } => format!(
            "❌ **nmap failed** ({}) — ⚠️ all ports and versions from Shodan InternetDB, date unknown, \
             may be out of sync{no_data}",
            cell(error)
        ),
        NmapStatus::Completed {
            finished_at,
            os_detection,
        } => {
            let os = if *os_detection {
                ""
            } else {
                " · OS detection skipped (needs root)"
            };
            if fallback == 0 {
                format!(
                    "✅ **nmap, this run** (finished {} UTC) on {nmap}/{total} IPs — current data{no_data}{os}",
                    finished_at.strftime("%H:%M")
                )
            } else {
                let ips: Vec<String> = inv
                    .ips
                    .values()
                    .filter(|r| r.port_source == PortSource::InternetDbFallback)
                    .map(|r| r.ip.to_string())
                    .collect();
                format!(
                    "**nmap, this run** (finished {} UTC) on {nmap}/{total} IPs · ⚠️ **Shodan fallback** \
                     (date unknown, may be out of sync) on {fallback}: {}{no_data}{os}",
                    finished_at.strftime("%H:%M"),
                    ips.join(", ")
                )
            }
        }
    }
}

/// Extra callout line when any port data comes from Shodan.
fn staleness_warning(inv: &Inventory) -> &'static str {
    let shodan = inv.ips_with_port_source(PortSource::InternetDb)
        + inv.ips_with_port_source(PortSource::InternetDbFallback);
    if shodan > 0 {
        "> ⚠️ Some open ports and software versions come from Shodan InternetDB, whose scan date is \
         unknown: services may have been closed or updated since. Run with `--active` (with the \
         partner's permission) for current data.\n>\n"
    } else {
        ""
    }
}

fn summary(md: &mut String, r: &ScanResult) {
    let ranked: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity > Severity::Info)
        .collect();
    let _ = writeln!(md, "## Most critical findings\n");
    if ranked.is_empty() {
        let _ = writeln!(md, "No findings above informational level.\n");
        return;
    }
    let _ = writeln!(
        md,
        "| # | Severity | Score | Finding | Affected | Confidence |\n|---|---|---|---|---|---|"
    );
    for (i, f) in ranked.iter().take(TOP_N).enumerate() {
        let _ = writeln!(
            md,
            "| {} | {} | {:.1} | [{}](#f{}) | {} | {} |",
            i + 1,
            f.severity.badge(),
            f.score,
            cell(&f.title),
            i + 1,
            assets_short(f),
            f.confidence.label()
        );
    }
    if ranked.len() > TOP_N {
        let _ = writeln!(md, "\n…and {} more below.", ranked.len() - TOP_N);
    }
    md.push('\n');
}

fn nis2(md: &mut String, r: &ScanResult) {
    let _ = writeln!(md, "## NIS2 Art. 21 view\n");
    let _ = writeln!(
        md,
        "| Area | NIS2 measure (external evidence) | Findings | Worst | Grade penalty |\n|---|---|---|---|---|"
    );
    for cp in &r.grade.categories {
        let in_cat: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|f| f.category == cp.category)
            .collect();
        let worst = in_cat
            .iter()
            .map(|f| f.severity)
            .max()
            .map(|s| s.badge())
            .unwrap_or("—");
        let penalty = if cp.category == Category::Context {
            "informational".to_string()
        } else {
            format!("−{} (cap {})", cp.penalty, cp.cap)
        };
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} |",
            cp.category.label(),
            cp.category.nis2_measure(),
            in_cat.len(),
            worst,
            penalty
        );
    }
    md.push('\n');
}

fn details(md: &mut String, r: &ScanResult) {
    let ranked: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity > Severity::Info)
        .collect();
    if ranked.is_empty() {
        return;
    }
    let _ = writeln!(md, "## Findings in detail\n");
    for (i, f) in ranked.iter().enumerate() {
        let _ = writeln!(
            md,
            "<a id=\"f{}\"></a>\n### {}. {} — {}\n",
            i + 1,
            i + 1,
            f.severity.badge(),
            f.title
        );
        let _ = writeln!(
            md,
            "**Score** {:.1}/10 · **Category** {} · **Confidence** {} · **Rule** `{}`\n",
            f.score,
            f.category.label(),
            f.confidence.label(),
            f.rule.key()
        );
        let _ = writeln!(
            md,
            "**Affected ({})**: {}\n",
            f.assets.len(),
            assets_long(f)
        );
        if !f.detail.is_empty() {
            let _ = writeln!(md, "{}\n", f.detail);
        }
        if let Some(group) = &f.vuln {
            cve_table(md, group, r.started_at);
        }
        if !f.evidence.is_empty() {
            let _ = writeln!(md, "**Evidence**\n");
            for e in f.evidence.iter().take(MAX_EVIDENCE) {
                let _ = writeln!(md, "- `{}`", e.replace('`', "'"));
            }
            if f.evidence.len() > MAX_EVIDENCE {
                let _ = writeln!(
                    md,
                    "- … {} more in scan.json",
                    f.evidence.len() - MAX_EVIDENCE
                );
            }
            md.push('\n');
        }
        let _ = writeln!(md, "**Remediation**: {}\n", f.remediation);
        if !f.references.is_empty() {
            let _ = writeln!(md, "**References**: {}\n", f.references.join(" · "));
        }
    }
}

fn cve_table(md: &mut String, g: &VulnGroup, scanned_at: jiff::Timestamp) {
    let distro = g.distro.as_ref().map(|d| d.distro);
    let mut columns = vec![
        "CVE",
        "CVSS",
        "Adjusted",
        "KEV",
        "EPSS",
        "Exploit",
        "Public for",
    ];
    let status_column = distro.map(|d| format!("{d} status"));
    columns.extend(status_column.as_deref());
    columns.push("Summary");
    let _ = writeln!(
        md,
        "| {} |\n|{}",
        columns.join(" | "),
        "---|".repeat(columns.len())
    );
    for c in g.cves.iter().take(MAX_CVES) {
        let cvss = c
            .cve
            .cvss
            .as_ref()
            .map(|s| format!("{:.1} (v{})", s.score, s.version))
            .unwrap_or_else(|| "n/a".into());
        let kev = match &c.cve.kev {
            Some(k) if k.ransomware => format!("✔ {} · ransomware", k.date_added),
            Some(k) => format!("✔ {}", k.date_added),
            None => String::new(),
        };
        let epss = c
            .cve
            .epss
            .map(|e| format!("{:.1}%", e.score * 100.0))
            .unwrap_or_default();
        let exploit = c
            .exploits
            .first()
            .map(|e| format!("[EDB-{}]({})", e.edb_id, e.url()))
            .unwrap_or_default();
        let public_for = c
            .cve
            .published_at()
            .map(|p| format!("{} d", days_between(p, scanned_at)))
            .unwrap_or_default();
        let summary: String = c.cve.description.chars().take(110).collect();
        let status = match (distro, &c.distro) {
            (None, _) => String::new(),
            (Some(_), Some(v)) => format!(
                " {}{} |",
                cell(&v.status.label()),
                v.priority
                    .as_deref()
                    .map(|p| format!(" · priority {p}"))
                    .unwrap_or_default()
            ),
            (Some(_), None) => " |".to_string(),
        };
        let _ = writeln!(
            md,
            "| [{id}](https://nvd.nist.gov/vuln/detail/{id}) | {cvss} | {:.1} | {kev} | {epss} | {exploit} | {public_for} |{status} {}{} |",
            c.adjusted_score,
            cell(&summary),
            if c.cve.description.chars().count() > 110 {
                "…"
            } else {
                ""
            },
            id = c.cve.id,
        );
    }
    if g.cves.len() > MAX_CVES {
        let _ = writeln!(md, "\n{} more CVEs in scan.json.", g.cves.len() - MAX_CVES);
    }
    md.push('\n');
    resolved_list(md, g);
}

/// CVEs listed upstream that the distribution data settled.
fn resolved_list(md: &mut String, g: &VulnGroup) {
    let Some(d) = &g.distro else { return };
    if g.resolved.is_empty() {
        return;
    }
    let items: Vec<String> = g
        .resolved
        .iter()
        .take(MAX_CVES)
        .map(|r| format!("{} ({})", r.id, r.verdict.status.label()))
        .collect();
    let _ = writeln!(
        md,
        "**Fixed by {} backports or not affecting this package ({})**: {}{}\n",
        d.distro,
        g.resolved.len(),
        items.join(", "),
        if g.resolved.len() > MAX_CVES {
            ", … more in scan.json"
        } else {
            ""
        }
    );
}

fn informational(md: &mut String, r: &ScanResult) {
    let info: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Info)
        .collect();
    if info.is_empty() {
        return;
    }
    let _ = writeln!(md, "## Informational\n");
    for f in info {
        let _ = writeln!(
            md,
            "- **{}** ({}) — {}",
            f.title,
            assets_short(f),
            f.evidence.first().map(String::as_str).unwrap_or("")
        );
    }
    md.push('\n');
}

fn inventory(md: &mut String, r: &ScanResult) {
    let inv = &r.inventory;
    let _ = writeln!(md, "## Attack surface\n");

    let _ = writeln!(md, "### Live hosts\n");
    let _ = writeln!(
        md,
        "| Host | Addresses | CNAME | Seen in |\n|---|---|---|---|"
    );
    for h in inv.resolved_hosts() {
        let addrs = h
            .addresses
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let sources = h
            .sources
            .iter()
            .map(|s| s.label())
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} |",
            h.name,
            addrs,
            h.cname_chain.join(" → "),
            sources
        );
    }
    let dead: Vec<&str> = inv
        .hosts
        .values()
        .filter(|h| matches!(h.status, ResolveStatus::NxDomain | ResolveStatus::NoAddress))
        .map(|h| h.name.as_str())
        .collect();
    if !dead.is_empty() {
        let _ = writeln!(md, "\nNot resolving ({}): {}", dead.len(), dead.join(", "));
    }

    let _ = writeln!(md, "\n### IP addresses\n");
    let _ = writeln!(
        md,
        "| IP | Network | Country | Open ports | Ports from | Services | OS |\n|---|---|---|---|---|---|---|"
    );
    for ip in inv.ips.values() {
        let net = ip
            .network
            .as_ref()
            .map(|n| {
                format!(
                    "AS{} {}",
                    n.asn.map(|a| a.to_string()).unwrap_or_else(|| "?".into()),
                    n.as_name.as_deref().unwrap_or("")
                )
            })
            .unwrap_or_default();
        let country = ip
            .network
            .as_ref()
            .and_then(|n| n.country.clone())
            .unwrap_or_default();
        let ports = ip
            .open_ports()
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let services = ip
            .services
            .iter()
            .filter(|s| s.product.is_some())
            .map(|s| s.describe())
            .collect::<Vec<_>>()
            .join("; ");
        let os = ip
            .os
            .as_ref()
            .map(|o| format!("{} ({}%)", o.name, o.accuracy))
            .unwrap_or_default();
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} |",
            ip.label(),
            cell(&net),
            country,
            ports,
            ip.port_source.label(),
            cell(&services),
            cell(&os)
        );
    }

    email_table(md, r);
    dns_table(md, r);
}

/// Email settings: one row per partner domain.
fn email_table(md: &mut String, r: &ScanResult) {
    let _ = writeln!(md, "\n### Email\n");
    let _ = writeln!(
        md,
        "| Domain | MX | SPF | DMARC | DKIM selectors | MTA-STS | TLS-RPT |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|---|---|");
    for e in &r.checks.email {
        let spf: Vec<String> = e.spf.iter().map(|s| format!("`{}`", cell(s))).collect();
        let dmarc = e.dmarc.as_deref().map(|d| format!("`{}`", cell(d)));
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} | {} |",
            e.domain,
            or_none(&e.mail_hosts.join(", ")),
            or_none(&spf.join(" ")),
            dmarc.unwrap_or_else(|| "none".into()),
            or_none(&e.dkim_selectors.join(", ")),
            yes_no(e.mta_sts.is_some()),
            yes_no(e.tls_rpt.is_some()),
        );
    }
}

/// DNS and domain settings: one row per partner domain.
fn dns_table(md: &mut String, r: &ScanResult) {
    let _ = writeln!(md, "\n### DNS & domain\n");
    let _ = writeln!(
        md,
        "| Domain | DNSSEC | CAA | Nameservers | Registration | security.txt |"
    );
    let _ = writeln!(md, "|---|---|---|---|---|---|");
    for d in &r.checks.dns {
        let ns: Vec<&str> = d.nameservers.iter().map(|n| n.name.as_str()).collect();
        let security_txt = r
            .checks
            .web
            .security_txt
            .get(&d.domain)
            .is_some_and(Option::is_some);
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} |",
            d.domain,
            d.dnssec.map(yes_no).unwrap_or("unknown"),
            or_none(&cell(&d.caa.join("; "))),
            or_none(&ns.join(", ")),
            d.registration
                .as_ref()
                .map(|r| cell(&r.summary()))
                .unwrap_or_else(|| "n/a".into()),
            yes_no(security_txt),
        );
    }
    md.push('\n');
}

fn or_none(s: &str) -> String {
    if s.is_empty() {
        "none".to_string()
    } else {
        s.to_string()
    }
}

fn coverage(md: &mut String, r: &ScanResult) {
    let _ = writeln!(md, "## Data sources & coverage\n");
    let _ = writeln!(
        md,
        "Missing data is not the same as \"no issue\": check failed or skipped sources before relying on the grade.\n"
    );
    let _ = writeln!(md, "| Source | Status | Detail |\n|---|---|---|");
    for s in &r.coverage {
        let _ = writeln!(
            md,
            "| {} | {} | {} |",
            s.source,
            s.outcome.label(),
            cell(&s.detail)
        );
    }
    md.push('\n');
}

fn methodology(md: &mut String, r: &ScanResult) {
    let _ = writeln!(md, "## How the rating is computed\n");
    let _ = writeln!(
        md,
        "1. **Finding score (0–10).** Configuration findings have a fixed score from the rules file. \
         Vulnerabilities start from the CVSS base score (NVD), raised to at least 9.0 when the CVE is in \
         CISA KEV, +1.0 with a public Exploit-DB exploit, +0.5 when EPSS ≥ 50 %, +1.0 when it scores ≥ 7.0 and has \
         been public for at least 180 days at scan time; a product takes its worst CVE.\n\
         2. **Severity** follows the CVSS bands (Critical ≥ 9, High ≥ 7, Medium ≥ 4, Low > 0).\n\
         3. **Ranking**: KEV first, then public exploit, score, confidence, EPSS, primary assets (apex, www, mail), number of assets.\n\
         4. **Grade**: 100 minus per-category penalties (severity penalty × confidence weight; the n-th finding of a \
         category counts 1/n; each category is capped). A = ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, else F. \
         A CISA KEV vulnerability caps the grade (default: D).\n\
         5. **Confidence**: *confirmed* = observed directly; *likely* = strong indicator; *version match* = \
         inferred from a version string (Linux distributions backport fixes, so verify); *unverified* = \
         weak evidence: third-party data (Shodan) not re-checked, or DKIM not found on common selectors.\n\
         6. **Linux distribution packages.** When a banner shows a Debian or Ubuntu package, or Shodan reports \
         one of those systems for the IP, each upstream CVE is checked against that distribution's security data \
         for the release: CVEs fixed in the installed package (backports) are left out; CVEs whose fix is \
         published but whose installed revision the banner hides, and CVEs public for over 30 days that the \
         distribution does not list for its package, are reported separately as *probably fixed or not \
         applicable*, at 0.3 × their score, without the KEV cap; newer unlisted CVEs stay open; CVEs the \
         distribution rates negligible/unimportant count 0.5 ×. A release past its free security support is \
         reported as end-of-life software.\n"
    );
    let _ = writeln!(
        md,
        "Numbers above are the built-in defaults; every weight lives in the rules file \
         (`trustmeter --print-rules`). Rules used for this report: {}. Full raw data: `scan.json`.",
        r.grade.rules_source
    );
    let _ = writeln!(
        md,
        "\nDistribution security data via [OSV.dev](https://osv.dev): Ubuntu Security Notices \
         (Canonical, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)), Debian Security \
         Tracker (Debian, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). Statuses are \
         reproduced as published, without changes."
    );
}

fn assets_short(f: &Finding) -> String {
    let first = f.assets.iter().next().cloned().unwrap_or_default();
    if f.assets.len() > 1 {
        format!("{} +{}", cell(&first), f.assets.len() - 1)
    } else {
        cell(&first)
    }
}

fn assets_long(f: &Finding) -> String {
    let mut s = f
        .assets
        .iter()
        .take(MAX_ASSETS)
        .map(|a| format!("`{a}`"))
        .collect::<Vec<_>>()
        .join(", ");
    if f.assets.len() > MAX_ASSETS {
        let _ = write!(s, ", … (+{})", f.assets.len() - MAX_ASSETS);
    }
    s
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Escape a value for a Markdown table cell.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::IpRecord;

    fn inventory(sources: &[PortSource], nmap: NmapStatus) -> Inventory {
        let mut inv = Inventory::new(vec!["example.com".into()]);
        for (i, src) in sources.iter().enumerate() {
            let ip = format!("192.0.2.{}", i + 1).parse().unwrap();
            let mut rec = IpRecord::new(ip);
            rec.port_source = *src;
            inv.ips.insert(ip, rec);
        }
        inv.nmap = nmap;
        inv
    }

    #[test]
    fn passive_is_flagged_as_possibly_stale() {
        let inv = inventory(
            &[PortSource::InternetDb, PortSource::None],
            NmapStatus::NotRun,
        );
        let line = port_data_line(&inv);
        assert!(line.contains("Shodan InternetDB only"));
        assert!(line.contains("no port data for 1 IP"));
        assert!(!staleness_warning(&inv).is_empty());
    }

    #[test]
    fn full_nmap_is_current() {
        let done = NmapStatus::Completed {
            finished_at: jiff::Timestamp::now(),
            os_detection: true,
        };
        let inv = inventory(&[PortSource::Nmap, PortSource::Nmap], done);
        let line = port_data_line(&inv);
        assert!(line.contains("nmap, this run") && line.contains("2/2 IPs — current data"));
        assert!(staleness_warning(&inv).is_empty());
    }

    #[test]
    fn partial_fallback_lists_the_ips() {
        let done = NmapStatus::Completed {
            finished_at: jiff::Timestamp::now(),
            os_detection: false,
        };
        let inv = inventory(&[PortSource::Nmap, PortSource::InternetDbFallback], done);
        let line = port_data_line(&inv);
        assert!(
            line.contains("1/2 IPs")
                && line.contains("Shodan fallback")
                && line.contains("192.0.2.2")
        );
        assert!(line.contains("OS detection skipped"));
        assert!(!staleness_warning(&inv).is_empty());
    }

    #[test]
    fn nmap_failure_is_explicit() {
        let failed = NmapStatus::Failed {
            error: "cannot parse nmap XML".into(),
        };
        let inv = inventory(&[PortSource::InternetDbFallback], failed);
        let line = port_data_line(&inv);
        assert!(line.contains("nmap failed") && line.contains("cannot parse nmap XML"));
    }
}
