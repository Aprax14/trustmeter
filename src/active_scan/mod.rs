//! Active scanning with nmap: open ports, service versions (CPEs), OS guess
//! and TLS protocol/cipher enumeration. Only runs in `--active` mode.

mod nmap;
mod ports;
mod xml;

use jiff::Timestamp;

use crate::context::ScanContext;
use crate::ip_intel::services_from_intel;
use crate::model::{Inventory, IpRecord, NmapStatus, Outcome, PortSource};

/// Fill `services` and `port_source` for every IP: from nmap in active mode,
/// otherwise (or where nmap saw nothing) from InternetDB's passive port list.
pub async fn collect_services(ctx: &ScanContext, inv: &mut Inventory) {
    if !ctx.mode.is_active() {
        for rec in inv.ips.values_mut() {
            use_internetdb(rec, PortSource::InternetDb);
        }
        ctx.coverage.record(
            "nmap",
            Outcome::Skipped,
            "passive mode: ports taken from Shodan InternetDB",
        );
        return;
    }

    let targets: Vec<_> = inv.ips.keys().copied().collect();
    if targets.is_empty() {
        ctx.coverage
            .record("nmap", Outcome::Skipped, "no IPs to scan");
        return;
    }

    match nmap::scan(ctx, &targets).await {
        Ok(report) => {
            let mut services = 0;
            for host in report.hosts {
                let Some(rec) = inv.ips.get_mut(&host.ip) else {
                    continue;
                };
                services += host.services.len();
                rec.services = host.services;
                rec.os = host.os;
            }
            for rec in inv.ips.values_mut() {
                let shodan_has_ports = rec.intel.as_ref().is_some_and(|i| !i.ports.is_empty());
                if rec.services.is_empty() && shodan_has_ports {
                    // nmap saw nothing (filtered, down, or IPv6 not scanned):
                    // show what Shodan saw, clearly marked as such.
                    use_internetdb(rec, PortSource::InternetDbFallback);
                } else if rec.ip.is_ipv4() {
                    // Every IPv4 address was given to nmap. One missing from its
                    // output (`--open` omits hosts without open ports) was
                    // scanned in this run and had nothing open.
                    rec.port_source = PortSource::Nmap;
                }
            }
            inv.nmap = NmapStatus::Completed {
                finished_at: Timestamp::now(),
                os_detection: report.os_detection,
            };
            ctx.coverage.record(
                "nmap",
                Outcome::Ok,
                format!(
                    "{} IPs scanned on {}, {services} open services{}",
                    targets.len(),
                    report.ports,
                    if report.os_detection {
                        ""
                    } else {
                        " (OS detection skipped: needs root)"
                    }
                ),
            );
        }
        Err(e) => {
            for rec in inv.ips.values_mut() {
                use_internetdb(rec, PortSource::InternetDbFallback);
            }
            inv.nmap = NmapStatus::Failed {
                error: format!("{e:#}"),
            };
            ctx.coverage.record(
                "nmap",
                Outcome::Failed,
                format!("{e:#}; fell back to InternetDB ports"),
            );
        }
    }
}

/// Take ports from Shodan InternetDB, tagging them with `source`
/// (or `None` when Shodan has nothing on the IP).
fn use_internetdb(rec: &mut IpRecord, source: PortSource) {
    rec.services = services_from_intel(rec);
    rec.port_source = if rec.intel.as_ref().is_some_and(|i| !i.ports.is_empty()) {
        source
    } else {
        PortSource::None
    };
}
