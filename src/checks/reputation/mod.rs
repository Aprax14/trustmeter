//! Public blocklists via DNS (DNSBL): Spamhaus ZEN and SpamCop for IPs,
//! Spamhaus DBL for each partner domain.
//!
//! Spamhaus refuses queries relayed through large public resolvers
//! (8.8.8.8, 1.1.1.1…) and answers 127.255.255.x. To work whatever the
//! system resolver is, Spamhaus zones are queried at their authoritative
//! nameservers directly (the query then comes from our own IP). If Spamhaus
//! still refuses (e.g. shared cloud/VPN egress) we detect it and mark the
//! source as partial instead of reporting "not listed".

use std::net::IpAddr;

use crate::context::ScanContext;
use crate::dns::{DnsClient, RecordKind};
use crate::model::{Finding, Inventory, Outcome, RuleId};

enum Listing {
    Clean,
    Listed(String),
    Refused,
}

struct IpList {
    zone: &'static str,
    name: &'static str,
    /// Query the zone's authoritative nameservers instead of the system resolver.
    direct: bool,
    interpret: fn(&str) -> Option<&'static str>,
}

const IP_LISTS: &[IpList] = &[
    IpList {
        zone: "zen.spamhaus.org",
        name: "Spamhaus ZEN",
        direct: true,
        interpret: |code| match code {
            "127.0.0.2" => Some("SBL (spam source)"),
            "127.0.0.3" => Some("CSS (snowshoe spam)"),
            "127.0.0.4" | "127.0.0.5" | "127.0.0.6" | "127.0.0.7" => {
                Some("XBL (exploited / botnet host)")
            }
            "127.0.0.9" => Some("DROP (hijacked network)"),
            // 127.0.0.10/11 = PBL: dynamic/end-user ranges, a policy list, not a security signal.
            _ => None,
        },
    },
    IpList {
        zone: "bl.spamcop.net",
        name: "SpamCop",
        direct: false,
        interpret: |code| (code == "127.0.0.2").then_some("listed (spam source)"),
    },
];

const DBL_ZONE: &str = "dbl.spamhaus.org";

/// Client for `zone`: its authoritative nameservers when `direct`, falling
/// back to the system resolver (noted in `notes`) if they cannot be found.
async fn client_for(
    ctx: &ScanContext,
    zone: &str,
    direct: bool,
    notes: &mut Vec<String>,
) -> DnsClient {
    if !direct {
        return ctx.dns.clone();
    }
    match ctx.dns.authoritative_for(zone).await {
        Ok(client) => client,
        Err(e) => {
            notes.push(format!(
                "{zone}: authoritative lookup failed ({e}), used system resolver"
            ));
            ctx.dns.clone()
        }
    }
}

pub async fn run(ctx: &ScanContext, inv: &Inventory) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut refused = false;
    let mut notes = Vec::new();

    let mut ip_clients = Vec::with_capacity(IP_LISTS.len());
    if inv.ips.values().any(|r| r.ip.is_ipv4()) {
        for list in IP_LISTS {
            ip_clients.push(client_for(ctx, list.zone, list.direct, &mut notes).await);
        }
    }

    for rec in inv.ips.values() {
        let IpAddr::V4(v4) = rec.ip else { continue };
        let o = v4.octets();
        let reversed = format!("{}.{}.{}.{}", o[3], o[2], o[1], o[0]);
        for (list, dns) in IP_LISTS.iter().zip(&ip_clients) {
            match query(dns, &format!("{reversed}.{}", list.zone), list.interpret).await {
                Listing::Listed(reason) => findings.push(
                    Finding::new(RuleId::IpBlocklisted, rec.label())
                        .with_evidence(format!("{}: {} — {reason}", rec.ip, list.name)),
                ),
                Listing::Refused => refused = true,
                Listing::Clean => {}
            }
        }
    }

    let dbl_client = client_for(ctx, DBL_ZONE, true, &mut notes).await;
    for domain in &inv.domains {
        let dbl = query(&dbl_client, &format!("{domain}.{DBL_ZONE}"), |code| {
            let last: u8 = code.rsplit('.').next()?.parse().ok()?;
            (code.starts_with("127.0.1.") && (2..=99).contains(&last)).then_some("Spamhaus DBL")
        })
        .await;
        match dbl {
            Listing::Listed(reason) => findings.push(
                Finding::new(RuleId::DomainBlocklisted, domain)
                    .with_evidence(format!("{domain}: {reason}")),
            ),
            Listing::Refused => refused = true,
            Listing::Clean => {}
        }
    }

    if refused {
        ctx.coverage.record(
            "Blocklists (DNSBL)",
            Outcome::Partial,
            with_notes(
                "Spamhaus refused the query (public/open resolver or shared egress IP); a Spamhaus DQS key or a different network is needed for full results".to_string(),
                &notes,
            ),
        );
    } else {
        ctx.coverage.record(
            "Blocklists (DNSBL)",
            Outcome::Ok,
            with_notes(
                format!(
                    "{} IPv4 addresses and {} domains checked",
                    inv.ips.keys().filter(|ip| ip.is_ipv4()).count(),
                    inv.domains.len()
                ),
                &notes,
            ),
        );
    }
    findings
}

async fn query(
    dns: &DnsClient,
    name: &str,
    interpret: fn(&str) -> Option<&'static str>,
) -> Listing {
    let codes = dns.query(name, RecordKind::A).await.values(RecordKind::A);
    if codes
        .iter()
        .any(|c| c.starts_with("127.255.255.") || c == "127.0.1.255")
    {
        return Listing::Refused;
    }
    codes
        .iter()
        .find_map(|c| interpret(c))
        .map(|r| Listing::Listed(r.to_string()))
        .unwrap_or(Listing::Clean)
}

fn with_notes(msg: String, notes: &[String]) -> String {
    if notes.is_empty() {
        msg
    } else {
        format!("{msg} ({})", notes.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs network. Uses Spamhaus' permanent test entries, which must be
    /// listed even when the system resolver is a public one (8.8.8.8…).
    #[tokio::test]
    #[ignore = "network"]
    async fn spamhaus_test_entries_via_authoritative() {
        let system = DnsClient::system().unwrap();

        let zen = system.authoritative_for("zen.spamhaus.org").await.unwrap();
        let ip = query(&zen, "2.0.0.127.zen.spamhaus.org", IP_LISTS[0].interpret).await;
        assert!(matches!(ip, Listing::Listed(_)), "ZEN test IP not listed");

        let dbl = system.authoritative_for(DBL_ZONE).await.unwrap();
        let dom = query(&dbl, "dbltest.com.dbl.spamhaus.org", |c| {
            c.starts_with("127.0.1.").then_some("DBL")
        })
        .await;
        assert!(
            matches!(dom, Listing::Listed(_)),
            "DBL test domain not listed"
        );
    }
}
