//! Resolve every discovered hostname to addresses and CNAME chains.

use std::collections::BTreeSet;
use std::net::IpAddr;

use futures::{StreamExt, stream};

use super::client::{DnsClient, DnsOutcome, RecordKind, trim_dot};
use crate::context::ScanContext;
use crate::model::asset::DiscoverySource;
use crate::model::{HostRecord, Inventory, IpRecord, Outcome, ResolveStatus};

/// Resolve all hosts in the inventory, add MX hosts, and build the IP list.
pub async fn resolve_inventory(ctx: &ScanContext, inv: &mut Inventory) {
    for domain in inv.domains.clone() {
        add_mail_hosts(ctx, inv, &domain).await;
        if detect_wildcard(&ctx.dns, &domain).await {
            inv.wildcard_domains.insert(domain);
        }
    }

    let names: Vec<String> = inv.hosts.keys().cloned().collect();
    let results: Vec<(String, Resolution)> = stream::iter(names)
        .map(|name| {
            let dns = ctx.dns.clone();
            async move {
                let res = resolve_host(&dns, &name).await;
                (name, res)
            }
        })
        .buffer_unordered(ctx.settings.concurrency)
        .collect()
        .await;

    let mut errors = 0;
    for (name, res) in results {
        let Some(host) = inv.hosts.get_mut(&name) else {
            continue;
        };
        host.status = res.status;
        host.addresses = res.addresses;
        host.cname_chain = res.cname_chain;
        if matches!(host.status, ResolveStatus::Error(_)) {
            errors += 1;
        }
        for ip in &host.addresses {
            inv.ips
                .entry(*ip)
                .or_insert_with(|| IpRecord::new(*ip))
                .hostnames
                .insert(name.clone());
        }
    }

    let resolved = inv.resolved_hosts().count();
    let outcome = if errors == 0 {
        Outcome::Ok
    } else {
        Outcome::Partial
    };
    ctx.coverage.record(
        "DNS resolution",
        outcome,
        format!(
            "{resolved}/{} hosts resolve to {} unique IPs ({errors} lookup errors){}",
            inv.hosts.len(),
            inv.ips.len(),
            if inv.wildcard_domains.is_empty() {
                String::new()
            } else {
                format!(
                    "; wildcard DNS on {}",
                    inv.wildcard_domains
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        ),
    );
}

struct Resolution {
    status: ResolveStatus,
    addresses: Vec<IpAddr>,
    cname_chain: Vec<String>,
}

async fn resolve_host(dns: &DnsClient, name: &str) -> Resolution {
    let (v4, v6) = tokio::join!(
        dns.query(name, RecordKind::A),
        dns.query(name, RecordKind::Aaaa)
    );

    let mut addresses: Vec<IpAddr> = Vec::new();
    for value in v4
        .values(RecordKind::A)
        .iter()
        .chain(v6.values(RecordKind::Aaaa).iter())
    {
        if let Ok(ip) = value.parse::<IpAddr>()
            && !addresses.contains(&ip)
        {
            addresses.push(ip);
        }
    }

    let mut cname_chain: Vec<String> = v4
        .values(RecordKind::Cname)
        .iter()
        .map(|c| trim_dot(c))
        .collect();
    if cname_chain.is_empty() {
        // NXDOMAIN on A may still hide a dangling CNAME: ask for it directly.
        let c = dns.query(name, RecordKind::Cname).await;
        cname_chain = c
            .values(RecordKind::Cname)
            .iter()
            .map(|c| trim_dot(c))
            .collect();
    }

    let status = if !addresses.is_empty() {
        ResolveStatus::Resolved
    } else {
        match (&v4, &v6) {
            (DnsOutcome::NxDomain, _) => ResolveStatus::NxDomain,
            (DnsOutcome::Error(e), _) => ResolveStatus::Error(e.clone()),
            _ => ResolveStatus::NoAddress,
        }
    };

    Resolution {
        status,
        addresses,
        cname_chain,
    }
}

async fn add_mail_hosts(ctx: &ScanContext, inv: &mut Inventory, domain: &str) {
    let mx = ctx.dns.query(domain, RecordKind::Mx).await;
    let mut hosts = BTreeSet::new();
    for value in mx.values(RecordKind::Mx) {
        // "10 mx.example.com."
        let Some(host) = value.split_whitespace().nth(1).map(trim_dot) else {
            continue;
        };
        if host.is_empty() {
            continue; // null MX ("0 .")
        }
        // Only scan mail hosts inside the partner's own domains: a
        // third-party mail provider (Microsoft 365, Google) is not their asset.
        if inv.in_scope(&host) {
            inv.hosts
                .entry(host.clone())
                .or_insert_with(|| HostRecord::new(host.clone()))
                .sources
                .insert(DiscoverySource::MxRecord);
        }
        hosts.insert(host);
    }
    inv.mail_hosts.insert(domain.to_string(), hosts);
}

async fn detect_wildcard(dns: &DnsClient, domain: &str) -> bool {
    let probe = format!("pr-wildcard-check-7f3a9c.{domain}");
    matches!(dns.query(&probe, RecordKind::A).await, DnsOutcome::Records(r) if !r.is_empty())
}
