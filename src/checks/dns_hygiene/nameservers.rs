//! Nameserver redundancy: at least two nameservers, not all in one /24.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::Serialize;

use crate::dns::client::trim_dot;
use crate::dns::{DnsClient, RecordKind};
use crate::model::{Finding, RuleId};

#[derive(Debug, Clone, Serialize)]
pub struct NameServer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

pub struct NsResult {
    pub servers: Vec<NameServer>,
    pub findings: Vec<Finding>,
}

pub async fn check(dns: &DnsClient, domain: &str) -> NsResult {
    let names: Vec<String> = dns
        .query(domain, RecordKind::Ns)
        .await
        .values(RecordKind::Ns)
        .iter()
        .map(|n| trim_dot(n))
        .collect();

    let mut servers = Vec::new();
    for name in names {
        let addresses = dns
            .query(&name, RecordKind::A)
            .await
            .values(RecordKind::A)
            .iter()
            .filter_map(|a| a.parse().ok())
            .collect();
        servers.push(NameServer { name, addresses });
    }

    let mut findings = Vec::new();
    let networks: BTreeSet<[u8; 3]> = servers
        .iter()
        .flat_map(|s| s.addresses.iter())
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Some([o[0], o[1], o[2]])
            }
            IpAddr::V6(_) => None,
        })
        .collect();

    let list = servers
        .iter()
        .map(|s| s.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if !servers.is_empty() && servers.len() < 2 {
        findings.push(
            Finding::new(RuleId::NameserverRedundancy, domain)
                .with_evidence(format!("only one nameserver: {list}")),
        );
    } else if networks.len() == 1 && servers.len() >= 2 {
        findings.push(
            Finding::new(RuleId::NameserverRedundancy, domain)
                .with_evidence(format!("all nameservers in the same /24 network: {list}")),
        );
    }
    NsResult { servers, findings }
}
