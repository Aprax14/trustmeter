//! Which TCP ports nmap scans.
//!
//! nmap cannot combine `--top-ports` with extra ports (with `-p` the "top"
//! ports are picked *inside* that list), so we build the list ourselves:
//! nmap's 1000 most frequent TCP ports, read from its `nmap-services` file,
//! plus every port of the risky-service catalog (Redis, MongoDB, Docker…
//! are not in nmap's top 1000).

use std::collections::BTreeSet;
use std::path::Path;

use crate::checks::exposure::risky_ports;

const TOP_PORTS: usize = 1000;

const NMAP_SERVICES_PATHS: &[&str] = &[
    "/usr/share/nmap/nmap-services",
    "/usr/local/share/nmap/nmap-services",
    "/opt/homebrew/share/nmap/nmap-services",
];

/// The ports to pass to nmap and a description for the coverage log.
pub struct PortPlan {
    pub args: Vec<String>,
    pub description: String,
}

pub fn plan(user_spec: Option<&str>) -> PortPlan {
    if let Some(spec) = user_spec {
        return PortPlan {
            args: vec!["-p".into(), spec.into()],
            description: format!("ports {spec} (--ports)"),
        };
    }
    let services = NMAP_SERVICES_PATHS
        .iter()
        .find_map(|p| std::fs::read_to_string(Path::new(p)).ok());
    match services {
        Some(text) => {
            let ports = merge(&top_tcp_ports(&text, TOP_PORTS), &risky_ports());
            PortPlan {
                description: format!(
                    "nmap's top {TOP_PORTS} TCP ports + risky-service ports ({} in total)",
                    ports.len()
                ),
                args: vec!["-p".into(), join(&ports)],
            }
        }
        // Without the file we cannot reproduce the top list: let nmap pick it.
        None => PortPlan {
            args: vec!["--top-ports".into(), TOP_PORTS.to_string()],
            description: format!(
                "nmap's top {TOP_PORTS} TCP ports only (nmap-services not found: \
                 risky-service ports outside them, e.g. Redis 6379, MongoDB 27017, not scanned)"
            ),
        },
    }
}

/// The `n` TCP ports with the highest open frequency in `nmap-services`
/// ("name  port/proto  frequency  # comment").
fn top_tcp_ports(services: &str, n: usize) -> Vec<u16> {
    let mut entries: Vec<(f64, u16)> = services
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let mut fields = l.split_whitespace();
            let (_, port_proto, freq) = (fields.next()?, fields.next()?, fields.next()?);
            let port = port_proto.strip_suffix("/tcp")?.parse().ok()?;
            Some((freq.parse().ok()?, port))
        })
        .collect();
    entries.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    entries.into_iter().take(n).map(|(_, p)| p).collect()
}

fn merge(a: &[u16], b: &[u16]) -> Vec<u16> {
    a.iter()
        .chain(b)
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn join(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment
http\t80/tcp\t0.484143\t# World Wide Web HTTP
snmp\t161/udp\t0.433467
ssh\t22/tcp\t0.182286\t# Secure Shell Login
https\t443/tcp\t0.208669
redis\t6379/tcp\t0.000076
";

    #[test]
    fn picks_most_frequent_tcp_ports() {
        assert_eq!(top_tcp_ports(SAMPLE, 2), vec![80, 443]);
        assert_eq!(top_tcp_ports(SAMPLE, 10), vec![80, 443, 22, 6379]);
    }
}
