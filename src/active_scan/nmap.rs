//! Runs nmap and converts its XML into typed services.

use std::net::IpAddr;
use std::process::Stdio;

use anyhow::{Context, bail};
use tokio::process::Command;

use super::xml::{self, NmapRun};
use crate::context::ScanContext;
use crate::model::asset::{OsGuess, TlsScan};
use crate::model::{Service, ServiceSource};

pub struct HostScan {
    pub ip: IpAddr,
    pub services: Vec<Service>,
    pub os: Option<OsGuess>,
}

pub struct NmapReport {
    pub hosts: Vec<HostScan>,
    pub os_detection: bool,
    /// Which ports were scanned, for the coverage log.
    pub ports: String,
}

pub async fn scan(ctx: &ScanContext, targets: &[IpAddr]) -> anyhow::Result<NmapReport> {
    let os_detection = is_root().await;
    let mut cmd = Command::new("nmap");
    cmd.args([
        "-sV",
        "-Pn",
        "-T4",
        "--open",
        "--max-retries",
        "2",
        "--host-timeout",
        "45m",
    ])
    .args(["--script", "ssl-enum-ciphers"])
    .args(["-oX", "-"]);
    let ports = super::ports::plan(ctx.settings.nmap_ports.as_deref());
    cmd.args(&ports.args);
    if os_detection {
        cmd.arg("-O");
    }
    if targets.iter().any(IpAddr::is_ipv6) {
        // nmap scans one address family per run.
        tracing::info!("IPv6 addresses are not scanned by nmap (IPv4 only)");
    }
    let v4: Vec<String> = targets
        .iter()
        .filter(|ip| ip.is_ipv4())
        .map(|ip| ip.to_string())
        .collect();
    if v4.is_empty() {
        bail!("no IPv4 targets");
    }
    cmd.args(&v4).stdout(Stdio::piped()).stderr(Stdio::piped());

    tracing::info!("running nmap on {} IPs (this can take a while)…", v4.len());
    let output = cmd
        .output()
        .await
        .context("failed to start nmap (is it installed?)")?;
    if !output.status.success() {
        bail!(
            "nmap exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let hosts = parse_xml(&String::from_utf8_lossy(&output.stdout))?;
    Ok(NmapReport {
        hosts,
        os_detection,
        ports: ports.description,
    })
}

pub fn parse_xml(xml_text: &str) -> anyhow::Result<Vec<HostScan>> {
    let run: NmapRun = quick_xml::de::from_str(xml_text).context("cannot parse nmap XML")?;
    Ok(run.hosts.into_iter().filter_map(convert_host).collect())
}

fn convert_host(host: xml::Host) -> Option<HostScan> {
    let ip: IpAddr = host
        .addresses
        .iter()
        .find(|a| a.addrtype == "ipv4" || a.addrtype == "ipv6")?
        .addr
        .parse()
        .ok()?;

    let services = host
        .ports
        .map(|p| p.ports)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.state.state == "open")
        .map(convert_port)
        .collect();

    let os = host
        .os
        .and_then(|o| o.matches.into_iter().max_by_key(|m| m.accuracy))
        .map(|m| OsGuess {
            name: m.name,
            accuracy: m.accuracy,
        });

    Some(HostScan { ip, services, os })
}

fn convert_port(port: xml::Port) -> Service {
    let tls_scan = port
        .scripts
        .iter()
        .find(|s| s.id == "ssl-enum-ciphers")
        .map(parse_ssl_enum_ciphers);
    let svc = port.service;
    let tls = tls_scan.is_some()
        || svc.as_ref().and_then(|s| s.tunnel.as_deref()) == Some("ssl")
        || svc.as_ref().and_then(|s| s.name.as_deref()) == Some("https");
    Service {
        port: port.portid,
        transport: port.protocol,
        name: svc.as_ref().and_then(|s| s.name.clone()),
        product: svc.as_ref().and_then(|s| s.product.clone()),
        version: svc.as_ref().and_then(|s| s.version.clone()),
        extrainfo: svc.as_ref().and_then(|s| s.extrainfo.clone()),
        cpes: svc.map(|s| s.cpes).unwrap_or_default(),
        tls,
        source: ServiceSource::Nmap,
        tls_scan,
    }
}

/// ssl-enum-ciphers: one table per protocol ("TLSv1.2"…), each with a
/// "ciphers" table of {name, strength}, plus a top-level "least strength".
fn parse_ssl_enum_ciphers(script: &xml::Script) -> TlsScan {
    let mut scan = TlsScan {
        least_strength: script.elem("least strength").map(str::to_string),
        ..TlsScan::default()
    };
    for proto in &script.tables {
        let Some(name) = proto.key.as_deref() else {
            continue;
        };
        if !(name.starts_with("TLS") || name.starts_with("SSL")) {
            continue;
        }
        scan.protocols.push(name.to_string());
        if let Some(ciphers) = proto.table("ciphers") {
            for c in &ciphers.tables {
                let strength = c.elem("strength").unwrap_or("?");
                if matches!(strength, "C" | "D" | "E" | "F")
                    && let Some(cipher) = c.elem("name")
                {
                    scan.weak_ciphers
                        .push(format!("{name} {cipher} ({strength})"));
                }
            }
        }
    }
    scan
}

async fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .await
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::parse_xml;

    #[test]
    fn parses_services_and_tls() {
        let hosts = parse_xml(include_str!("testdata/nmap_tls.xml")).expect("fixture parses");
        assert_eq!(hosts.len(), 1);
        let services = &hosts[0].services;
        let ssh = services.iter().find(|s| s.port == 22).expect("ssh");
        assert_eq!(ssh.product.as_deref(), Some("OpenSSH"));
        assert!(
            ssh.cpes
                .iter()
                .any(|c| c.starts_with("cpe:/a:openbsd:openssh:"))
        );
        assert!(!ssh.tls);
        let https = services.iter().find(|s| s.port == 8443).expect("tls port");
        assert!(https.tls);
        let scan = https.tls_scan.as_ref().expect("ssl-enum-ciphers parsed");
        assert_eq!(scan.protocols, vec!["TLSv1.2", "TLSv1.3"]);
        assert_eq!(scan.least_strength.as_deref(), Some("A"));
        assert!(scan.weak_ciphers.is_empty());
    }

    /// Real nmap output interleaves same-named elements: `<taskprogress>`
    /// between hosts, and a `<table key="warnings">` after an `<elem>` inside
    /// ssl-enum-ciphers. Regression test for "duplicate field `table`".
    #[test]
    fn parses_interleaved_elements() {
        let hosts =
            parse_xml(include_str!("testdata/nmap_interleaved.xml")).expect("fixture parses");
        assert_eq!(hosts.len(), 2);

        let web = &hosts[0];
        assert_eq!(web.os.as_ref().map(|o| o.accuracy), Some(95));
        let https = web.services.iter().find(|s| s.port == 443).expect("443");
        let scan = https.tls_scan.as_ref().expect("ssl-enum-ciphers parsed");
        assert_eq!(scan.protocols, vec!["TLSv1.0", "TLSv1.2"]);
        assert_eq!(scan.least_strength.as_deref(), Some("C"));
        assert_eq!(
            scan.weak_ciphers,
            vec!["TLSv1.0 TLS_RSA_WITH_3DES_EDE_CBC_SHA (C)"]
        );
        assert!(web.services.iter().any(|s| s.port == 3389));

        let ssh = &hosts[1].services[0];
        assert_eq!(ssh.cpes, vec!["cpe:/a:openbsd:openssh:8.9p1"]);
    }
}
