use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use jiff::Timestamp;
use serde::Serialize;

/// Where a hostname was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    Input,
    Ctlogs,
    CrtSh,
    MxRecord,
}

impl DiscoverySource {
    pub fn label(self) -> &'static str {
        match self {
            DiscoverySource::Input => "input",
            DiscoverySource::Ctlogs => "ctlogs.dev",
            DiscoverySource::CrtSh => "crt.sh",
            DiscoverySource::MxRecord => "MX",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "detail")]
pub enum ResolveStatus {
    NotResolved,
    Resolved,
    NxDomain,
    NoAddress,
    Error(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct HostRecord {
    pub name: String,
    pub sources: BTreeSet<DiscoverySource>,
    pub status: ResolveStatus,
    pub addresses: Vec<IpAddr>,
    /// CNAME chain from the name to its final target, in order.
    pub cname_chain: Vec<String>,
}

impl HostRecord {
    pub fn new(name: String) -> Self {
        HostRecord {
            name,
            sources: BTreeSet::new(),
            status: ResolveStatus::NotResolved,
            addresses: Vec::new(),
            cname_chain: Vec::new(),
        }
    }

    pub fn is_resolved(&self) -> bool {
        self.status == ResolveStatus::Resolved
    }
}

/// Owner of the network an IP belongs to.
#[derive(Debug, Clone, Serialize)]
pub struct NetworkInfo {
    pub asn: Option<u32>,
    pub as_name: Option<String>,
    pub prefix: Option<String>,
    pub country: Option<String>,
}

/// What Shodan InternetDB reports for an IP.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ExternalIntel {
    pub hostnames: Vec<String>,
    pub tags: Vec<String>,
    pub vulns: Vec<String>,
    pub cpes: Vec<String>,
    pub ports: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceSource {
    InternetDb,
    Nmap,
}

/// TLS protocol/cipher information from nmap's ssl-enum-ciphers.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TlsScan {
    pub protocols: Vec<String>,
    /// Weakest cipher grade (A best … F worst).
    pub least_strength: Option<String>,
    pub weak_ciphers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Service {
    pub port: u16,
    pub transport: String,
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    /// nmap's extra information, e.g. "(Ubuntu)", "protocol 2.0".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extrainfo: Option<String>,
    pub cpes: Vec<String>,
    pub tls: bool,
    pub source: ServiceSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_scan: Option<TlsScan>,
}

impl Service {
    pub fn describe(&self) -> String {
        let mut s = format!("{}/{}", self.port, self.transport);
        if let Some(name) = &self.name {
            s.push_str(&format!(" {name}"));
        }
        let pv: Vec<&str> = [self.product.as_deref(), self.version.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        if !pv.is_empty() {
            s.push_str(&format!(" ({})", pv.join(" ")));
        }
        s
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct OsGuess {
    pub name: String,
    pub accuracy: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpRecord {
    pub ip: IpAddr,
    /// Hostnames of the partner's domains that resolve to this IP.
    pub hostnames: BTreeSet<String>,
    pub network: Option<NetworkInfo>,
    pub intel: Option<ExternalIntel>,
    pub services: Vec<Service>,
    /// Where `services` come from, i.e. how fresh they are.
    pub port_source: PortSource,
    pub os: Option<OsGuess>,
}

/// Origin of an IP's open ports and versions. Shodan data has no scan date
/// and may be weeks old; nmap data is from this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortSource {
    /// Scanned by nmap during this run.
    Nmap,
    /// Shodan InternetDB (passive mode).
    InternetDb,
    /// Active mode, but nmap saw no open port or could not scan the IP
    /// (filtered, down, IPv6, nmap failure): Shodan's ports are shown instead.
    InternetDbFallback,
    /// No port data from any source.
    None,
}

impl PortSource {
    pub fn label(self) -> &'static str {
        match self {
            PortSource::Nmap => "nmap (this run)",
            PortSource::InternetDb => "Shodan (date unknown)",
            PortSource::InternetDbFallback => "⚠️ Shodan fallback (date unknown)",
            PortSource::None => "no data",
        }
    }
}

/// What happened with the nmap scan.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum NmapStatus {
    /// Passive mode, or nothing to scan.
    NotRun,
    Completed {
        finished_at: Timestamp,
        os_detection: bool,
    },
    Failed {
        error: String,
    },
}

impl IpRecord {
    pub fn new(ip: IpAddr) -> Self {
        IpRecord {
            ip,
            hostnames: BTreeSet::new(),
            network: None,
            intel: None,
            services: Vec::new(),
            port_source: PortSource::None,
            os: None,
        }
    }

    /// Label used as the "asset" of a finding: IP plus one hostname.
    pub fn label(&self) -> String {
        match self.hostnames.iter().next() {
            Some(h) if self.hostnames.len() == 1 => format!("{} ({h})", self.ip),
            Some(h) => format!("{} ({h} +{})", self.ip, self.hostnames.len() - 1),
            None => self.ip.to_string(),
        }
    }

    /// Open ports of `services` (see `port_source` for where they come from).
    pub fn open_ports(&self) -> BTreeSet<u16> {
        self.services.iter().map(|s| s.port).collect()
    }
}

/// Everything discovered about the target's attack surface, across all
/// the partner's domains.
#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    /// The partner's apex domains, as given on the command line.
    pub domains: Vec<String>,
    pub hosts: BTreeMap<String, HostRecord>,
    pub ips: BTreeMap<IpAddr, IpRecord>,
    /// MX hosts of each domain (domain → hosts).
    pub mail_hosts: BTreeMap<String, BTreeSet<String>>,
    /// Domains where random names resolve.
    pub wildcard_domains: BTreeSet<String>,
    pub nmap: NmapStatus,
}

impl Inventory {
    pub fn new(domains: Vec<String>) -> Self {
        Inventory {
            domains,
            hosts: BTreeMap::new(),
            ips: BTreeMap::new(),
            mail_hosts: BTreeMap::new(),
            wildcard_domains: BTreeSet::new(),
            nmap: NmapStatus::NotRun,
        }
    }

    /// The partner domain a hostname belongs to (the longest match, so
    /// nested domains like `example.com` and `shop.example.com` both work).
    pub fn domain_of(&self, host: &str) -> Option<&str> {
        self.domains
            .iter()
            .filter(|d| host == d.as_str() || host.ends_with(&format!(".{d}")))
            .max_by_key(|d| d.len())
            .map(String::as_str)
    }

    pub fn in_scope(&self, host: &str) -> bool {
        self.domain_of(host).is_some()
    }

    /// Number of IPs whose ports come from `source`.
    pub fn ips_with_port_source(&self, source: PortSource) -> usize {
        self.ips
            .values()
            .filter(|r| r.port_source == source)
            .count()
    }

    pub fn resolved_hosts(&self) -> impl Iterator<Item = &HostRecord> {
        self.hosts.values().filter(|h| h.is_resolved())
    }

    /// Hosts that matter most to the business: each apex, its www and the
    /// mail hosts. Used as a ranking tie-breaker. Assets may be plain
    /// hostnames or IP labels like "1.2.3.4 (example.com +2)".
    pub fn is_primary_asset(&self, asset: &str) -> bool {
        self.mail_hosts.values().any(|m| m.contains(asset))
            || self.domains.iter().any(|d| {
                asset == d
                    || asset == format!("www.{d}")
                    || asset.contains(&format!("({d}"))
                    || asset.contains(&format!("(www.{d}"))
            })
    }
}
