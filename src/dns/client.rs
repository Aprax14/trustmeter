use std::net::IpAddr;

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RecordType;

/// Record types the tool queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    Caa,
    Ds,
    Dnskey,
}

impl RecordKind {
    fn to_hickory(self) -> RecordType {
        match self {
            RecordKind::A => RecordType::A,
            RecordKind::Aaaa => RecordType::AAAA,
            RecordKind::Cname => RecordType::CNAME,
            RecordKind::Mx => RecordType::MX,
            RecordKind::Ns => RecordType::NS,
            RecordKind::Txt => RecordType::TXT,
            RecordKind::Caa => RecordType::CAA,
            RecordKind::Ds => RecordType::DS,
            RecordKind::Dnskey => RecordType::DNSKEY,
        }
    }

    fn from_hickory(rt: RecordType) -> Option<Self> {
        Some(match rt {
            RecordType::A => RecordKind::A,
            RecordType::AAAA => RecordKind::Aaaa,
            RecordType::CNAME => RecordKind::Cname,
            RecordType::MX => RecordKind::Mx,
            RecordType::NS => RecordKind::Ns,
            RecordType::TXT => RecordKind::Txt,
            RecordType::CAA => RecordKind::Caa,
            RecordType::DS => RecordKind::Ds,
            RecordType::DNSKEY => RecordKind::Dnskey,
            _ => return None,
        })
    }
}

/// One answer record in presentation format (e.g. `10 mx.example.com.`).
#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub kind: RecordKind,
    pub value: String,
}

#[derive(Debug, Clone)]
pub enum DnsOutcome {
    /// Answer section, CNAMEs included when the resolver followed them.
    Records(Vec<DnsRecord>),
    NxDomain,
    NoRecords,
    Error(String),
}

impl DnsOutcome {
    /// Values of the records of `kind` (CNAMEs etc. filtered out).
    pub fn values(&self, kind: RecordKind) -> Vec<String> {
        match self {
            DnsOutcome::Records(records) => records
                .iter()
                .filter(|r| r.kind == kind)
                .map(|r| r.value.clone())
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn is_error(&self) -> bool {
        matches!(self, DnsOutcome::Error(_))
    }
}

const MAX_ATTEMPTS: u32 = 3;
const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(300);

/// DNS client using the system resolver configuration.
#[derive(Clone)]
pub struct DnsClient {
    resolver: TokioResolver,
}

impl DnsClient {
    pub fn system() -> anyhow::Result<Self> {
        let resolver = TokioResolver::builder_tokio()?.build()?;
        Ok(DnsClient { resolver })
    }

    /// Client that sends every query straight to `servers` (UDP, TCP
    /// fallback), bypassing the system resolver. Used to talk to a zone's
    /// authoritative nameservers directly.
    fn with_nameservers(servers: &[IpAddr]) -> anyhow::Result<Self> {
        anyhow::ensure!(!servers.is_empty(), "no nameservers given");
        let config = ResolverConfig::from_name_servers(
            servers
                .iter()
                .map(|ip| NameServerConfig::udp_and_tcp(*ip))
                .collect(),
        );
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        Ok(DnsClient {
            resolver: builder.build()?,
        })
    }

    /// Client bound to the authoritative nameservers of `zone`, discovered
    /// through this client (NS lookup, then A/AAAA of each NS host).
    pub async fn authoritative_for(&self, zone: &str) -> anyhow::Result<Self> {
        let hosts = self
            .query(zone, RecordKind::Ns)
            .await
            .values(RecordKind::Ns);
        anyhow::ensure!(!hosts.is_empty(), "no NS records for {zone}");
        // IPv4 first: many hosts have no IPv6 route and every v6 server
        // would cost a timeout. IPv6 only when no NS host has an A record.
        let mut ips = Vec::new();
        for kind in [RecordKind::A, RecordKind::Aaaa] {
            for host in &hosts {
                ips.extend(
                    self.query(host, kind)
                        .await
                        .values(kind)
                        .iter()
                        .filter_map(|v| v.parse::<IpAddr>().ok()),
                );
            }
            if !ips.is_empty() {
                break;
            }
        }
        anyhow::ensure!(!ips.is_empty(), "could not resolve the NS hosts of {zone}");
        Self::with_nameservers(&ips)
    }

    /// Query with retries: public resolvers occasionally answer SERVFAIL or
    /// time out on a query that succeeds a moment later. Only transient
    /// errors are retried; NXDOMAIN and "no records" are real answers.
    pub async fn query(&self, name: &str, kind: RecordKind) -> DnsOutcome {
        let fqdn = if name.ends_with('.') {
            name.to_string()
        } else {
            format!("{name}.")
        };
        let mut attempt = 1;
        loop {
            let outcome = self.query_once(&fqdn, kind).await;
            if !outcome.is_error() || attempt >= MAX_ATTEMPTS {
                return outcome;
            }
            // Do not let the resolver serve the failure from its cache.
            self.resolver
                .clear_lookup_cache(fqdn.as_str(), kind.to_hickory());
            tokio::time::sleep(RETRY_DELAY * attempt).await;
            attempt += 1;
        }
    }

    async fn query_once(&self, fqdn: &str, kind: RecordKind) -> DnsOutcome {
        match self.resolver.lookup(fqdn, kind.to_hickory()).await {
            Ok(lookup) => {
                let records: Vec<DnsRecord> = lookup
                    .answers()
                    .iter()
                    .filter_map(|r| {
                        RecordKind::from_hickory(r.record_type()).map(|k| DnsRecord {
                            kind: k,
                            value: r.data.to_string(),
                        })
                    })
                    .collect();
                if records.is_empty() {
                    DnsOutcome::NoRecords
                } else {
                    DnsOutcome::Records(records)
                }
            }
            Err(e) if e.is_nx_domain() => DnsOutcome::NxDomain,
            Err(e) if e.is_no_records_found() => DnsOutcome::NoRecords,
            Err(e) => DnsOutcome::Error(e.to_string()),
        }
    }

    /// TXT records, each with its character-strings concatenated.
    pub async fn txt(&self, name: &str) -> DnsOutcome {
        self.query(name, RecordKind::Txt).await
    }
}

/// Strip the trailing dot of a presentation-format name.
pub fn trim_dot(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}
