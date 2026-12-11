use std::path::PathBuf;

use serde::Serialize;

use crate::dns::DnsClient;
use crate::model::Coverage;
use crate::net::{DiskCache, HttpClients};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    Passive,
    Active,
}

impl ScanMode {
    pub fn is_active(&self) -> bool {
        matches!(self, ScanMode::Active)
    }

    pub fn label(&self) -> &'static str {
        match self {
            ScanMode::Passive => "passive",
            ScanMode::Active => "active",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ApiKeys {
    pub nvd: Option<String>,
    pub ctlogs: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub max_hosts: usize,
    pub concurrency: usize,
    pub nmap_ports: Option<String>,
    pub exploitdb_path: PathBuf,
}

/// Everything a pipeline stage needs: clients, keys, settings and the
/// coverage log. Passed by reference to every module.
pub struct ScanContext {
    pub mode: ScanMode,
    pub http: HttpClients,
    pub dns: DnsClient,
    pub cache: DiskCache,
    pub keys: ApiKeys,
    pub settings: Settings,
    pub coverage: Coverage,
}

#[cfg(test)]
impl ScanContext {
    /// Passive context with real network clients and no disk cache, for
    /// the tests marked `#[ignore = "network"]`.
    pub fn for_network_tests() -> ScanContext {
        ScanContext {
            mode: ScanMode::Passive,
            http: crate::net::HttpClients::new().unwrap(),
            dns: crate::dns::DnsClient::system().unwrap(),
            cache: crate::net::DiskCache::new(false),
            keys: ApiKeys::default(),
            settings: Settings {
                max_hosts: 1,
                concurrency: 1,
                nmap_ports: None,
                exploitdb_path: Default::default(),
            },
            coverage: Coverage::default(),
        }
    }
}
