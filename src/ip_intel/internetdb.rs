//! Shodan InternetDB (`https://internetdb.shodan.io/<ip>`): free, keyless,
//! passive view of open ports, CPEs, tags and CVEs from Shodan's own scans.

use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::model::asset::ExternalIntel;
use crate::model::{IpRecord, Service, ServiceSource};
use crate::net::http::get_json;

const CACHE_TTL: Duration = Duration::from_secs(12 * 3600);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Response {
    #[serde(default)]
    cpes: Vec<String>,
    #[serde(default)]
    hostnames: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    vulns: Vec<String>,
}

/// `Ok(None)` when Shodan has no data on the IP (HTTP 404).
pub async fn lookup(ctx: &ScanContext, ip: IpAddr) -> anyhow::Result<Option<ExternalIntel>> {
    if is_private(ip) {
        return Ok(None);
    }
    let key = ip.to_string();
    let resp: Option<Response> = match ctx.cache.get("internetdb", &key, CACHE_TTL) {
        Some(cached) => cached,
        None => {
            let url = format!("https://internetdb.shodan.io/{ip}");
            let fetched = match get_json::<Response>(&ctx.http.api, &url, None, &[]).await {
                Ok(r) => Some(r),
                Err(e) if e.is_not_found() => None,
                Err(e) => return Err(e.into()),
            };
            ctx.cache.put("internetdb", &key, &fetched);
            fetched
        }
    };
    Ok(resp.map(|r| ExternalIntel {
        hostnames: r.hostnames,
        tags: r.tags,
        vulns: r.vulns,
        cpes: r.cpes,
        ports: r.ports,
    }))
}

/// Turn InternetDB's port list into services (used when nmap did not run).
pub fn services_from_intel(rec: &IpRecord) -> Vec<Service> {
    let Some(intel) = &rec.intel else {
        return Vec::new();
    };
    intel
        .ports
        .iter()
        .map(|&port| Service {
            port,
            transport: "tcp".into(),
            name: None,
            product: None,
            version: None,
            extrainfo: None,
            cpes: Vec::new(),
            tls: false,
            source: ServiceSource::InternetDb,
            tls_scan: None,
        })
        .collect()
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}
