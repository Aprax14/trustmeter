//! RIPEstat (https://stat.ripe.net), RIPE NCC's free public API: network
//! owner (ASN, holder, prefix) and registration country of an IP.
//! Covers all regions, not just RIPE's.

use std::net::IpAddr;

use serde::Deserialize;

use crate::context::ScanContext;
use crate::model::NetworkInfo;
use crate::net::http::get_json;

const BASE: &str = "https://stat.ripe.net/data";

#[derive(Debug, Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Debug, Deserialize)]
struct PrefixOverview {
    #[serde(default)]
    asns: Vec<Asn>,
    resource: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Asn {
    asn: u32,
    holder: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CountryStats {
    #[serde(default)]
    located_resources: Vec<Located>,
}

#[derive(Debug, Deserialize)]
struct Located {
    location: Option<String>,
}

pub async fn lookup(ctx: &ScanContext, ip: IpAddr) -> anyhow::Result<NetworkInfo> {
    let prefix_url = format!("{BASE}/prefix-overview/data.json?resource={ip}&sourceapp=trustmeter");
    let country_url =
        format!("{BASE}/rir-stats-country/data.json?resource={ip}&sourceapp=trustmeter");
    let (prefix, country) = tokio::join!(
        get_json::<Envelope<PrefixOverview>>(&ctx.http.api, &prefix_url, None, &[]),
        get_json::<Envelope<CountryStats>>(&ctx.http.api, &country_url, None, &[]),
    );
    let prefix = prefix?.data;
    let first = prefix.asns.into_iter().next();
    Ok(NetworkInfo {
        asn: first.as_ref().map(|a| a.asn),
        as_name: first.and_then(|a| a.holder),
        prefix: prefix.resource,
        country: country.ok().and_then(|c| {
            c.data
                .located_resources
                .into_iter()
                .find_map(|l| l.location)
        }),
    })
}
