//! NIST NVD API 2.0: the reference source for CVE details and for official
//! product names (CPE).
//! - CVE API: https://nvd.nist.gov/developers/vulnerabilities
//! - CPE API: https://nvd.nist.gov/developers/products
//!
//! Documented limits: 5 requests per rolling 30 s without an API key, 50
//! with one. Every call goes through one shared [`RateLimiter`].

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::cpe::Cpe;
use crate::context::ScanContext;
use crate::model::vuln::{CveRecord, Cvss};
use crate::net::RateLimiter;
use crate::net::http::{HttpError, get_json};

const CVE_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CPE_API: &str = "https://services.nvd.nist.gov/rest/json/cpes/2.0";
/// CVE details rarely change; KEV and EPSS come from their own daily feeds.
pub const CACHE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Cache namespaces (bump when `CveRecord` changes shape).
pub const CVE_NS: &str = "nvd-cve-v1";
const CPE_MATCH_NS: &str = "nvd-cpe-match-v1";
const CVE_PAGE: usize = 2000;
const CPE_PAGE: usize = 10_000;

pub struct NvdClient<'a> {
    ctx: &'a ScanContext,
    limiter: RateLimiter,
}

impl<'a> NvdClient<'a> {
    pub fn new(ctx: &'a ScanContext) -> Self {
        let per_30s = if ctx.keys.nvd.is_some() { 50 } else { 5 };
        NvdClient {
            ctx,
            limiter: RateLimiter::per_window(per_30s, Duration::from_secs(30)),
        }
    }

    pub fn has_key(&self) -> bool {
        self.ctx.keys.nvd.is_some()
    }

    async fn get<T: DeserializeOwned>(&self, url: &str) -> Result<T, HttpError> {
        self.limiter.wait().await;
        let headers: Vec<(&str, &str)> = self
            .ctx
            .keys
            .nvd
            .as_deref()
            .map(|k| ("apiKey", k))
            .into_iter()
            .collect();
        get_json(&self.ctx.http.api, url, None, &headers).await
    }

    /// Details of one CVE (`None` if NVD does not know it or rejected it).
    pub async fn cve(&self, id: &str) -> Result<Option<CveRecord>, HttpError> {
        let resp: CveResponse = self.get(&format!("{CVE_API}?cveId={id}")).await?;
        Ok(resp
            .vulnerabilities
            .into_iter()
            .find_map(|v| convert(v.cve)))
    }

    /// Every CVE whose NVD configurations match this product version.
    /// Cached per product version; each record is also cached by id.
    pub async fn cves_for_cpe(&self, cpe: &Cpe) -> Result<Vec<CveRecord>, HttpError> {
        let Some(match_string) = cpe.match_string() else {
            return Ok(Vec::new());
        };
        if let Some(cached) =
            self.ctx
                .cache
                .get::<Vec<CveRecord>>(CPE_MATCH_NS, &match_string, CACHE_TTL)
        {
            return Ok(cached);
        }
        let mut out = Vec::new();
        let mut start = 0;
        loop {
            let url = format!(
                "{CVE_API}?virtualMatchString={match_string}&noRejected&resultsPerPage={CVE_PAGE}&startIndex={start}"
            );
            let resp: CveResponse = self.get(&url).await?;
            let fetched = resp.vulnerabilities.len();
            out.extend(
                resp.vulnerabilities
                    .into_iter()
                    .filter_map(|v| convert(v.cve)),
            );
            start += fetched;
            if fetched == 0 || start >= resp.total_results {
                break;
            }
        }
        self.ctx.cache.put(CPE_MATCH_NS, &match_string, &out);
        for rec in &out {
            self.ctx.cache.put(CVE_NS, &rec.id, rec);
        }
        Ok(out)
    }

    /// How many CVEs affect this product version (one small request).
    pub async fn cve_count(&self, cpe: &Cpe) -> Result<usize, HttpError> {
        let Some(match_string) = cpe.match_string() else {
            return Ok(0);
        };
        let url =
            format!("{CVE_API}?virtualMatchString={match_string}&noRejected&resultsPerPage=1");
        let resp: CveResponse = self.get(&url).await?;
        Ok(resp.total_results)
    }

    /// Official product names whose dictionary entry matches `keyword`,
    /// with each entry's deprecation status.
    pub async fn search_cpes(&self, keyword: &str) -> Result<Vec<CpeEntry>, HttpError> {
        let keyword = url_encode(keyword);
        let mut out = Vec::new();
        let mut start = 0;
        loop {
            let url = format!(
                "{CPE_API}?keywordSearch={keyword}&resultsPerPage={CPE_PAGE}&startIndex={start}"
            );
            let resp: CpeResponse = self.get(&url).await?;
            let fetched = resp.products.len();
            out.extend(resp.products.into_iter().filter_map(|p| {
                Cpe::parse(&p.cpe.cpe_name).map(|cpe| CpeEntry {
                    cpe,
                    deprecated: p.cpe.deprecated,
                })
            }));
            start += fetched;
            if fetched == 0 || start >= resp.total_results {
                break;
            }
        }
        Ok(out)
    }
}

/// One entry of the NVD CPE dictionary.
#[derive(Debug, Clone)]
pub struct CpeEntry {
    pub cpe: Cpe,
    pub deprecated: bool,
}

// ── CVE API response ─────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CveResponse {
    #[serde(rename = "totalResults", default)]
    total_results: usize,
    #[serde(default)]
    vulnerabilities: Vec<VulnWrapper>,
}

#[derive(Debug, Deserialize)]
struct VulnWrapper {
    cve: NvdCve,
}

#[derive(Debug, Deserialize)]
struct NvdCve {
    id: String,
    published: Option<String>,
    #[serde(rename = "vulnStatus")]
    vuln_status: Option<String>,
    #[serde(default)]
    descriptions: Vec<LangString>,
    metrics: Option<Metrics>,
    #[serde(default)]
    configurations: Vec<Configuration>,
}

#[derive(Debug, Deserialize)]
struct LangString {
    lang: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct Metrics {
    #[serde(rename = "cvssMetricV31", default)]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV40", default)]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV30", default)]
    v30: Vec<Metric>,
    #[serde(rename = "cvssMetricV2", default)]
    v2: Vec<Metric>,
}

#[derive(Debug, Deserialize)]
struct Metric {
    #[serde(rename = "type")]
    kind: Option<String>,
    #[serde(rename = "cvssData")]
    data: CvssData,
}

#[derive(Debug, Deserialize)]
struct CvssData {
    version: String,
    #[serde(rename = "baseScore")]
    base_score: f32,
}

#[derive(Debug, Deserialize)]
struct Configuration {
    #[serde(default)]
    nodes: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Node {
    #[serde(rename = "cpeMatch", default)]
    cpe_match: Vec<CpeMatch>,
}

#[derive(Debug, Deserialize)]
struct CpeMatch {
    criteria: String,
}

// ── CPE API response ─────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct CpeResponse {
    #[serde(rename = "totalResults", default)]
    total_results: usize,
    #[serde(default)]
    products: Vec<CpeProduct>,
}

#[derive(Debug, Deserialize)]
struct CpeProduct {
    cpe: CpeItem,
}

#[derive(Debug, Deserialize)]
struct CpeItem {
    #[serde(rename = "cpeName")]
    cpe_name: String,
    #[serde(default)]
    deprecated: bool,
}

fn convert(cve: NvdCve) -> Option<CveRecord> {
    if cve.vuln_status.as_deref() == Some("Rejected") {
        return None;
    }
    let description = cve
        .descriptions
        .iter()
        .find(|d| d.lang == "en")
        .map(|d| d.value.clone())
        .unwrap_or_default();
    let cvss = cve.metrics.as_ref().and_then(pick_cvss);
    let products: BTreeSet<String> = cve
        .configurations
        .iter()
        .flat_map(|c| c.nodes.iter())
        .flat_map(|n| n.cpe_match.iter())
        .filter_map(|m| Cpe::parse(&m.criteria).map(|c| c.vendor_product()))
        .collect();
    Some(CveRecord {
        id: cve.id,
        description,
        cvss,
        published: cve.published,
        products,
        kev: None,
        epss: None,
    })
}

/// Prefer CVSS v3.1, then v4.0, v3.0, v2; prefer NVD's own ("Primary") score.
fn pick_cvss(m: &Metrics) -> Option<Cvss> {
    [&m.v31, &m.v40, &m.v30, &m.v2]
        .into_iter()
        .find_map(|list| {
            list.iter()
                .find(|x| x.kind.as_deref() == Some("Primary"))
                .or_else(|| list.first())
                .map(|x| Cvss {
                    score: x.data.base_score,
                    version: x.data.version.clone(),
                })
        })
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shape of a real NVD CVE API 2.0 answer (trimmed).
    const SAMPLE: &str = r#"{
      "resultsPerPage": 1, "startIndex": 0, "totalResults": 1,
      "vulnerabilities": [{ "cve": {
        "id": "CVE-2023-44487", "published": "2023-10-10T14:15:10.883",
        "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "HTTP/2 rapid reset."}],
        "metrics": {
          "cvssMetricV31": [
            {"source": "x", "type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 5.3}},
            {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5}}
          ]
        },
        "configurations": [{"nodes": [{"cpeMatch": [
          {"vulnerable": true, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}
        ]}]}]
      }}]
    }"#;

    #[test]
    fn converts_cve_records() {
        let resp: CveResponse = serde_json::from_str(SAMPLE).unwrap();
        let rec = resp
            .vulnerabilities
            .into_iter()
            .find_map(|v| convert(v.cve))
            .unwrap();
        assert_eq!(rec.id, "CVE-2023-44487");
        let cvss = rec.cvss.unwrap();
        assert_eq!((cvss.score, cvss.version.as_str()), (7.5, "3.1"));
        assert!(rec.products.contains("f5:nginx"));
    }

    #[test]
    fn parses_cpe_dictionary_entries() {
        let json = r#"{"resultsPerPage": 2, "startIndex": 0, "totalResults": 2, "products": [
            {"cpe": {"deprecated": true,  "cpeName": "cpe:2.3:a:varnish-cache:varnish:6.0.0:*:*:*:*:*:*:*"}},
            {"cpe": {"deprecated": false, "cpeName": "cpe:2.3:a:varnish_cache_project:varnish_cache:6.0.0:*:*:*:*:*:*:*"}}
        ]}"#;
        let resp: CpeResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.total_results, 2);
        assert!(resp.products[0].cpe.deprecated);
        assert_eq!(
            resp.products[1].cpe.cpe_name.split(':').nth(3),
            Some("varnish_cache_project")
        );
    }
}
