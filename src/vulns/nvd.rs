//! NIST NVD API 2.0: the reference source for CVE details and for official
//! product names (CPE).
//! - CVE API: https://nvd.nist.gov/developers/vulnerabilities
//! - CPE API: https://nvd.nist.gov/developers/products
//!
//! Documented limits: 5 requests per rolling 30 s without an API key, 50
//! with one. Every call goes through one shared [`RateLimiter`].
//!
//! Which CVEs affect a product version is decided here: every CVE of the
//! product is fetched once (`virtualMatchString` with vendor and product
//! only) and the version is checked against each CVE's own affected
//! ranges. `virtualMatchString` with a version only compares match strings
//! ("filters CVE more broadly than cpeName", NVD docs): with "7.6p1" it
//! returned the same 77 CVEs for every OpenSSH version. `cpeName` does
//! check ranges and gives the same lists as this code, but needs the
//! dictionary's spelling of the version ("7.6:p1") for every product.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::cpe::Cpe;
use crate::context::ScanContext;
use crate::model::vuln::{CveRecord, Cvss};
use crate::net::RateLimiter;
use crate::net::http::{HttpError, get_json};
use crate::vulns::vercmp::verrevcmp;

const CVE_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CPE_API: &str = "https://services.nvd.nist.gov/rest/json/cpes/2.0";
/// CVE details rarely change; KEV and EPSS come from their own daily feeds.
pub const CACHE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Cache namespaces (bump when `CveRecord` changes shape).
pub const CVE_NS: &str = "nvd-cve-v1";
const PRODUCT_NS: &str = "nvd-product-v1";
/// A product's CVE list gains entries every day.
const PRODUCT_TTL: Duration = Duration::from_secs(24 * 3600);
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

    /// Every CVE whose NVD configurations include this product version.
    pub async fn cves_for_cpe(&self, cpe: &Cpe) -> Result<Vec<CveRecord>, HttpError> {
        let Some(version) = cpe.version.as_deref() else {
            return Ok(Vec::new());
        };
        Ok(self
            .cves_for_product(cpe)
            .await?
            .into_iter()
            .filter(|c| c.ranges.iter().any(|r| r.contains(version)))
            .map(|c| c.record)
            .collect())
    }

    /// Every CVE of the product (any version), with the version ranges NVD
    /// gives for it. Cached per product; each record is also cached by id.
    async fn cves_for_product(&self, cpe: &Cpe) -> Result<Vec<ProductCve>, HttpError> {
        let product = format!("cpe:2.3:{}:{}:{}", cpe.part, cpe.vendor, cpe.product);
        if let Some(cached) =
            self.ctx
                .cache
                .get::<Vec<ProductCve>>(PRODUCT_NS, &product, PRODUCT_TTL)
        {
            return Ok(cached);
        }
        let mut out = Vec::new();
        let mut start = 0;
        loop {
            let url = format!(
                "{CVE_API}?virtualMatchString={product}&noRejected&resultsPerPage={CVE_PAGE}&startIndex={start}"
            );
            let resp: CveResponse = self.get(&url).await?;
            let fetched = resp.vulnerabilities.len();
            out.extend(resp.vulnerabilities.into_iter().filter_map(|v| {
                let ranges = affected_ranges(&v.cve, cpe);
                convert(v.cve).map(|record| ProductCve { record, ranges })
            }));
            start += fetched;
            if fetched == 0 || start >= resp.total_results {
                break;
            }
        }
        self.ctx.cache.put(PRODUCT_NS, &product, &out);
        for c in &out {
            self.ctx.cache.put(CVE_NS, &c.record.id, &c.record);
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

/// A CVE of a product with the versions NVD marks as vulnerable.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProductCve {
    record: CveRecord,
    ranges: Vec<AffectedRange>,
}

/// One vulnerable `cpeMatch` entry of a CVE for one product.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AffectedRange {
    /// Version of the criteria with its update ("9.3p1"); `None` for `*`.
    version: Option<String>,
    /// The criteria's update is `*`: "7.6" also covers "7.6p1".
    any_update: bool,
    start_including: Option<String>,
    start_excluding: Option<String>,
    end_including: Option<String>,
    end_excluding: Option<String>,
}

impl AffectedRange {
    fn has_bounds(&self) -> bool {
        self.start_including.is_some()
            || self.start_excluding.is_some()
            || self.end_including.is_some()
            || self.end_excluding.is_some()
    }

    /// Whether `v` (as detected: "7.6p1", "2.4.52") is in the range.
    fn contains(&self, v: &str) -> bool {
        if !self.has_bounds() {
            return match &self.version {
                // `*` without bounds: NVD lists every version.
                None => true,
                Some(exact) => {
                    verrevcmp(v, exact) == Ordering::Equal
                        || (self.any_update && without_update(v) == exact.as_str())
                }
            };
        }
        let cmp = |bound: &Option<String>| bound.as_deref().map(|b| verrevcmp(v, b));
        cmp(&self.start_including).is_none_or(|o| o != Ordering::Less)
            && cmp(&self.start_excluding).is_none_or(|o| o == Ordering::Greater)
            && cmp(&self.end_including).is_none_or(|o| o != Ordering::Greater)
            && cmp(&self.end_excluding).is_none_or(|o| o == Ordering::Less)
    }
}

/// "7.6p1" → "7.6": a trailing update suffix (letters, then digits) off.
fn without_update(v: &str) -> &str {
    static SUFFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(\d+(?:\.\d+)*)[a-z]+\d*$").expect("valid regex"));
    SUFFIX
        .captures(v)
        .and_then(|c| c.get(1))
        .map_or(v, |m| m.as_str())
}

/// The vulnerable ranges a CVE gives for `cpe`'s vendor and product.
/// Platform conditions ("only on Windows") are not checked.
fn affected_ranges(cve: &NvdCve, cpe: &Cpe) -> Vec<AffectedRange> {
    cve.configurations
        .iter()
        .flat_map(|c| c.nodes.iter())
        .flat_map(|n| n.cpe_match.iter())
        .filter(|m| m.vulnerable)
        .filter_map(|m| {
            let f: Vec<&str> = m.criteria.split(':').collect();
            let (part, vendor, product, version, update) = (
                *f.get(2)?,
                *f.get(3)?,
                *f.get(4)?,
                *f.get(5)?,
                f.get(6).copied().unwrap_or("*"),
            );
            if (part, vendor, product)
                != (cpe.part.as_str(), cpe.vendor.as_str(), cpe.product.as_str())
            {
                return None;
            }
            let version = match (version, update) {
                ("*", _) => None,
                (v, "*" | "-" | "") => Some(v.to_string()),
                (v, u) if u.starts_with('p') && u[1..].bytes().all(|b| b.is_ascii_digit()) => {
                    Some(format!("{v}{u}"))
                }
                (v, u) => Some(format!("{v}~{u}")),
            };
            Some(AffectedRange {
                version,
                any_update: update == "*",
                start_including: m.version_start_including.clone(),
                start_excluding: m.version_start_excluding.clone(),
                end_including: m.version_end_including.clone(),
                end_excluding: m.version_end_excluding.clone(),
            })
        })
        .collect()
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
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    criteria: String,
    #[serde(default)]
    vulnerable: bool,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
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

    /// Real NVD configurations, trimmed: CVE-2001-0144 lists old versions
    /// one by one, CVE-2023-38408 uses a range plus 9.3 updates, and
    /// CVE-2024-6387 two ranges (before 4.4p1, 8.5p1 to before 9.8p1).
    const OPENSSH: &str = r#"{"totalResults": 3, "vulnerabilities": [
      {"cve": {"id": "CVE-2001-0144", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:1.2.2:*:*:*:*:*:*:*"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:2.2:*:*:*:*:*:*:*"}]}]}]}},
      {"cve": {"id": "CVE-2023-38408", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "9.3"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.3:-:*:*:*:*:*:*"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.3:p1:*:*:*:*:*:*"},
        {"vulnerable": false, "criteria": "cpe:2.3:o:fedoraproject:fedora:38:*:*:*:*:*:*:*"}]}]}]}},
      {"cve": {"id": "CVE-2024-6387", "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.4"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:4.4:-:*:*:*:*:*:*"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.5", "versionEndExcluding": "9.8"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:openbsd:openssh:9.8:-:*:*:*:*:*:*"}]}]}]}}
    ]}"#;

    fn affected(version: &str) -> Vec<String> {
        let ssh = Cpe::new("openbsd", "openssh", version);
        let resp: CveResponse = serde_json::from_str(OPENSSH).unwrap();
        resp.vulnerabilities
            .iter()
            .filter(|v| {
                affected_ranges(&v.cve, &ssh)
                    .iter()
                    .any(|r| r.contains(version))
            })
            .map(|v| v.cve.id.clone())
            .collect()
    }

    #[test]
    fn versions_are_checked_against_nvd_ranges() {
        // NVD's own filter returns all three for every version.
        assert_eq!(affected("7.6p1"), ["CVE-2023-38408"]);
        assert_eq!(affected("8.9p1"), ["CVE-2023-38408", "CVE-2024-6387"]);
        assert_eq!(affected("9.3p1"), ["CVE-2023-38408", "CVE-2024-6387"]);
        assert!(affected("9.3p2").contains(&"CVE-2024-6387".to_string()));
        assert!(affected("10.2p1").is_empty());
        // 2.2 is old enough for all three.
        assert_eq!(
            affected("2.2"),
            ["CVE-2001-0144", "CVE-2023-38408", "CVE-2024-6387"]
        );
        assert_eq!(affected("4.3p2"), ["CVE-2023-38408", "CVE-2024-6387"]);
    }

    #[test]
    fn exact_criteria_and_updates() {
        let any_update = AffectedRange {
            version: Some("7.6".into()),
            any_update: true,
            start_including: None,
            start_excluding: None,
            end_including: None,
            end_excluding: None,
        };
        assert!(any_update.contains("7.6") && any_update.contains("7.6p1"));
        assert!(!any_update.contains("7.7p1"));
        let all = AffectedRange {
            version: None,
            any_update: true,
            ..any_update.clone()
        };
        assert!(all.contains("1.0"));
        assert_eq!(without_update("8.9p1"), "8.9");
        assert_eq!(without_update("2.4.52"), "2.4.52");
    }

    /// Needs network: NVD's whole OpenSSH and PHP lists, checked locally.
    #[tokio::test]
    #[ignore = "network"]
    async fn real_nvd_versions_differ() {
        let ctx = ScanContext::for_network_tests();
        let nvd = NvdClient::new(&ctx);
        let ids = |v: Vec<CveRecord>| -> BTreeSet<String> { v.into_iter().map(|r| r.id).collect() };
        let old = ids(nvd
            .cves_for_cpe(&Cpe::new("openbsd", "openssh", "7.6p1"))
            .await
            .unwrap());
        let new = ids(nvd
            .cves_for_cpe(&Cpe::new("openbsd", "openssh", "10.2p1"))
            .await
            .unwrap());
        eprintln!("openssh 7.6p1: {}, 10.2p1: {}", old.len(), new.len());
        assert!(!old.contains("CVE-2001-0144") && !old.contains("CVE-2024-6387"));
        assert!(old.contains("CVE-2023-38408") && !new.contains("CVE-2023-38408"));
        let php_old = ids(nvd
            .cves_for_cpe(&Cpe::new("php", "php", "5.2.0"))
            .await
            .unwrap());
        let php_new = ids(nvd
            .cves_for_cpe(&Cpe::new("php", "php", "8.3.36"))
            .await
            .unwrap());
        eprintln!("php 5.2.0: {}, 8.3.36: {}", php_old.len(), php_new.len());
        assert!(php_new.len() < php_old.len());
        assert!(!php_new.contains("CVE-1999-0058"));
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
