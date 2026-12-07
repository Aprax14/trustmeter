use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use reqwest::Client;
use serde::Serialize;

use super::cookies::{self, CookieFlags};

/// Bytes of the body kept for most hosts (titles, fingerprints).
pub const DEFAULT_BODY_LIMIT: usize = 64 * 1024;
/// Bytes kept for the partner's home pages: links to group companies often
/// sit in the footer of large pages.
pub const HOMEPAGE_BODY_LIMIT: usize = 1024 * 1024;

/// Response headers we care about (lower-case names).
const KEPT_HEADERS: &[&str] = &[
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "location",
    "content-type",
];

#[derive(Debug, Clone, Serialize)]
pub struct HttpResponseInfo {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub title: Option<String>,
    /// `Set-Cookie` names and flags (values dropped).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cookies: Vec<CookieFlags>,
    #[serde(skip)]
    pub body_head: String,
}

impl HttpResponseInfo {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub fn is_html(&self) -> bool {
        self.header("content-type")
            .is_some_and(|c| c.contains("text/html"))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WebProbe {
    pub host: String,
    pub http: Option<HttpResponseInfo>,
    pub https: Option<HttpResponseInfo>,
}

pub async fn probe(client: &Client, host: &str, body_limit: usize) -> WebProbe {
    let (http_url, https_url) = (format!("http://{host}/"), format!("https://{host}/"));
    let (http, https) = tokio::join!(
        get_limited(client, &http_url, body_limit),
        get_limited(client, &https_url, body_limit)
    );
    WebProbe {
        host: host.to_string(),
        http,
        https,
    }
}

pub async fn get(client: &Client, url: &str) -> Option<HttpResponseInfo> {
    get_limited(client, url, DEFAULT_BODY_LIMIT).await
}

async fn get_limited(client: &Client, url: &str, body_limit: usize) -> Option<HttpResponseInfo> {
    let resp = client.get(url).send().await.ok()?;
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .filter(|(k, _)| KEPT_HEADERS.contains(&k.as_str()))
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                v.to_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let cookies = resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().and_then(cookies::parse))
        .collect();
    let body_head = read_head(resp, body_limit).await;
    Some(HttpResponseInfo {
        status,
        headers,
        title: extract_title(&body_head),
        cookies,
        body_head,
    })
}

/// Read at most `limit` bytes of the body.
async fn read_head(mut resp: reqwest::Response, limit: usize) -> String {
    let mut buf: Vec<u8> = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        buf.extend_from_slice(&chunk);
        if buf.len() >= limit {
            buf.truncate(limit);
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn extract_title(body: &str) -> Option<String> {
    static TITLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("valid regex"));
    TITLE
        .captures(body)
        .map(|c| c[1].split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|t| !t.is_empty())
        .map(|t| t.chars().take(120).collect())
}

/// RFC 9116 security.txt at the apex (falls back to the legacy path).
pub async fn fetch_security_txt(client: &Client, domain: &str) -> Option<String> {
    for path in ["/.well-known/security.txt", "/security.txt"] {
        let Some(resp) = get(client, &format!("https://{domain}{path}")).await else {
            continue;
        };
        if resp.status == 200 && resp.body_head.to_ascii_lowercase().contains("contact:") {
            return Some(resp.body_head.chars().take(2000).collect());
        }
    }
    None
}
