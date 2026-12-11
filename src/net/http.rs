use std::time::Duration;

use reqwest::{Client, StatusCode, redirect};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub const USER_AGENT: &str = concat!(
    "trustmeter/",
    env!("CARGO_PKG_VERSION"),
    " (third-party security assessment)"
);

const MAX_ATTEMPTS: u32 = 4;
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid response: {0}")]
    Decode(String),
}

impl HttpError {
    pub fn is_not_found(&self) -> bool {
        matches!(self, HttpError::Status { status: 404, .. })
    }
}

/// The two HTTP clients the tool needs.
#[derive(Clone)]
pub struct HttpClients {
    /// For public APIs: certificate verification on, redirects followed.
    pub api: Client,
    /// For probing the target's web servers: no redirects (we inspect them),
    /// invalid certificates accepted (the TLS module reports them).
    pub probe: Client,
}

impl HttpClients {
    pub fn new() -> anyhow::Result<Self> {
        let api = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(15))
            .build()?;
        let probe = Client::builder()
            .user_agent(USER_AGENT)
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(6))
            .redirect(redirect::Policy::none())
            .tls_danger_accept_invalid_certs(true)
            .build()?;
        Ok(HttpClients { api, probe })
    }
}

/// GET a JSON document, retrying on 429/5xx with `Retry-After` support.
pub async fn get_json<T: DeserializeOwned>(
    client: &Client,
    url: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<T, HttpError> {
    let body = get_text(client, url, bearer, extra_headers).await?;
    serde_json::from_str(&body).map_err(|e| {
        let preview: String = body.chars().take(200).collect();
        HttpError::Decode(format!("{e}; body starts with: {preview}"))
    })
}

/// GET a text body with the same retry policy as [`get_json`].
pub async fn get_text(
    client: &Client,
    url: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<String, HttpError> {
    send_text(url, || {
        let mut req = client.get(url);
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        req
    })
    .await
}

/// POST a JSON body and decode a JSON answer, with the retry policy of
/// [`get_json`].
pub async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
    client: &Client,
    url: &str,
    body: &B,
) -> Result<T, HttpError> {
    let body = send_text(url, || client.post(url).json(body)).await?;
    serde_json::from_str(&body).map_err(|e| {
        let preview: String = body.chars().take(200).collect();
        HttpError::Decode(format!("{e}; body starts with: {preview}"))
    })
}

/// Send the request `build` makes, retrying on 429/5xx (honouring
/// `Retry-After`) and on transport errors.
async fn send_text(
    url: &str,
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Result<String, HttpError> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let result = build().send().await;
        let wait = match result {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return resp
                        .text()
                        .await
                        .map_err(|e| HttpError::Transport(e.to_string()));
                }
                if !is_retryable(status) || attempt >= MAX_ATTEMPTS {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(HttpError::Status {
                        status: status.as_u16(),
                        body: body.chars().take(300).collect(),
                    });
                }
                retry_after(&resp).unwrap_or_else(|| backoff(attempt))
            }
            Err(e) => {
                if attempt >= MAX_ATTEMPTS {
                    return Err(HttpError::Transport(e.to_string()));
                }
                backoff(attempt)
            }
        };
        tracing::debug!("retrying {url} in {wait:?} (attempt {attempt})");
        tokio::time::sleep(wait.min(MAX_RETRY_WAIT)).await;
    }
}

fn is_retryable(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

fn retry_after(resp: &reqwest::Response) -> Option<Duration> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(Duration::from_secs)
}

fn backoff(attempt: u32) -> Duration {
    Duration::from_secs(2u64.pow(attempt))
}
