//! Cookie flags (Secure, HttpOnly, SameSite) of the `Set-Cookie` headers
//! served on the home page. Only names and attributes are kept: cookie
//! values may be session tokens and never reach the report.

use serde::Serialize;

use super::probe::HttpResponseInfo;
use crate::model::{Finding, RuleId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CookieFlags {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    /// Lower-cased SameSite value, if any.
    pub same_site: Option<String>,
}

/// Parse one `Set-Cookie` header value, dropping the cookie value.
pub fn parse(header: &str) -> Option<CookieFlags> {
    let mut parts = header.split(';');
    let (name, _value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut flags = CookieFlags {
        name: name.to_string(),
        secure: false,
        http_only: false,
        same_site: None,
    };
    for attr in parts {
        let (key, value) = attr.split_once('=').unwrap_or((attr, ""));
        match key.trim().to_ascii_lowercase().as_str() {
            "secure" => flags.secure = true,
            "httponly" => flags.http_only = true,
            "samesite" => flags.same_site = Some(value.trim().to_ascii_lowercase()),
            _ => {}
        }
    }
    Some(flags)
}

/// Names of cookies that typically carry a server session. Only these must
/// be HttpOnly: consent, analytics and CSRF cookies are legitimately read by
/// JavaScript.
fn is_session_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["sess", "sid", "auth", "token", "login"]
        .iter()
        .any(|k| n.contains(k))
}

/// Problems of one cookie served over HTTPS, empty when it is fine.
fn issues(c: &CookieFlags) -> Vec<&'static str> {
    let mut out = Vec::new();
    if !c.secure {
        out.push("no Secure");
    }
    if is_session_cookie(&c.name) && !c.http_only {
        out.push("session cookie without HttpOnly");
    }
    out
}

/// One finding per host listing every cookie with weak flags. Only HTTPS
/// responses are assessed: over plain HTTP no flag helps, and that case is
/// `https_not_enforced`.
pub fn assess(host: &str, resp: &HttpResponseInfo, out: &mut Vec<Finding>) {
    let weak: Vec<String> = resp
        .cookies
        .iter()
        .filter_map(|c| {
            let issues = issues(c);
            (!issues.is_empty()).then(|| format!("{} ({})", c.name, issues.join(", ")))
        })
        .collect();
    if !weak.is_empty() {
        out.push(
            Finding::new(RuleId::InsecureCookie, host)
                .with_evidence(format!("{host}: {}", weak.join("; "))),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags_and_drops_the_value() {
        let c = parse("PHPSESSID=abc123; path=/; Secure; HttpOnly; SameSite=Lax").unwrap();
        assert_eq!(c.name, "PHPSESSID");
        assert!(c.secure && c.http_only);
        assert_eq!(c.same_site.as_deref(), Some("lax"));
        assert!(parse("garbage").is_none());
        assert!(parse("=v; Secure").is_none());
    }

    #[test]
    fn only_session_cookies_need_http_only() {
        let session = parse("JSESSIONID=x; Path=/").unwrap();
        assert_eq!(
            issues(&session),
            ["no Secure", "session cookie without HttpOnly"]
        );
        let consent = parse("cookie_consent=yes; Secure; SameSite=Lax").unwrap();
        assert!(issues(&consent).is_empty());
    }
}
