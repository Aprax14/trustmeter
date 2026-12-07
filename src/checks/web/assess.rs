use super::cookies;
use super::probe::{HttpResponseInfo, WebProbe};
use crate::model::{Confidence, Finding, RuleId};

/// Page titles that identify management consoles.
const ADMIN_TITLES: &[&str] = &[
    "portainer",
    "phpmyadmin",
    "adminer",
    "pgadmin",
    "grafana",
    "kibana",
    "jenkins",
    "webmin",
    "cpanel",
    "plesk",
    "proxmox",
    "rabbitmq management",
    "zabbix",
    "nagios",
    "sonarqube",
    "minio console",
    "traefik",
    "uptime kuma",
    "router",
    "fortigate",
    "sophos",
    "pfsense",
    "opnsense",
    "mikrotik",
    "routeros",
    "ilo",
    "idrac",
    "vmware esxi",
    "vcenter",
    "synology",
    "qnap",
    "unifi",
    "netdata",
    "prometheus",
    "tomcat manager",
    "glassfish",
    "weblogic",
    "jboss",
    "wildfly",
    "solr admin",
    "elasticsearch",
    "couchdb",
    "mongo express",
    "redis commander",
    "phppgadmin",
    "roundcube",
    "outlook web app",
    "citrix gateway",
];

pub fn assess(probes: &[WebProbe]) -> Vec<Finding> {
    let mut out = Vec::new();
    for p in probes {
        https_enforcement(p, &mut out);
        if let Some(resp) = &p.https {
            security_headers(&p.host, resp, &mut out);
            cookies::assess(&p.host, resp, &mut out);
        }
        for resp in [p.https.as_ref(), p.http.as_ref()].into_iter().flatten() {
            version_disclosure(&p.host, resp, &mut out);
        }
        // Prefer what is served over HTTPS; fall back to HTTP.
        if let Some(resp) = p.https.as_ref().or(p.http.as_ref()) {
            page_content(&p.host, resp, &mut out);
        }
    }
    out
}

fn https_enforcement(p: &WebProbe, out: &mut Vec<Finding>) {
    let Some(http) = &p.http else { return };
    let redirects_to_https = (300..400).contains(&http.status)
        && http
            .header("location")
            .is_some_and(|l| l.to_ascii_lowercase().starts_with("https://"));
    if redirects_to_https {
        return;
    }
    let evidence = if p.https.is_none() {
        format!(
            "{}: plain HTTP only (HTTP {}), no HTTPS listener",
            p.host, http.status
        )
    } else {
        format!(
            "{}: http:// answers {}{}",
            p.host,
            http.status,
            http.header("location")
                .map(|l| format!(" → {l}"))
                .unwrap_or_default()
        )
    };
    out.push(Finding::new(RuleId::HttpsNotEnforced, &p.host).with_evidence(evidence));
}

fn security_headers(host: &str, resp: &HttpResponseInfo, out: &mut Vec<Finding>) {
    // HSTS matters on any HTTPS response, including redirects.
    if resp.header("strict-transport-security").is_none() && resp.status < 500 {
        out.push(Finding::new(RuleId::HstsMissing, host));
    }
    // Page-level headers only make sense on HTML pages actually served.
    if !(200..300).contains(&resp.status) || !resp.is_html() {
        return;
    }
    let csp = resp.header("content-security-policy");
    if csp.is_none() {
        out.push(Finding::new(RuleId::CspMissing, host));
    }
    let frame_ancestors = csp.is_some_and(|c| c.contains("frame-ancestors"));
    if resp.header("x-frame-options").is_none() && !frame_ancestors {
        out.push(Finding::new(RuleId::ClickjackingProtectionMissing, host));
    }
    if resp.header("x-content-type-options").is_none() {
        out.push(Finding::new(RuleId::ContentTypeOptionsMissing, host));
    }
}

fn version_disclosure(host: &str, resp: &HttpResponseInfo, out: &mut Vec<Finding>) {
    for name in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(value) = resp.header(name)
            && value.chars().any(|c| c.is_ascii_digit())
        {
            out.push(
                Finding::new(RuleId::VersionDisclosure, host)
                    .with_evidence(format!("{host}: {name}: {value}")),
            );
            return;
        }
    }
}

fn page_content(host: &str, resp: &HttpResponseInfo, out: &mut Vec<Finding>) {
    let title = resp.title.as_deref().unwrap_or_default();
    let lower = title.to_ascii_lowercase();
    if lower.starts_with("index of /") {
        out.push(
            Finding::new(RuleId::DirectoryListing, host)
                .with_evidence(format!("{host}: \"{title}\"")),
        );
        return;
    }
    if let Some(product) = ADMIN_TITLES.iter().find(|p| contains_word(&lower, p)) {
        out.push(
            Finding::new(RuleId::ExposedAdminInterface, host)
                .with_confidence(Confidence::Likely)
                .with_evidence(format!("{host}: page title \"{title}\" ({product})")),
        );
    }
}

/// Whole-word match, so "ilo" does not match "pilot".
fn contains_word(haystack: &str, needle: &str) -> bool {
    haystack.match_indices(needle).any(|(i, _)| {
        let before = haystack[..i].chars().next_back();
        let after = haystack[i + needle.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric()) && !after.is_some_and(|c| c.is_alphanumeric())
    })
}

#[cfg(test)]
mod tests {
    use super::contains_word;

    #[test]
    fn word_match() {
        assert!(contains_word("hp ilo 5", "ilo"));
        assert!(!contains_word("autopilot", "ilo"));
        assert!(contains_word("portainer", "portainer"));
    }
}
