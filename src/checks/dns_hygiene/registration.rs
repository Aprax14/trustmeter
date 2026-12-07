//! Domain registration via RDAP (rdap.org bootstraps to the registry).
//! Some registries (e.g. EURid for .eu) publish no RDAP service.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::context::ScanContext;
use crate::model::{Finding, RuleId};
use crate::net::http::get_json;

const EXPIRY_WARNING_DAYS: i64 = 30;

#[derive(Debug, Deserialize)]
struct RdapDomain {
    #[serde(default)]
    events: Vec<RdapEvent>,
    #[serde(default)]
    status: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RdapEvent {
    #[serde(rename = "eventAction")]
    action: String,
    #[serde(rename = "eventDate")]
    date: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Registration {
    pub registered: Option<Timestamp>,
    pub expires: Option<Timestamp>,
    pub status: Vec<String>,
}

impl Registration {
    pub fn summary(&self) -> String {
        format!(
            "expires {}; status: {}",
            self.expires
                .map(|d| d.strftime("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "unknown".into()),
            if self.status.is_empty() {
                "none".into()
            } else {
                self.status.join(", ")
            }
        )
    }
}

pub async fn lookup(ctx: &ScanContext, domain: &str) -> anyhow::Result<Registration> {
    let url = format!("https://rdap.org/domain/{domain}");
    let rdap: RdapDomain = get_json(
        &ctx.http.api,
        &url,
        None,
        &[("accept", "application/rdap+json")],
    )
    .await
    .map_err(|e| {
        if e.is_not_found() {
            anyhow::anyhow!("the registry for this TLD offers no RDAP service")
        } else {
            anyhow::anyhow!(e)
        }
    })?;
    let event = |name: &str| {
        rdap.events
            .iter()
            .find(|e| e.action == name)
            .and_then(|e| e.date.parse::<Timestamp>().ok())
    };
    Ok(Registration {
        registered: event("registration"),
        expires: event("expiration"),
        status: rdap.status.clone(),
    })
}

pub fn assess(domain: &str, reg: &Registration) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(exp) = reg.expires {
        let days = exp.duration_since(Timestamp::now()).as_hours() / 24;
        if days <= EXPIRY_WARNING_DAYS {
            out.push(
                Finding::new(RuleId::DomainExpiringSoon, domain).with_evidence(format!(
                    "registration expires {} ({days} days)",
                    exp.strftime("%Y-%m-%d")
                )),
            );
        }
    }
    let locked = reg.status.iter().any(|s| {
        s.replace(' ', "")
            .eq_ignore_ascii_case("clienttransferprohibited")
    });
    if !reg.status.is_empty() && !locked {
        out.push(
            Finding::new(RuleId::DomainTransferLockMissing, domain)
                .with_evidence(format!("RDAP status: {}", reg.status.join(", "))),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(expires: Timestamp) -> Registration {
        Registration {
            registered: None,
            expires: Some(expires),
            status: vec!["client transfer prohibited".into()],
        }
    }

    #[test]
    fn expiring_domain_is_flagged() {
        let soon = Timestamp::now() + jiff::SignedDuration::from_hours(24 * 10);
        let findings = assess("example.com", &reg(soon));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, RuleId::DomainExpiringSoon);

        let later = Timestamp::now() + jiff::SignedDuration::from_hours(24 * 90);
        assert!(assess("example.com", &reg(later)).is_empty());
    }
}
