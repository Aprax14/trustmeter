//! DKIM: selectors cannot be listed, so we try common ones (Microsoft 365,
//! Google Workspace, popular ESPs and hosting panels). Not finding a key is
//! weak evidence, reported with low confidence.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures::future::join_all;
use x509_parser::prelude::FromDer;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::dns::{DnsClient, RecordKind};
use crate::model::{Confidence, Finding, RuleId};

const SELECTORS: &[&str] = &[
    "default",
    "selector1",
    "selector2",
    "google",
    "k1",
    "k2",
    "k3",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
    "mx",
    "key1",
    "key2",
    "sig1",
    "everlytickey1",
    "mandrill",
    "mailjet",
    "sendgrid",
    "zendesk1",
    "zoho",
    "protonmail",
    "protonmail2",
    "fm1",
    "fm2",
    "mxvault",
    "x",
    "200608",
    "20161025",
    "20210112",
    "20230601",
    "dkim1",
    "domainkey",
    "aruba",
    "register",
    "ovh",
];

const MIN_RSA_BITS: usize = 1024;

pub struct DkimResult {
    pub selectors: Vec<String>,
    pub findings: Vec<Finding>,
}

pub async fn check(dns: &DnsClient, domain: &str) -> DkimResult {
    let lookups = SELECTORS.iter().map(|sel| async move {
        let name = format!("{sel}._domainkey.{domain}");
        let key = dns
            .txt(&name)
            .await
            .values(RecordKind::Txt)
            .into_iter()
            .find(|t| t.contains("p="));
        (sel.to_string(), key)
    });
    let found: Vec<(String, String)> = join_all(lookups)
        .await
        .into_iter()
        .filter_map(|(sel, key)| key.map(|k| (sel, k)))
        .collect();

    let mut findings = Vec::new();
    if found.is_empty() {
        findings.push(
            Finding::new(RuleId::DkimNotFound, domain)
                .with_confidence(Confidence::Unverified)
                .with_evidence(format!(
                    "none of {} common selectors published a key",
                    SELECTORS.len()
                )),
        );
    }
    for (sel, record) in &found {
        if let Some(bits) = rsa_bits(record)
            && bits < MIN_RSA_BITS
        {
            findings.push(
                Finding::new(RuleId::DkimWeakKey, domain)
                    .with_evidence(format!("{sel}._domainkey.{domain}: RSA {bits} bits")),
            );
        }
    }

    DkimResult {
        selectors: found.into_iter().map(|(s, _)| s).collect(),
        findings,
    }
}

/// Size of the RSA key in a DKIM record's `p=` tag.
fn rsa_bits(record: &str) -> Option<usize> {
    let p = record
        .split(';')
        .filter_map(|part| part.trim().strip_prefix("p="))
        .next()?
        .replace(char::is_whitespace, "");
    if p.is_empty() {
        return None; // revoked key
    }
    let der = STANDARD.decode(p).ok()?;
    let (_, spki) = SubjectPublicKeyInfo::from_der(&der).ok()?;
    match spki.parsed().ok()? {
        PublicKey::RSA(rsa) => Some(rsa.key_size()),
        _ => None,
    }
}
