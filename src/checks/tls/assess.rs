//! Turn TLS observations into findings.

use jiff::Timestamp;

use super::cert::SignatureHash;
use super::probe::{CertProbe, TrustProblem};
use crate::model::{Finding, Inventory, RuleId};

const EXPIRY_WARNING_DAYS: i64 = 14;

pub fn certificates(probes: &[CertProbe]) -> Vec<Finding> {
    let now = Timestamp::now();
    let mut out = Vec::new();

    for p in probes {
        let endpoint = p.endpoint();
        let Some(leaf) = &p.leaf else { continue };
        let days = leaf.days_left(now);

        if days < 0 {
            out.push(
                Finding::new(RuleId::TlsCertExpired, &endpoint).with_evidence(format!(
                    "{endpoint}: expired {} ({} days ago)",
                    leaf.not_after.strftime("%Y-%m-%d"),
                    -days
                )),
            );
        } else if days <= EXPIRY_WARNING_DAYS {
            out.push(
                Finding::new(RuleId::TlsCertExpiringSoon, &endpoint).with_evidence(format!(
                    "{endpoint}: expires {} ({days} days)",
                    leaf.not_after.strftime("%Y-%m-%d")
                )),
            );
        }

        match &p.problem {
            Some(TrustProblem::UnknownIssuer) if leaf.self_signed => out.push(
                Finding::new(RuleId::TlsCertSelfSigned, &endpoint)
                    .with_evidence(format!("{endpoint}: subject = issuer = {}", leaf.subject)),
            ),
            Some(TrustProblem::UnknownIssuer) => out.push(
                Finding::new(RuleId::TlsCertUntrusted, &endpoint).with_evidence(format!(
                    "{endpoint}: issuer {} not trusted or chain incomplete",
                    leaf.issuer
                )),
            ),
            Some(TrustProblem::NameMismatch) => out.push(
                Finding::new(RuleId::TlsCertNameMismatch, &endpoint).with_evidence(format!(
                    "{endpoint}: certificate covers [{}]",
                    truncate_list(&leaf.sans, 6)
                )),
            ),
            Some(TrustProblem::Revoked) => out.push(
                Finding::new(RuleId::TlsCertUntrusted, &endpoint)
                    .with_evidence(format!("{endpoint}: certificate revoked")),
            ),
            Some(TrustProblem::Other(detail)) => out.push(
                Finding::new(RuleId::TlsCertUntrusted, &endpoint)
                    .with_evidence(format!("{endpoint}: {detail}")),
            ),
            // Expired/NotYetValid are covered by the date checks above.
            _ => {}
        }

        if leaf.is_weak_key() {
            out.push(
                Finding::new(RuleId::TlsWeakKey, &endpoint).with_evidence(format!(
                    "{endpoint}: {} {} bits",
                    leaf.key_type, leaf.key_bits
                )),
            );
        }
        if matches!(
            leaf.signature_algorithm,
            SignatureHash::Md5 | SignatureHash::Sha1
        ) && !leaf.self_signed
        {
            out.push(
                Finding::new(RuleId::TlsWeakSignature, &endpoint).with_evidence(format!(
                    "{endpoint}: {:?} signature",
                    leaf.signature_algorithm
                )),
            );
        }
    }
    out
}

/// Protocol and cipher findings from nmap ssl-enum-ciphers (active mode).
pub fn protocols(inv: &Inventory) -> Vec<Finding> {
    let mut out = Vec::new();
    for rec in inv.ips.values() {
        let label = rec.label();
        for svc in &rec.services {
            let Some(scan) = &svc.tls_scan else { continue };
            let endpoint = format!("{label}:{}", svc.port);

            let ssl: Vec<_> = scan
                .protocols
                .iter()
                .filter(|p| p.starts_with("SSL"))
                .cloned()
                .collect();
            if !ssl.is_empty() {
                out.push(
                    Finding::new(RuleId::TlsSslProtocol, &label)
                        .with_evidence(format!("{endpoint}: {}", ssl.join(", "))),
                );
            }
            let legacy: Vec<_> = scan
                .protocols
                .iter()
                .filter(|p| *p == "TLSv1.0" || *p == "TLSv1.1")
                .cloned()
                .collect();
            if !legacy.is_empty() {
                out.push(
                    Finding::new(RuleId::TlsLegacyProtocol, &label)
                        .with_evidence(format!("{endpoint}: {}", legacy.join(", "))),
                );
            }
            if matches!(scan.least_strength.as_deref(), Some("C" | "D" | "E" | "F")) {
                out.push(
                    Finding::new(RuleId::TlsWeakCiphers, &label).with_evidence(format!(
                        "{endpoint}: least strength {}; {}",
                        scan.least_strength.as_deref().unwrap_or("?"),
                        truncate_list(&scan.weak_ciphers, 4)
                    )),
                );
            }
        }
    }
    out
}

fn truncate_list(items: &[String], max: usize) -> String {
    let mut s = items
        .iter()
        .take(max)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > max {
        s.push_str(&format!(", … (+{})", items.len() - max));
    }
    s
}
