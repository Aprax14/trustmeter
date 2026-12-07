//! Inbound mail transport security: MTA-STS (RFC 8461) and TLS-RPT (RFC 8460).
//! Only relevant when the domain receives mail (has MX records).

use crate::context::ScanContext;
use crate::dns::RecordKind;
use crate::model::{Finding, RuleId};
use crate::net::http::get_text;

pub struct TransportResult {
    pub mta_sts: Option<String>,
    pub tls_rpt: Option<String>,
    pub findings: Vec<Finding>,
}

pub async fn check(ctx: &ScanContext, domain: &str, receives_mail: bool) -> TransportResult {
    let mut findings = Vec::new();
    if !receives_mail {
        return TransportResult {
            mta_sts: None,
            tls_rpt: None,
            findings,
        };
    }

    let txt = |name: String| async move {
        ctx.dns
            .txt(&name)
            .await
            .values(RecordKind::Txt)
            .into_iter()
            .next()
    };
    let (sts_txt, tls_rpt) = tokio::join!(
        txt(format!("_mta-sts.{domain}")),
        txt(format!("_smtp._tls.{domain}")),
    );

    let mta_sts = match sts_txt.filter(|t| t.to_ascii_lowercase().contains("v=stsv1")) {
        Some(_) => {
            let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
            match get_text(&ctx.http.api, &url, None, &[]).await {
                Ok(policy) => Some(policy.chars().take(500).collect()),
                Err(e) => {
                    findings.push(
                        Finding::new(RuleId::MtaStsMissing, domain)
                            .with_title("MTA-STS record published but policy file unreachable")
                            .with_evidence(format!("{url}: {e}")),
                    );
                    None
                }
            }
        }
        None => {
            findings.push(
                Finding::new(RuleId::MtaStsMissing, domain)
                    .with_evidence(format!("no v=STSv1 TXT record at _mta-sts.{domain}")),
            );
            None
        }
    };

    let tls_rpt = tls_rpt.filter(|t| t.to_ascii_lowercase().contains("v=tlsrptv1"));
    if tls_rpt.is_none() {
        findings.push(
            Finding::new(RuleId::TlsRptMissing, domain)
                .with_evidence(format!("no v=TLSRPTv1 TXT record at _smtp._tls.{domain}")),
        );
    }

    TransportResult {
        mta_sts,
        tls_rpt,
        findings,
    }
}
