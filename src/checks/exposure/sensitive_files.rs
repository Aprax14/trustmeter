//! Probes a few well-known sensitive paths (active mode only). Each probe
//! validates the content so that catch-all 200 pages are not reported.

use std::sync::LazyLock;

use futures::{StreamExt, stream};
use regex::Regex;

use crate::checks::web::probe_get;
use crate::context::ScanContext;
use crate::model::{Finding, RuleId};

struct SensitivePath {
    path: &'static str,
    rule: RuleId,
    validate: fn(&str) -> bool,
}

static ENV_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[A-Z][A-Z0-9_]{2,}=\S*").expect("valid regex"));

const PATHS: &[SensitivePath] = &[
    SensitivePath {
        path: "/.git/HEAD",
        rule: RuleId::ExposedGitRepository,
        validate: |b| b.trim_start().starts_with("ref: refs/") || is_sha1(b.trim()),
    },
    SensitivePath {
        path: "/.git/config",
        rule: RuleId::ExposedGitRepository,
        validate: |b| b.contains("[core]"),
    },
    SensitivePath {
        path: "/.env",
        rule: RuleId::ExposedEnvFile,
        validate: |b| !b.trim_start().starts_with('<') && ENV_LINE.find_iter(b).count() >= 2,
    },
    SensitivePath {
        path: "/server-status",
        rule: RuleId::ExposedServerStatus,
        validate: |b| b.contains("Apache Server Status"),
    },
    SensitivePath {
        path: "/nginx_status",
        rule: RuleId::ExposedServerStatus,
        validate: |b| b.contains("Active connections:"),
    },
];

fn is_sha1(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Returns findings and the number of hosts probed.
pub async fn probe(ctx: &ScanContext, bases: &[(String, String)]) -> (Vec<Finding>, usize) {
    let jobs: Vec<(String, String, &SensitivePath)> = bases
        .iter()
        .flat_map(|(host, base)| PATHS.iter().map(move |p| (host.clone(), base.clone(), p)))
        .collect();

    let findings: Vec<Finding> = stream::iter(jobs)
        .map(|(host, base, sp)| async move {
            let url = format!("{base}{}", sp.path);
            let resp = probe_get(&ctx.http.probe, &url).await?;
            (resp.status == 200 && (sp.validate)(&resp.body_head)).then(|| {
                Finding::new(sp.rule, &host)
                    .with_evidence(format!("{url} → HTTP 200 with matching content"))
            })
        })
        .buffer_unordered(ctx.settings.concurrency)
        .filter_map(|f| async move { f })
        .collect()
        .await;
    (findings, bases.len())
}
