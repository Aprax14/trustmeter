use std::collections::BTreeSet;

use serde::Serialize;

use super::{category::Category, rule::RuleId, severity::Severity, vuln::VulnGroup};

/// How sure we are that a finding is real. Ranked from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Weak evidence: third-party data not re-checked by us (Shodan), or an
    /// absence that may just mean we did not look in the right place (no
    /// DKIM key on the common selectors).
    Unverified,
    /// Inferred from a version string: OS vendors' backported patches can
    /// make this a false positive.
    VersionMatch,
    /// Strong indicator observed directly but not fully proven.
    Likely,
    /// Observed directly (e.g. expired certificate, missing DNS record).
    Confirmed,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Unverified => "unverified",
            Confidence::VersionMatch => "version match",
            Confidence::Likely => "likely",
            Confidence::Confirmed => "confirmed",
        }
    }
}

/// One issue, possibly affecting several assets. Checks create findings
/// without a score; the scoring stage fills `score` and `severity`.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: RuleId,
    pub title: String,
    pub category: Category,
    pub confidence: Confidence,
    pub assets: BTreeSet<String>,
    pub detail: String,
    pub evidence: Vec<String>,
    pub remediation: String,
    pub references: Vec<String>,
    /// Present for `VulnerableSoftware` findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vuln: Option<VulnGroup>,
    /// Findings with the same rule and group key are merged into one
    /// finding that lists all affected assets.
    #[serde(skip)]
    pub group_key: String,
    pub score: f32,
    pub severity: Severity,
}

impl Finding {
    pub fn new(rule: RuleId, asset: impl Into<String>) -> Self {
        let mut assets = BTreeSet::new();
        assets.insert(asset.into());
        Finding {
            rule,
            title: rule.title().to_string(),
            category: rule.category(),
            confidence: Confidence::Confirmed,
            assets,
            detail: String::new(),
            evidence: Vec::new(),
            remediation: rule.remediation().to_string(),
            references: Vec::new(),
            vuln: None,
            group_key: String::new(),
            score: 0.0,
            severity: Severity::Info,
        }
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = title.into();
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence.push(evidence.into());
        self
    }

    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.confidence = confidence;
        self
    }

    pub fn with_reference(mut self, url: impl Into<String>) -> Self {
        self.references.push(url.into());
        self
    }

    pub fn with_group(mut self, key: impl Into<String>) -> Self {
        self.group_key = key.into();
        self
    }

    pub fn with_vuln(mut self, group: VulnGroup) -> Self {
        self.vuln = Some(group);
        self
    }
}
