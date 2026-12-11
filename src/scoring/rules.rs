//! Typed, validated scoring configuration loaded from TOML.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

use crate::model::{Category, Confidence, RuleId, Severity};

pub const DEFAULT_RULES_TOML: &str = include_str!("../../rules/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VulnScoring {
    pub kev_floor: f32,
    pub exploit_bonus: f32,
    pub epss_threshold: f32,
    pub epss_bonus: f32,
    pub exposure_min_score: f32,
    pub exposure_days: i64,
    pub exposure_bonus: f32,
    pub unknown_cvss: f32,
    pub distro: DistroScoring,
}

/// Weights for CVEs settled by Linux distribution security data.
#[derive(Debug, Clone, Deserialize)]
pub struct DistroScoring {
    pub probably_patched_factor: f32,
    pub minor_priority_factor: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Bands {
    #[serde(rename = "A")]
    pub a: f32,
    #[serde(rename = "B")]
    pub b: f32,
    #[serde(rename = "C")]
    pub c: f32,
    #[serde(rename = "D")]
    pub d: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SeverityPenalty {
    pub critical: f32,
    pub high: f32,
    pub medium: f32,
    pub low: f32,
    pub info: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfidenceWeight {
    pub confirmed: f32,
    pub likely: f32,
    pub version_match: f32,
    pub unverified: f32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GradeConfig {
    pub kev_max_grade: Grade,
    pub bands: Bands,
    pub severity_penalty: SeverityPenalty,
    pub confidence_weight: ConfidenceWeight,
    pub category_cap: BTreeMap<String, f32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    vuln: VulnScoring,
    grade: GradeConfig,
    scores: BTreeMap<String, f32>,
}

/// Validated rules: every rule has a score, every category has a cap.
#[derive(Debug, Clone)]
pub struct RuleBook {
    pub vuln: VulnScoring,
    pub grade: GradeConfig,
    scores: HashMap<RuleId, f32>,
    caps: HashMap<Category, f32>,
    pub source: String,
}

impl RuleBook {
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let (text, source) = match path {
            Some(p) => (
                std::fs::read_to_string(p)
                    .with_context(|| format!("cannot read rules file {}", p.display()))?,
                p.display().to_string(),
            ),
            None => (
                DEFAULT_RULES_TOML.to_string(),
                "built-in default".to_string(),
            ),
        };
        Self::parse(&text, source)
    }

    fn parse(text: &str, source: String) -> anyhow::Result<Self> {
        let file: RulesFile = toml::from_str(text).context("invalid rules TOML")?;

        for (name, factor) in [
            (
                "probably_patched_factor",
                file.vuln.distro.probably_patched_factor,
            ),
            (
                "minor_priority_factor",
                file.vuln.distro.minor_priority_factor,
            ),
        ] {
            if !(0.0..=1.0).contains(&factor) {
                bail!("[vuln.distro] {name} must be between 0 and 1");
            }
        }

        let mut scores = HashMap::new();
        for (key, score) in &file.scores {
            let Some(rule) = RuleId::from_key(key) else {
                bail!("unknown rule `{key}` in [scores]")
            };
            if !(0.0..=10.0).contains(score) {
                bail!("score of `{key}` must be between 0 and 10");
            }
            scores.insert(rule, *score);
        }
        let missing: Vec<&str> = RuleId::ALL
            .iter()
            .filter(|r| !r.is_computed() && !scores.contains_key(r))
            .map(|r| r.key())
            .collect();
        if !missing.is_empty() {
            bail!("rules file is missing scores for: {}", missing.join(", "));
        }

        let mut caps = HashMap::new();
        for cat in Category::ALL {
            let Some(cap) = file.grade.category_cap.get(cat.key()) else {
                bail!("[grade.category_cap] is missing `{}`", cat.key());
            };
            caps.insert(cat, *cap);
        }
        if let Some(unknown) = file
            .grade
            .category_cap
            .keys()
            .find(|k| !Category::ALL.iter().any(|c| c.key() == *k))
        {
            bail!("unknown category `{unknown}` in [grade.category_cap]");
        }

        Ok(RuleBook {
            vuln: file.vuln,
            grade: file.grade,
            scores,
            caps,
            source,
        })
    }

    pub fn score(&self, rule: RuleId) -> f32 {
        self.scores.get(&rule).copied().unwrap_or(0.0)
    }

    pub fn category_cap(&self, cat: Category) -> f32 {
        self.caps.get(&cat).copied().unwrap_or(0.0)
    }

    pub fn severity_penalty(&self, sev: Severity) -> f32 {
        let p = &self.grade.severity_penalty;
        match sev {
            Severity::Critical => p.critical,
            Severity::High => p.high,
            Severity::Medium => p.medium,
            Severity::Low => p.low,
            Severity::Info => p.info,
        }
    }

    pub fn confidence_weight(&self, c: Confidence) -> f32 {
        let w = &self.grade.confidence_weight;
        match c {
            Confidence::Confirmed => w.confirmed,
            Confidence::Likely => w.likely,
            Confidence::VersionMatch => w.version_match,
            Confidence::Unverified => w.unverified,
        }
    }

    pub fn grade_for(&self, score: f32) -> Grade {
        let b = &self.grade.bands;
        match score {
            s if s >= b.a => Grade::A,
            s if s >= b.b => Grade::B,
            s if s >= b.c => Grade::C,
            s if s >= b.d => Grade::D,
            _ => Grade::F,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_are_complete() {
        let book = RuleBook::load(None).expect("default rules must validate");
        assert_eq!(book.score(RuleId::SpfPermissive), 8.0);
        assert_eq!(book.grade_for(95.0), Grade::A);
        assert_eq!(book.grade_for(10.0), Grade::F);
    }

    #[test]
    fn rejects_unknown_rule() {
        let text = DEFAULT_RULES_TOML.replace("[scores]", "[scores]\nnot_a_rule = 1.0");
        assert!(RuleBook::parse(&text, "test".into()).is_err());
    }
}
