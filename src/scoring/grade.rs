//! Overall 0–100 score and A–F grade with per-category breakdown.

use std::collections::BTreeMap;

use serde::Serialize;

use super::rules::{Grade, RuleBook};
use crate::model::{Category, Finding, Severity};

#[derive(Debug, Clone, Serialize)]
pub struct CategoryPenalty {
    pub category: Category,
    pub findings: usize,
    pub raw_penalty: f32,
    pub cap: f32,
    pub penalty: f32,
}

#[derive(Debug, Clone, Serialize)]
pub struct GradeReport {
    pub score: f32,
    pub grade: Grade,
    /// Grade before the KEV cap, when the cap lowered it.
    pub uncapped_grade: Option<Grade>,
    pub categories: Vec<CategoryPenalty>,
    pub severity_counts: BTreeMap<Severity, usize>,
    pub rules_source: String,
}

pub fn compute(book: &RuleBook, findings: &[Finding]) -> GradeReport {
    let mut categories = Vec::new();
    let mut total = 0.0;

    for cat in Category::ALL {
        let mut penalties: Vec<f32> = findings
            .iter()
            .filter(|f| f.category == cat)
            .map(|f| book.severity_penalty(f.severity) * book.confidence_weight(f.confidence))
            .collect();
        penalties.sort_by(|a, b| b.total_cmp(a));
        // n-th finding in a category counts 1/n.
        let raw: f32 = penalties
            .iter()
            .enumerate()
            .map(|(i, p)| p / (i as f32 + 1.0))
            .sum();
        let cap = book.category_cap(cat);
        let penalty = raw.min(cap);
        total += penalty;
        categories.push(CategoryPenalty {
            category: cat,
            findings: penalties.len(),
            raw_penalty: round1(raw),
            cap,
            penalty: round1(penalty),
        });
    }

    let score = round1((100.0 - total).max(0.0));
    let natural = book.grade_for(score);
    let has_kev = findings
        .iter()
        .any(|f| f.vuln.as_ref().is_some_and(|v| v.open_kev_count() > 0));
    let (grade, uncapped_grade) = if has_kev && natural < book.grade.kev_max_grade {
        (book.grade.kev_max_grade, Some(natural))
    } else {
        (natural, None)
    };

    let mut severity_counts = BTreeMap::new();
    for f in findings {
        *severity_counts.entry(f.severity).or_insert(0) += 1;
    }

    GradeReport {
        score,
        grade,
        uncapped_grade,
        categories,
        severity_counts,
        rules_source: book.source.clone(),
    }
}

fn round1(x: f32) -> f32 {
    (x * 10.0).round() / 10.0
}
