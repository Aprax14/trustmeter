//! Deterministic scoring: per-finding scores, merging, ranking and the
//! overall A–F grade. All parameters come from the [`rules::RuleBook`].

mod grade;
mod merge;
mod rank;
pub mod rules;
mod vuln_score;

pub use grade::GradeReport;
pub use rules::RuleBook;

use jiff::Timestamp;

use crate::model::{Finding, Inventory, Severity};

pub struct Scored {
    pub findings: Vec<Finding>,
    pub grade: GradeReport,
}

pub fn score_all(
    book: &RuleBook,
    inv: &Inventory,
    findings: Vec<Finding>,
    scanned_at: Timestamp,
) -> Scored {
    let mut findings = merge::merge(findings);
    for f in &mut findings {
        f.score = match &mut f.vuln {
            Some(group) => vuln_score::score_group(book, group, scanned_at),
            None => book.score(f.rule),
        };
        f.severity = Severity::from_score(f.score);
    }
    rank::rank(&mut findings, inv);
    let grade = grade::compute(book, &findings);
    Scored { findings, grade }
}
