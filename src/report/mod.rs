//! Report output: a ranked Markdown report for people and a complete JSON
//! dump of every observation for audit trails and other tools.

mod json;
mod markdown;

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::Serialize;

use crate::checks::CheckReports;
use crate::context::ScanMode;
use crate::model::{Finding, Inventory, SourceStatus};
use crate::related::RelatedDomain;
use crate::scoring::GradeReport;

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub tool_version: &'static str,
    pub mode: ScanMode,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub grade: GradeReport,
    pub findings: Vec<Finding>,
    pub inventory: Inventory,
    /// Other domains linked from the partner's home pages (not scanned).
    pub related_domains: Vec<RelatedDomain>,
    pub checks: CheckReports,
    pub coverage: Vec<SourceStatus>,
}

pub struct WrittenReport {
    pub markdown: PathBuf,
    pub json: PathBuf,
}

pub fn write(result: &ScanResult, dir: &Path) -> anyhow::Result<WrittenReport> {
    std::fs::create_dir_all(dir)?;
    let markdown = dir.join("report.md");
    let json = dir.join("scan.json");
    std::fs::write(&markdown, markdown::render(result))?;
    std::fs::write(&json, json::render(result)?)?;
    Ok(WrittenReport { markdown, json })
}
