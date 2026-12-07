use std::sync::Mutex;

use serde::Serialize;

/// Outcome of querying one data source. Recorded so the report can state
/// exactly what was and was not checked: missing data is not "no findings".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Partial,
    Failed,
    Skipped,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Ok => "✅ ok",
            Outcome::Partial => "⚠️ partial",
            Outcome::Failed => "❌ failed",
            Outcome::Skipped => "⏭️ skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStatus {
    pub source: String,
    pub outcome: Outcome,
    pub detail: String,
}

/// Thread-safe log of source outcomes, shared through the scan context.
#[derive(Debug, Default)]
pub struct Coverage(Mutex<Vec<SourceStatus>>);

impl Coverage {
    pub fn record(&self, source: impl Into<String>, outcome: Outcome, detail: impl Into<String>) {
        let status = SourceStatus {
            source: source.into(),
            outcome,
            detail: detail.into(),
        };
        match outcome {
            Outcome::Ok => tracing::info!("{}: {}", status.source, status.detail),
            Outcome::Skipped => tracing::info!("{} skipped: {}", status.source, status.detail),
            Outcome::Partial | Outcome::Failed => {
                tracing::warn!("{} {:?}: {}", status.source, outcome, status.detail)
            }
        }
        self.0.lock().expect("coverage lock poisoned").push(status);
    }

    pub fn snapshot(&self) -> Vec<SourceStatus> {
        self.0.lock().expect("coverage lock poisoned").clone()
    }
}
