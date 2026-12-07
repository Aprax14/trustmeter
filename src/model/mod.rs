//! Typed data model shared by every stage of the scan pipeline.

pub mod asset;
pub mod category;
pub mod coverage;
pub mod finding;
pub mod rule;
pub mod severity;
pub mod vuln;

pub use asset::{
    HostRecord, Inventory, IpRecord, NetworkInfo, NmapStatus, PortSource, ResolveStatus, Service,
    ServiceSource,
};
pub use category::Category;
pub use coverage::{Coverage, Outcome, SourceStatus};
pub use finding::{Confidence, Finding};
pub use rule::RuleId;
pub use severity::Severity;
