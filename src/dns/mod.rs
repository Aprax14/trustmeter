//! DNS: a small typed wrapper over hickory-resolver and host resolution.

pub mod client;
pub mod resolve;

pub use client::{DnsClient, DnsOutcome, RecordKind};
