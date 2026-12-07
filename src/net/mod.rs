//! Shared network plumbing: HTTP clients, on-disk cache, rate limiting.

pub mod cache;
pub mod http;
pub mod rate_limit;

pub use cache::DiskCache;
pub use http::HttpClients;
pub use rate_limit::RateLimiter;
