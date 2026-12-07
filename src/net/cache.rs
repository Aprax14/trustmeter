use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde::{Serialize, de::DeserializeOwned};

/// Simple JSON file cache (one file per key) for CVE data, feeds and Shodan
/// lookups, so repeated scans are fast and do not hammer public APIs.
#[derive(Debug, Clone)]
pub struct DiskCache {
    root: Option<PathBuf>,
}

impl DiskCache {
    /// Cache under `~/.cache/trustmeter`, or disabled when `enabled` is false.
    pub fn new(enabled: bool) -> Self {
        let root = enabled
            .then(|| dirs::cache_dir().map(|d| d.join("trustmeter")))
            .flatten();
        DiskCache { root }
    }

    fn path(&self, namespace: &str, key: &str) -> Option<PathBuf> {
        let safe: String = key
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.root
            .as_ref()
            .map(|r| r.join(namespace).join(format!("{safe}.json")))
    }

    pub fn get<T: DeserializeOwned>(&self, namespace: &str, key: &str, ttl: Duration) -> Option<T> {
        let path = self.path(namespace, key)?;
        let meta = std::fs::metadata(&path).ok()?;
        let age = SystemTime::now()
            .duration_since(meta.modified().ok()?)
            .unwrap_or_default();
        if age > ttl {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    pub fn put<T: Serialize>(&self, namespace: &str, key: &str, value: &T) {
        let Some(path) = self.path(namespace, key) else {
            return;
        };
        let write = || -> std::io::Result<()> {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let bytes = serde_json::to_vec(value).map_err(std::io::Error::other)?;
            std::fs::write(&path, bytes)
        };
        if let Err(e) = write() {
            tracing::debug!("cache write failed for {}: {e}", path.display());
        }
    }
}
