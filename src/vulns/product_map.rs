//! Which official product (CPE `vendor:product`) a name written in an HTTP
//! header means: "Werkzeug" → `palletsprojects:werkzeug`, "Microsoft-IIS" →
//! `microsoft:internet_information_services`.
//!
//! The mapping lives in `data/product_map.json` in the repository, so it is
//! reviewed like code. Values:
//! - `"vendor:product"`: look up the CVEs of that product;
//! - `"ignore"`: deliberately not mapped (e.g. "Apache-Coyote/1.1" is a
//!   connector version, not Tomcat's);
//! - `null`: seen in a scan but not reviewed yet.
//!
//! Names never seen before are resolved automatically through the NVD CPE dictionary
//! (see `product_resolver`) and appended to the file: with the official name
//! when the answer is unambiguous, as `null` otherwise. Either way they show
//! up in the git diff for review.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Copy compiled into the binary, used when the repository file is absent.
const EMBEDDED: &str = include_str!("../../data/product_map.json");
/// The file in the repository the binary was built from.
const REPO_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/product_map.json");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mapping {
    Product { vendor: String, product: String },
    Ignore,
    Unreviewed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveOutcome {
    NothingNew,
    Saved { path: PathBuf, added: Vec<String> },
    NotWritable { reason: String, added: Vec<String> },
}

pub struct ProductMap {
    entries: BTreeMap<String, Option<String>>,
    file: Option<PathBuf>,
    added: BTreeSet<String>,
    unreviewed_seen: BTreeSet<String>,
}

impl ProductMap {
    /// The repository file when it exists, otherwise the embedded copy.
    pub fn load() -> Self {
        let file = PathBuf::from(REPO_FILE);
        match std::fs::read_to_string(&file) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(entries) => Self::new(entries, Some(file)),
                Err(e) => {
                    tracing::warn!(
                        "{} is not valid JSON ({e}); using the built-in copy",
                        file.display()
                    );
                    Self::embedded()
                }
            },
            Err(_) => Self::embedded(),
        }
    }

    fn embedded() -> Self {
        let entries = serde_json::from_str(EMBEDDED).expect("embedded product_map.json is valid");
        Self::new(entries, None)
    }

    fn new(entries: BTreeMap<String, Option<String>>, file: Option<PathBuf>) -> Self {
        ProductMap {
            entries,
            file,
            added: BTreeSet::new(),
            unreviewed_seen: BTreeSet::new(),
        }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    /// Record a name and its mapping (`None` = to be reviewed by hand);
    /// written to the file by [`save`](Self::save).
    pub fn set(&mut self, name: &str, value: Option<String>) {
        self.entries.insert(name.to_string(), value);
        self.added.insert(name.to_string());
    }

    /// Mapping for a lower-case header name. Names that are unknown or not
    /// reviewed yet are remembered for the coverage log.
    pub fn lookup(&mut self, name: &str) -> Mapping {
        let mapping = match self.entries.get(name) {
            Some(Some(value)) if value == "ignore" => Mapping::Ignore,
            Some(Some(value)) => match value.split_once(':') {
                Some((vendor, product)) if !vendor.is_empty() && !product.is_empty() => {
                    Mapping::Product {
                        vendor: vendor.to_string(),
                        product: product.to_string(),
                    }
                }
                _ => {
                    tracing::warn!("product_map.json: invalid value {value:?} for {name:?}");
                    Mapping::Unreviewed
                }
            },
            Some(None) | None => Mapping::Unreviewed,
        };
        if mapping == Mapping::Unreviewed {
            self.unreviewed_seen.insert(name.to_string());
        }
        mapping
    }

    /// Names found in this scan that the file does not map yet.
    pub fn unreviewed_seen(&self) -> Vec<String> {
        self.unreviewed_seen.iter().cloned().collect()
    }

    /// Write newly seen names back to the repository file.
    pub fn save(&self) -> SaveOutcome {
        let added: Vec<String> = self.added.iter().cloned().collect();
        if added.is_empty() {
            return SaveOutcome::NothingNew;
        }
        let Some(path) = &self.file else {
            return SaveOutcome::NotWritable {
                reason: format!("{REPO_FILE} not found"),
                added,
            };
        };
        let mut json = serde_json::to_string_pretty(&self.entries).expect("map serialises");
        json.push('\n');
        match std::fs::write(path, json) {
            Ok(()) => SaveOutcome::Saved {
                path: path.clone(),
                added,
            },
            Err(e) => SaveOutcome::NotWritable {
                reason: e.to_string(),
                added,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(json: &str) -> ProductMap {
        ProductMap::new(serde_json::from_str(json).unwrap(), None)
    }

    #[test]
    fn embedded_file_is_valid_and_well_formed() {
        let m = ProductMap::embedded();
        for (name, value) in &m.entries {
            assert_eq!(
                name,
                &name.to_ascii_lowercase(),
                "keys must be lower-case: {name}"
            );
            if let Some(v) = value {
                assert!(
                    v == "ignore" || v.split_once(':').is_some(),
                    "bad value for {name}: {v}"
                );
            }
        }
    }

    #[test]
    fn lookup_values() {
        let mut m =
            map(r#"{"apache": "apache:http_server", "apache-coyote": "ignore", "todo": null}"#);
        assert_eq!(
            m.lookup("apache"),
            Mapping::Product {
                vendor: "apache".into(),
                product: "http_server".into()
            }
        );
        assert_eq!(m.lookup("apache-coyote"), Mapping::Ignore);
        assert_eq!(m.lookup("todo"), Mapping::Unreviewed);
        assert!(m.added.is_empty());
    }

    #[test]
    fn unknown_names_are_reported_but_not_written_until_set() {
        let mut m = map("{}");
        assert_eq!(m.lookup("newserver"), Mapping::Unreviewed);
        assert_eq!(m.unreviewed_seen(), vec!["newserver"]);
        assert!(!m.contains("newserver"));
        assert_eq!(m.save(), SaveOutcome::NothingNew);
        m.set("newserver", None);
        // No repository file in tests: nothing is written.
        assert!(matches!(m.save(), SaveOutcome::NotWritable { .. }));
    }

    #[test]
    fn new_names_are_appended_to_the_file() {
        let path =
            std::env::temp_dir().join(format!("product_map_test_{}.json", std::process::id()));
        std::fs::write(&path, r#"{"apache": "apache:http_server"}"#).unwrap();
        let entries = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut m = ProductMap::new(entries, Some(path.clone()));
        m.lookup("apache");
        m.set("caddy", Some("caddyserver:caddy".into()));
        assert!(matches!(m.save(), SaveOutcome::Saved { ref added, .. } if added == &["caddy"]));
        let saved: BTreeMap<String, Option<String>> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            saved.get("apache"),
            Some(&Some("apache:http_server".to_string()))
        );
        assert_eq!(
            saved.get("caddy"),
            Some(&Some("caddyserver:caddy".to_string()))
        );
        std::fs::remove_file(path).unwrap();
    }
}
