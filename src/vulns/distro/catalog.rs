//! `data/distro.json`: the releases checked and the source package that
//! ships each product. Compiled into the binary and reviewed like code.

use std::collections::BTreeMap;

use jiff::Timestamp;
use jiff::civil::Date;
use serde::Deserialize;

use super::evidence::Distro;

const EMBEDDED: &str = include_str!("../../../data/distro.json");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub distro: Distro,
    /// "22.04", "12".
    pub version: String,
    pub lts: bool,
    pub supported_until: Date,
}

impl Release {
    /// OSV ecosystem with the release's free security updates.
    pub fn ecosystem(&self) -> String {
        match (self.distro, self.lts) {
            (Distro::Ubuntu, true) => format!("Ubuntu:{}:LTS", self.version),
            (Distro::Ubuntu, false) => format!("Ubuntu:{}", self.version),
            (Distro::Debian, _) => format!("Debian:{}", self.version),
        }
    }

    /// OSV ecosystem of Ubuntu Pro (ESM) updates, for LTS releases.
    pub fn pro_ecosystem(&self) -> Option<String> {
        (self.distro == Distro::Ubuntu && self.lts)
            .then(|| format!("Ubuntu:Pro:{}:LTS", self.version))
    }

    pub fn is_end_of_life(&self, at: Timestamp) -> bool {
        utc_date(at) > self.supported_until
    }

    /// "22.04 LTS", "12".
    pub fn short_label(&self) -> String {
        if self.lts && self.distro == Distro::Ubuntu {
            format!("{} LTS", self.version)
        } else {
            self.version.clone()
        }
    }

    /// "Ubuntu 22.04 LTS", "Debian 12".
    pub fn label(&self) -> String {
        format!("{} {}", self.distro, self.short_label())
    }
}

/// Calendar date of a timestamp in UTC.
pub fn utc_date(t: Timestamp) -> Date {
    jiff::tz::TimeZone::UTC.to_datetime(t).date()
}

#[derive(Deserialize)]
struct File {
    releases: Vec<RawRelease>,
    packages: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct RawRelease {
    distro: String,
    release: String,
    lts: bool,
    supported_until: Date,
}

pub struct Catalog {
    releases: Vec<Release>,
    packages: BTreeMap<String, Vec<String>>,
}

impl Catalog {
    pub fn load() -> anyhow::Result<Self> {
        let file: File = serde_json::from_str(EMBEDDED)?;
        let releases = file
            .releases
            .into_iter()
            .map(|r| {
                let distro = match r.distro.as_str() {
                    "ubuntu" => Distro::Ubuntu,
                    "debian" => Distro::Debian,
                    other => anyhow::bail!("unknown distribution `{other}` in data/distro.json"),
                };
                Ok(Release {
                    distro,
                    version: r.release,
                    lts: r.lts,
                    supported_until: r.supported_until,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Catalog {
            releases,
            packages: file.packages,
        })
    }

    pub fn releases(&self, distro: Distro) -> impl Iterator<Item = &Release> {
        self.releases.iter().filter(move |r| r.distro == distro)
    }

    pub fn release(&self, distro: Distro, version: &str) -> Option<&Release> {
        self.releases(distro).find(|r| r.version == version)
    }

    /// Candidate source package names for `vendor:product` at `upstream`,
    /// most likely first ("php:php", "8.1.2" → php8.1, php8).
    pub fn package_names(&self, vendor_product: &str, upstream: &str) -> Vec<String> {
        let Some(templates) = self.packages.get(vendor_product) else {
            return Vec::new();
        };
        let mut parts = upstream
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty());
        let major = parts.next().unwrap_or_default();
        let minor = parts.next().unwrap_or_default();
        let mut out: Vec<String> = Vec::new();
        for t in templates {
            if (t.contains("{major}") && major.is_empty())
                || (t.contains("{minor}") && minor.is_empty())
            {
                continue;
            }
            let name = t.replace("{major}", major).replace("{minor}", minor);
            if !out.contains(&name) {
                out.push(name);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_is_valid() {
        let c = Catalog::load().unwrap();
        let jammy = c.release(Distro::Ubuntu, "22.04").unwrap();
        assert_eq!(jammy.ecosystem(), "Ubuntu:22.04:LTS");
        assert_eq!(
            jammy.pro_ecosystem().as_deref(),
            Some("Ubuntu:Pro:22.04:LTS")
        );
        assert_eq!(
            c.release(Distro::Ubuntu, "25.10").unwrap().ecosystem(),
            "Ubuntu:25.10"
        );
        let bookworm = c.release(Distro::Debian, "12").unwrap();
        assert_eq!(bookworm.ecosystem(), "Debian:12");
        assert!(bookworm.pro_ecosystem().is_none());
        let t: Timestamp = "2026-12-10T00:00:00Z".parse().unwrap();
        assert!(!jammy.is_end_of_life(t));
        assert!(
            c.release(Distro::Ubuntu, "20.04")
                .unwrap()
                .is_end_of_life(t)
        );
    }

    #[test]
    fn package_names_from_templates() {
        let c = Catalog::load().unwrap();
        assert_eq!(c.package_names("openbsd:openssh", "8.9p1"), vec!["openssh"]);
        assert_eq!(c.package_names("php:php", "8.1.2"), vec!["php8.1", "php8"]);
        assert_eq!(c.package_names("mysql:mysql", "8.0.39"), vec!["mysql-8.0"]);
        assert!(c.package_names("unknown:thing", "1.0").is_empty());
    }
}
