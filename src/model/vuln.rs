use std::collections::BTreeSet;

use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

/// CVSS base score with the version it comes from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cvss {
    pub score: f32,
    pub version: String,
}

/// CVE data from NVD; `kev` and `epss` are added from their own feeds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRecord {
    pub id: String,
    pub description: String,
    pub cvss: Option<Cvss>,
    pub published: Option<String>,
    /// `vendor:product` pairs listed as affected, used to attribute a CVE
    /// to a product detected on a host.
    pub products: BTreeSet<String>,
    /// Listed in the CISA Known Exploited Vulnerabilities catalog.
    pub kev: Option<KevInfo>,
    pub epss: Option<EpssInfo>,
}

impl CveRecord {
    pub fn published_at(&self) -> Option<Timestamp> {
        self.published.as_deref().and_then(parse_nvd_date)
    }
}

/// NVD dates carry no offset ("2023-10-10T14:15:10.883") and are UTC.
pub fn parse_nvd_date(s: &str) -> Option<Timestamp> {
    s.parse::<Timestamp>().ok().or_else(|| {
        let dt: DateTime = s.parse().ok()?;
        TimeZone::UTC.to_timestamp(dt).ok()
    })
}

/// Whole days from `from` to `to`, truncated, never negative.
pub fn days_between(from: Timestamp, to: Timestamp) -> i64 {
    (to.duration_since(from).as_hours() / 24).max(0)
}

/// Entry from the CISA Known Exploited Vulnerabilities catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KevInfo {
    pub date_added: String,
    pub name: String,
    /// Known use in ransomware campaigns.
    pub ransomware: bool,
}

/// FIRST EPSS: probability of exploitation in the next 30 days.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct EpssInfo {
    pub score: f32,
    pub percentile: f32,
}

/// Public exploit in Exploit-DB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitRef {
    pub edb_id: String,
    pub title: String,
}

impl ExploitRef {
    pub fn url(&self) -> String {
        format!("https://www.exploit-db.com/exploits/{}", self.edb_id)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrichedCve {
    pub cve: CveRecord,
    pub exploits: Vec<ExploitRef>,
    /// Filled in by the scoring stage.
    pub adjusted_score: f32,
}

/// Where the product/version behind a vulnerability group was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnOrigin {
    /// Shodan InternetDB (passive, third-party).
    InternetDb,
    /// nmap service/version detection (active).
    Nmap,
    /// HTTP Server / X-Powered-By header.
    HttpBanner,
}

impl VulnOrigin {
    pub fn label(self) -> &'static str {
        match self {
            VulnOrigin::InternetDb => "Shodan InternetDB",
            VulnOrigin::Nmap => "nmap -sV",
            VulnOrigin::HttpBanner => "HTTP response header",
        }
    }
}

/// All CVEs attributed to one product (and version) seen on the target.
#[derive(Debug, Clone, Serialize)]
pub struct VulnGroup {
    pub product: String,
    pub origins: BTreeSet<VulnOrigin>,
    pub cves: Vec<EnrichedCve>,
}

impl VulnGroup {
    pub fn kev_count(&self) -> usize {
        self.cves.iter().filter(|c| c.cve.kev.is_some()).count()
    }

    pub fn exploit_count(&self) -> usize {
        self.cves.iter().filter(|c| !c.exploits.is_empty()).count()
    }

    pub fn max_epss(&self) -> f32 {
        self.cves
            .iter()
            .filter_map(|c| c.cve.epss.map(|e| e.score))
            .fold(0.0, f32::max)
    }

    pub fn max_adjusted(&self) -> f32 {
        self.cves
            .iter()
            .map(|c| c.adjusted_score)
            .fold(0.0, f32::max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvd_dates_are_utc() {
        let t = parse_nvd_date("2023-10-10T14:15:10.883").unwrap();
        assert_eq!(t.to_string(), "2023-10-10T14:15:10.883Z");
        assert!(parse_nvd_date("2023-10-10T14:15:10Z").is_some());
        assert!(parse_nvd_date("not a date").is_none());
    }

    #[test]
    fn days_are_whole_and_not_negative() {
        let a: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        let b: Timestamp = "2026-01-31T23:00:00Z".parse().unwrap();
        assert_eq!(days_between(a, b), 30);
        assert_eq!(days_between(b, a), 0);
    }
}
