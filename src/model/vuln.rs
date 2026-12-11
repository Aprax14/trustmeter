use std::collections::BTreeSet;
use std::fmt;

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
    /// What the Linux distribution that built the package says about this
    /// CVE, when the banner shows such a package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<DistroVerdict>,
    /// Filled in by the scoring stage.
    pub adjusted_score: f32,
}

/// Linux distributions whose security data is checked (through OSV.dev).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Distro {
    Debian,
    Ubuntu,
}

impl fmt::Display for Distro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Distro::Debian => "Debian",
            Distro::Ubuntu => "Ubuntu",
        })
    }
}

/// Status of one CVE in a distribution package, from the distribution's
/// security data (OSV.dev).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DistroStatus {
    /// The installed package already contains the fix (backported).
    Patched { fixed_in: String },
    /// The distribution says its package is not affected.
    NotAffected,
    /// A fix exists for this release but the installed package is older.
    PatchMissing { fixed_in: String },
    /// No fix installable for this release.
    NoFix { reason: NoFixReason },
    /// A fix exists for this release; the installed revision is not shown.
    ProbablyPatched { fixed_in: String },
    /// Public for a while, yet the distribution does not list this CVE
    /// for this release: it usually leaves out CVEs that do not affect
    /// its package.
    NotListed,
    /// Too recent for the distribution to have assessed it.
    NotYetTriaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoFixReason {
    /// The distribution has not released a fix (yet).
    NotYetFixed,
    /// Published after the release's free security support ended, and
    /// no paid channel (Ubuntu Pro) still triages the release.
    EndOfLife,
    /// Fixed only in Ubuntu Pro (ESM), which this host does not run.
    OnlyInUbuntuPro,
}

impl DistroStatus {
    /// Which finding the CVE belongs to; `None` when it is resolved.
    pub fn bucket(&self) -> Option<VulnBucket> {
        match self {
            DistroStatus::Patched { .. } | DistroStatus::NotAffected => None,
            DistroStatus::PatchMissing { .. }
            | DistroStatus::NoFix { .. }
            | DistroStatus::NotYetTriaged => Some(VulnBucket::Open),
            DistroStatus::ProbablyPatched { .. } | DistroStatus::NotListed => {
                Some(VulnBucket::ProbablyPatched)
            }
        }
    }

    /// How bad the status is, to combine releases when the banner fits
    /// more than one: the worst wins.
    pub fn rank(&self) -> u8 {
        match self {
            DistroStatus::Patched { .. } | DistroStatus::NotAffected => 0,
            DistroStatus::NotListed => 1,
            DistroStatus::ProbablyPatched { .. } => 2,
            DistroStatus::NotYetTriaged => 3,
            DistroStatus::PatchMissing { .. } => 4,
            DistroStatus::NoFix { .. } => 5,
        }
    }

    pub fn label(&self) -> String {
        match self {
            DistroStatus::Patched { fixed_in } => format!("fixed (backport {fixed_in})"),
            DistroStatus::NotAffected => "not affected".into(),
            DistroStatus::PatchMissing { fixed_in } => {
                format!("update missing: fixed in {fixed_in}")
            }
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed,
            } => "no fix released".into(),
            DistroStatus::NoFix {
                reason: NoFixReason::EndOfLife,
            } => "no fix: release end of life".into(),
            DistroStatus::NoFix {
                reason: NoFixReason::OnlyInUbuntuPro,
            } => "fix only in Ubuntu Pro".into(),
            DistroStatus::ProbablyPatched { fixed_in } => {
                format!("probably fixed (backport {fixed_in})")
            }
            DistroStatus::NotListed => "not listed by the distribution".into(),
            DistroStatus::NotYetTriaged => "not yet assessed by the distribution".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DistroVerdict {
    #[serde(flatten)]
    pub status: DistroStatus,
    /// The distribution's priority ("negligible", "unimportant", "high"…).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<String>,
}

impl DistroVerdict {
    /// The distribution judges the flaw not worth a security update.
    pub fn is_minor(&self) -> bool {
        matches!(self.priority.as_deref(), Some("negligible" | "unimportant"))
    }
}

/// Which package of which distribution the banner shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DistroContext {
    pub distro: Distro,
    /// Releases the package matches ("22.04 LTS"); several when the banner
    /// fits more than one.
    pub releases: Vec<String>,
    /// Source package ("openssh").
    pub package: String,
    /// Full package version, when the banner shows the revision.
    pub installed: Option<String>,
    /// Text the distribution was read from.
    pub seen: String,
}

impl DistroContext {
    /// "Ubuntu 22.04 LTS, openssh 1:8.9p1-3ubuntu0.10".
    pub fn label(&self) -> String {
        format!(
            "{} {}, {} {}",
            self.distro,
            self.releases.join(" / "),
            self.package,
            self.installed
                .as_deref()
                .unwrap_or("(package revision not shown)")
        )
    }
}

/// A CVE upstream lists for the version, settled by the distribution data.
#[derive(Debug, Clone, Serialize)]
pub struct ResolvedCve {
    pub id: String,
    #[serde(flatten)]
    pub verdict: DistroVerdict,
}

/// Findings per product: CVEs still open, and CVEs a distribution has
/// probably fixed (fix published, installed revision unknown).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VulnBucket {
    #[default]
    Open,
    ProbablyPatched,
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
    pub bucket: VulnBucket,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<DistroContext>,
    /// CVEs listed upstream for this version that the distribution data
    /// shows as fixed in, or not affecting, the installed package.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolved: Vec<ResolvedCve>,
}

impl VulnGroup {
    pub fn kev_count(&self) -> usize {
        self.cves.iter().filter(|c| c.cve.kev.is_some()).count()
    }

    /// KEV CVEs that count as open: they rank first and cap the grade.
    /// Probably-backported ones do not.
    pub fn open_kev_count(&self) -> usize {
        match self.bucket {
            VulnBucket::Open => self.kev_count(),
            VulnBucket::ProbablyPatched => 0,
        }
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
