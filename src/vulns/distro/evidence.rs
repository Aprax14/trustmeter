//! What a banner says about the Linux distribution that built a package:
//! - full package revision: `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`,
//!   `PHP/8.1.2-1ubuntu2.14`, `8.0.39-0ubuntu0.22.04.1` (MySQL), `2+deb12u3`;
//! - distribution only: `Apache/2.4.52 (Ubuntu)`, `nginx/1.18.0 (Debian)`.

use std::sync::LazyLock;

use regex::Regex;

use crate::vulns::cpe::Cpe;

pub use crate::model::vuln::Distro;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistroEvidence {
    pub distro: Distro,
    /// Upstream version as the banner shows it ("8.9p1", "8.0.39").
    pub upstream: String,
    /// Package revision ("3ubuntu0.10", "2+deb12u3"), when shown.
    pub revision: Option<String>,
    /// Release written in the revision ("22.04", "12"), when it is.
    pub release: Option<String>,
    /// Ubuntu Pro / ESM build (`+esm` in the revision).
    pub esm: bool,
    /// The text the evidence was read from, for the report.
    pub seen: String,
}

/// Revision after a hyphen, with a distribution marker:
/// "8.1.2-1ubuntu2.14", "7.4.33-1+deb11u5", "10.11.6-MariaDB-0+deb12u1".
static HYPHEN_REV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(\d[0-9a-z.~]*?)(?:-mariadb)?-(\d[0-9a-z.+~]*?(?:ubuntu|deb\d+u\d+)[0-9a-z.+~]*)",
    )
    .expect("valid regex")
});
/// Revision after the distribution name: "8.9p1 Ubuntu 3ubuntu0.10" (nmap),
/// "OpenSSH_9.2p1 Debian-2+deb12u3" (SSH banner).
static NAMED_REV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(ubuntu|debian)[\s-]+(\d[0-9a-z.+~]*)").expect("valid regex")
});
/// The distribution name alone: "(Ubuntu)", "Debian".
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(ubuntu|debian)\b").expect("valid regex"));
static UBUNTU_RELEASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"ubuntu\d+[.~](\d{2}\.\d{2})(?:[.~+]|$)").expect("valid regex"));
static DEBIAN_RELEASE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"deb(\d+)u\d+").expect("valid regex"));

/// Read distribution evidence for a product whose upstream version is
/// `upstream`, from `text` (the version token or nmap's version field) and
/// `context` (nmap's extrainfo, or the whole header value).
pub fn detect(upstream: &str, text: &str, context: &str) -> Option<DistroEvidence> {
    let seen = [text, context]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(c) = HYPHEN_REV.captures(text) {
        let revision = c[2].to_ascii_lowercase();
        let distro = if revision.contains("ubuntu") {
            Distro::Ubuntu
        } else {
            Distro::Debian
        };
        return Some(with_revision(distro, &c[1], revision, seen));
    }
    if let Some(c) = NAMED_REV.captures(text) {
        let distro = distro_named(&c[1]);
        return Some(with_revision(
            distro,
            upstream,
            c[2].to_ascii_lowercase(),
            seen,
        ));
    }
    let name = NAME.captures(text).or_else(|| NAME.captures(context))?;
    Some(DistroEvidence {
        distro: distro_named(&name[1]),
        upstream: upstream.to_string(),
        revision: None,
        release: None,
        esm: false,
        seen,
    })
}

/// Evidence from an operating-system CPE Shodan reports for the IP
/// (`cpe:/o:canonical:ubuntu_linux:22.04`): the distribution, and the
/// release when the CPE has one, but never the package revision.
pub fn from_os_cpe(os: &Cpe, upstream: &str) -> Option<DistroEvidence> {
    let distro = match (os.part.as_str(), os.vendor.as_str(), os.product.as_str()) {
        ("o", "canonical", "ubuntu_linux") => Distro::Ubuntu,
        ("o", "debian", "debian_linux") => Distro::Debian,
        _ => return None,
    };
    Some(DistroEvidence {
        distro,
        upstream: upstream.to_string(),
        revision: None,
        release: os.version.clone(),
        esm: false,
        seen: format!(
            "Shodan: cpe:/o:{}:{}{}",
            os.vendor,
            os.product,
            os.version
                .as_deref()
                .map(|v| format!(":{v}"))
                .unwrap_or_default()
        ),
    })
}

fn distro_named(name: &str) -> Distro {
    if name.eq_ignore_ascii_case("ubuntu") {
        Distro::Ubuntu
    } else {
        Distro::Debian
    }
}

fn with_revision(distro: Distro, upstream: &str, revision: String, seen: String) -> DistroEvidence {
    let release = match distro {
        Distro::Ubuntu => UBUNTU_RELEASE.captures(&revision).map(|c| c[1].to_string()),
        Distro::Debian => DEBIAN_RELEASE.captures(&revision).map(|c| c[1].to_string()),
    };
    DistroEvidence {
        distro,
        upstream: upstream.to_string(),
        esm: revision.contains("+esm"),
        revision: Some(revision),
        release,
        seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rev(e: &DistroEvidence) -> (Distro, &str, Option<&str>, Option<&str>) {
        (
            e.distro,
            e.upstream.as_str(),
            e.revision.as_deref(),
            e.release.as_deref(),
        )
    }

    #[test]
    fn ssh_banners() {
        // nmap -sV version field.
        let e = detect("8.9p1", "8.9p1 Ubuntu 3ubuntu0.10", "protocol 2.0").unwrap();
        assert_eq!(
            rev(&e),
            (Distro::Ubuntu, "8.9p1", Some("3ubuntu0.10"), None)
        );
        // Raw SSH identification string.
        let e = detect("9.2p1", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "").unwrap();
        assert_eq!(
            rev(&e),
            (Distro::Debian, "9.2p1", Some("2+deb12u3"), Some("12"))
        );
        let e = detect("9.2p1", "9.2p1 Debian 2", "").unwrap();
        assert_eq!(rev(&e), (Distro::Debian, "9.2p1", Some("2"), None));
        let e = detect("7.6p1", "7.6p1 Ubuntu 4ubuntu0.7+esm3", "").unwrap();
        assert!(e.esm);
    }

    #[test]
    fn hyphenated_package_versions() {
        let e = detect("8.1.2", "8.1.2-1ubuntu2.14", "").unwrap();
        assert_eq!(
            rev(&e),
            (Distro::Ubuntu, "8.1.2", Some("1ubuntu2.14"), None)
        );
        let e = detect("8.0.39-0ubuntu0.22.04.1", "8.0.39-0ubuntu0.22.04.1", "").unwrap();
        assert_eq!(
            rev(&e),
            (
                Distro::Ubuntu,
                "8.0.39",
                Some("0ubuntu0.22.04.1"),
                Some("22.04")
            )
        );
        let e = detect("x", "9.18.28-0ubuntu0.22.04.1-Ubuntu", "").unwrap();
        assert_eq!(e.revision.as_deref(), Some("0ubuntu0.22.04.1"));
        let e = detect("x", "7.4.33-1+deb11u5", "").unwrap();
        assert_eq!(
            rev(&e),
            (Distro::Debian, "7.4.33", Some("1+deb11u5"), Some("11"))
        );
        let e = detect("x", "5.5.5-10.11.6-MariaDB-0+deb12u1", "").unwrap();
        assert_eq!(
            rev(&e),
            (Distro::Debian, "10.11.6", Some("0+deb12u1"), Some("12"))
        );
        // "ubuntu10.13" is a revision number, not release 10.13.
        let e = detect("x", "1.2-1ubuntu10.13", "").unwrap();
        assert_eq!(e.release, None);
    }

    #[test]
    fn distribution_name_only() {
        let e = detect("2.4.52", "2.4.52", "(Ubuntu)").unwrap();
        assert_eq!(rev(&e), (Distro::Ubuntu, "2.4.52", None, None));
        let e = detect("1.22.1", "1.22.1", "Apache/2.4.57 (Debian) nginx/1.22.1").unwrap();
        assert_eq!(e.distro, Distro::Debian);
        assert!(detect("2.4.52", "2.4.52", "(CentOS)").is_none());
        assert!(detect("1.0.2k", "1.0.2k-fips", "").is_none());
    }

    #[test]
    fn shodan_os_cpes() {
        let os = Cpe::parse("cpe:/o:canonical:ubuntu_linux:22.04").unwrap();
        let e = from_os_cpe(&os, "8.9p1").unwrap();
        assert_eq!(rev(&e), (Distro::Ubuntu, "8.9p1", None, Some("22.04")));
        let os = Cpe::parse("cpe:/o:debian:debian_linux").unwrap();
        assert_eq!(from_os_cpe(&os, "9.2p1").unwrap().distro, Distro::Debian);
        let os = Cpe::parse("cpe:/o:microsoft:windows").unwrap();
        assert!(from_os_cpe(&os, "1.0").is_none());
    }
}
