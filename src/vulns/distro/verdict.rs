//! Decide what one release's security data says about one CVE for the
//! package version seen in a banner.

use std::cmp::Ordering;

use jiff::Timestamp;

use super::catalog::{Release, utc_date};
use super::osv::{Advisory, Event};
use super::version::DebVersion;
use crate::model::vuln::{DistroStatus, DistroVerdict, NoFixReason, days_between};

/// Days a distribution gets to assess a new CVE: a CVE public for less is
/// "not yet triaged" (still open) when it is missing from the data, older
/// ones "not listed" (probably not affecting the package).
const TRIAGE_DAYS: i64 = 30;

/// What the banner tells about the installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Installed {
    /// Full version, e.g. 1:8.9p1-3ubuntu0.10.
    Exact(DebVersion),
    /// Upstream version only (revision empty), e.g. Apache 2.4.52 (Ubuntu).
    UpstreamOnly(DebVersion),
}

impl Installed {
    pub fn exact(&self) -> Option<&DebVersion> {
        match self {
            Installed::Exact(v) => Some(v),
            Installed::UpstreamOnly(_) => None,
        }
    }
}

/// One release's data for one source package.
#[derive(Debug, Clone)]
pub struct ReleaseData {
    pub release: Release,
    pub advisories: Vec<Advisory>,
    /// Ubuntu Pro (ESM) advisories, fetched for ESM hosts and for releases
    /// past their free support.
    pub pro: Vec<Advisory>,
}

impl ReleaseData {
    /// The newest fixed version: its upstream part is what the release
    /// ships today, its epoch the one banners leave out.
    pub fn newest_fix(&self) -> Option<DebVersion> {
        fixes(&self.advisories).max()
    }

    /// Whether the release has published a fix with this upstream version.
    pub fn ships_upstream(&self, upstream: &str) -> bool {
        fixes(&self.advisories).any(|v| v.same_upstream(upstream))
    }
}

/// Every fixed version the advisories give, parsed.
fn fixes<'a, I>(advisories: I) -> impl Iterator<Item = DebVersion> + 'a
where
    I: IntoIterator<Item = &'a Advisory>,
    I::IntoIter: 'a,
{
    advisories
        .into_iter()
        .flat_map(Advisory::fixed_versions)
        .filter_map(DebVersion::parse)
}

fn about<'a>(advisories: &'a [Advisory], cve: &str) -> Vec<&'a Advisory> {
    advisories
        .iter()
        .filter(|a| a.cves.iter().any(|c| c == cve))
        .collect()
}

pub fn judge(
    cve: &str,
    data: &ReleaseData,
    installed: &Installed,
    esm: bool,
    published: Option<Timestamp>,
    at: Timestamp,
) -> DistroVerdict {
    let eol = data.release.is_end_of_life(at) && !esm;
    let mut relevant = about(&data.advisories, cve);
    let pro = about(&data.pro, cve);
    if esm {
        relevant.extend(pro.iter().copied());
    }
    let priority = relevant
        .iter()
        .chain(pro.iter())
        .find_map(|a| a.priority.clone());
    let fixed_in_pro = fixes(pro.iter().copied()).next().is_some();

    let status = if relevant.is_empty() {
        let after_eol = published.is_some_and(|p| utc_date(p) > data.release.supported_until);
        let recent = published.is_none_or(|p| days_between(p, at) < TRIAGE_DAYS);
        // Canonical keeps triaging LTS releases for Ubuntu Pro after free
        // support ends: a CVE missing from the Pro data too was judged not
        // to affect the package, not left behind.
        let pro_triaged = eol && !data.pro.is_empty();
        if eol && fixed_in_pro {
            DistroStatus::NoFix {
                reason: NoFixReason::OnlyInUbuntuPro,
            }
        } else if pro_triaged && !pro.is_empty() {
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed,
            }
        } else if eol && after_eol && !pro_triaged {
            DistroStatus::NoFix {
                reason: NoFixReason::EndOfLife,
            }
        } else if recent {
            DistroStatus::NotYetTriaged
        } else {
            DistroStatus::NotListed
        }
    } else {
        let status = match installed {
            Installed::Exact(v) => judge_exact(&relevant, v),
            Installed::UpstreamOnly(v) => judge_upstream(&relevant, v),
        };
        // Past free support, an open CVE fixed only in Ubuntu Pro says why.
        match status {
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed,
            } if eol && fixed_in_pro => DistroStatus::NoFix {
                reason: NoFixReason::OnlyInUbuntuPro,
            },
            s => s,
        }
    };
    DistroVerdict { status, priority }
}

/// Installed version known: the advisories' ranges decide. A fix that any
/// advisory places at or below the installed version settles it.
fn judge_exact(advisories: &[&Advisory], v: &DebVersion) -> DistroStatus {
    let fixes: Vec<DebVersion> = fixes(advisories.iter().copied()).collect();
    let affected = advisories
        .iter()
        .all(|a| a.ranges.iter().any(|r| range_affects(r, v)));
    if affected {
        match fixes.iter().filter(|f| *f > v).min() {
            Some(f) => DistroStatus::PatchMissing {
                fixed_in: f.to_string(),
            },
            None => DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed,
            },
        }
    } else {
        match fixes.iter().filter(|f| *f <= v).max() {
            Some(f) => DistroStatus::Patched {
                fixed_in: f.to_string(),
            },
            None => DistroStatus::NotAffected,
        }
    }
}

/// Only the upstream version is known. A fix in an older upstream version
/// is certainly installed, one in a newer upstream certainly not; a fix
/// with the same upstream version is a backport whose presence depends on
/// the revision we cannot see.
fn judge_upstream(advisories: &[&Advisory], v: &DebVersion) -> DistroStatus {
    let introduced_later = advisories.iter().all(|a| {
        a.ranges.iter().all(|r| {
            r.iter().any(|e| match e {
                Event::Introduced(i) => {
                    DebVersion::parse(i).is_some_and(|i| i.cmp_upstream(v) == Ordering::Greater)
                }
                _ => false,
            })
        })
    });
    if introduced_later {
        return DistroStatus::NotAffected;
    }
    let fixes: Vec<DebVersion> = fixes(advisories.iter().copied()).collect();
    let Some(newest) = fixes.iter().max() else {
        return DistroStatus::NoFix {
            reason: NoFixReason::NotYetFixed,
        };
    };
    match fixes
        .iter()
        .filter(|f| f.cmp_upstream(v) != Ordering::Less)
        .min()
    {
        None => DistroStatus::Patched {
            fixed_in: newest.to_string(),
        },
        Some(f) if f.cmp_upstream(v) == Ordering::Equal => DistroStatus::ProbablyPatched {
            fixed_in: f.to_string(),
        },
        Some(f) => DistroStatus::PatchMissing {
            fixed_in: f.to_string(),
        },
    }
}

/// OSV range semantics: walking the events in version order, `introduced`
/// opens the range, `fixed` closes it at that version, `last_affected`
/// closes it just after.
fn range_affects(events: &[Event], v: &DebVersion) -> bool {
    let mut parsed: Vec<(DebVersion, u8, &Event)> = events
        .iter()
        .filter_map(|e| {
            let (s, order) = match e {
                Event::Introduced(s) => (s, 0),
                Event::Fixed(s) => (s, 1),
                Event::LastAffected(s) => (s, 2),
            };
            DebVersion::parse(s).map(|d| (d, order, e))
        })
        .collect();
    parsed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut affected = false;
    for (ver, _, e) in parsed {
        match e {
            Event::Introduced(_) if ver <= *v => affected = true,
            Event::Fixed(_) if ver <= *v => affected = false,
            Event::LastAffected(_) if ver < *v => affected = false,
            _ => {}
        }
    }
    affected
}

#[cfg(test)]
mod tests {
    use jiff::civil::date;

    use super::*;
    use crate::model::vuln::{Distro, VulnBucket};

    fn adv(cve: &str, fixed: Option<&str>, priority: Option<&str>) -> Advisory {
        let mut range = vec![Event::Introduced("0".into())];
        if let Some(f) = fixed {
            range.push(Event::Fixed(f.into()));
        }
        Advisory {
            id: format!("X-{cve}"),
            cves: vec![cve.into()],
            ranges: vec![range],
            priority: priority.map(str::to_string),
        }
    }

    fn jammy(advisories: Vec<Advisory>, pro: Vec<Advisory>) -> ReleaseData {
        ReleaseData {
            release: Release {
                distro: Distro::Ubuntu,
                version: "22.04".into(),
                lts: true,
                supported_until: date(2027, 6, 1),
            },
            advisories,
            pro,
        }
    }

    fn exact(s: &str) -> Installed {
        Installed::Exact(DebVersion::parse(s).unwrap())
    }

    fn upstream(s: &str) -> Installed {
        Installed::UpstreamOnly(DebVersion::parse(s).unwrap())
    }

    fn now() -> Timestamp {
        "2026-12-10T00:00:00Z".parse().unwrap()
    }

    /// Public for long enough to have been triaged.
    fn old() -> Option<Timestamp> {
        Some("2024-01-10T00:00:00Z".parse().unwrap())
    }

    fn status(data: &ReleaseData, cve: &str, inst: &Installed) -> DistroStatus {
        judge(cve, data, inst, false, old(), now()).status
    }

    #[test]
    fn exact_revision_regresshion() {
        // CVE-2024-6387 was fixed in jammy by 1:8.9p1-3ubuntu0.10.
        let d = jammy(
            vec![adv(
                "CVE-2024-6387",
                Some("1:8.9p1-3ubuntu0.10"),
                Some("high"),
            )],
            vec![],
        );
        assert_eq!(
            status(&d, "CVE-2024-6387", &exact("1:8.9p1-3ubuntu0.10")),
            DistroStatus::Patched {
                fixed_in: "1:8.9p1-3ubuntu0.10".into()
            }
        );
        assert_eq!(
            status(&d, "CVE-2024-6387", &exact("1:8.9p1-3ubuntu0.4")),
            DistroStatus::PatchMissing {
                fixed_in: "1:8.9p1-3ubuntu0.10".into()
            }
        );
        assert_eq!(
            status(&d, "CVE-2099-1", &exact("1:8.9p1-3ubuntu0.4")),
            DistroStatus::NotListed
        );
        // A CVE too recent for the distribution to have assessed stays open.
        let fresh: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let v = judge(
            "CVE-2026-1",
            &d,
            &exact("1:8.9p1-3ubuntu0.4"),
            false,
            Some(fresh),
            now(),
        );
        assert_eq!(v.status, DistroStatus::NotYetTriaged);
        assert_eq!(v.status.bucket(), Some(VulnBucket::Open));
    }

    #[test]
    fn unfixed_and_minor() {
        let d = jammy(
            vec![adv("CVE-2016-20012", None, Some("negligible"))],
            vec![],
        );
        let v = judge(
            "CVE-2016-20012",
            &d,
            &exact("1:8.9p1-3ubuntu0.13"),
            false,
            None,
            now(),
        );
        assert_eq!(
            v.status,
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed
            }
        );
        assert!(v.is_minor());
    }

    #[test]
    fn upstream_only_apache() {
        let d = jammy(
            vec![
                adv("CVE-A", Some("2.4.52-1ubuntu4.3"), None),
                adv("CVE-OLD", Some("2.4.41-4ubuntu3"), None),
                adv("CVE-NEW", Some("2.4.62-1"), None),
            ],
            vec![],
        );
        let inst = upstream("2.4.52");
        // Backport in the same upstream version: depends on the revision.
        assert_eq!(
            status(&d, "CVE-A", &inst),
            DistroStatus::ProbablyPatched {
                fixed_in: "2.4.52-1ubuntu4.3".into()
            }
        );
        // Fixed in an older upstream version: certainly included.
        assert!(matches!(
            status(&d, "CVE-OLD", &inst),
            DistroStatus::Patched { .. }
        ));
        // Fixed only in a newer upstream version: certainly missing.
        assert!(matches!(
            status(&d, "CVE-NEW", &inst),
            DistroStatus::PatchMissing { .. }
        ));
    }

    #[test]
    fn end_of_life_and_ubuntu_pro() {
        let mut d = jammy(
            vec![],
            vec![adv("CVE-PRO", Some("1:8.2p1-4ubuntu0.13+esm1"), None)],
        );
        d.release.version = "20.04".into();
        d.release.supported_until = date(2025, 5, 31);
        let inst = exact("1:8.2p1-4ubuntu0.11");
        assert_eq!(
            status(&d, "CVE-PRO", &inst),
            DistroStatus::NoFix {
                reason: NoFixReason::OnlyInUbuntuPro
            }
        );
        // An ESM host gets the Pro fix.
        let esm = exact("1:8.2p1-4ubuntu0.13+esm1");
        assert!(matches!(
            judge("CVE-PRO", &d, &esm, true, None, now()).status,
            DistroStatus::Patched { .. }
        ));
        // Listed in Ubuntu Pro without a fix: open.
        d.pro.push(adv("CVE-PRO-OPEN", None, None));
        assert_eq!(
            status(&d, "CVE-PRO-OPEN", &inst),
            DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed
            }
        );
        // Published after free support ended, missing from the free and the
        // Pro data alike (regreSSHion on 18.04/20.04, older than 8.5p1):
        // Ubuntu Pro still triages the release, so it is not listed.
        let late: Timestamp = "2026-01-10T00:00:00Z".parse().unwrap();
        assert_eq!(
            judge("CVE-LATE", &d, &inst, false, Some(late), now()).status,
            DistroStatus::NotListed
        );
        assert_eq!(
            judge("CVE-EARLY", &d, &inst, false, old(), now()).status,
            DistroStatus::NotListed
        );
        // No Pro data (Debian, Ubuntu interim releases): nobody triages
        // the release any more, so a later CVE gets no fix.
        d.pro.clear();
        assert_eq!(
            judge("CVE-LATE", &d, &inst, false, Some(late), now()).status,
            DistroStatus::NoFix {
                reason: NoFixReason::EndOfLife
            }
        );
    }

    #[test]
    fn ranges_with_last_affected_and_reintroduction() {
        let v = |s: &str| DebVersion::parse(s).unwrap();
        let r = vec![
            Event::Introduced("1.0-1".into()),
            Event::LastAffected("1.2-1".into()),
        ];
        assert!(range_affects(&r, &v("1.2-1")));
        assert!(!range_affects(&r, &v("1.2-2")));
        assert!(!range_affects(&r, &v("0.9-1")));
        let r = vec![
            Event::Introduced("0".into()),
            Event::Fixed("1.0-2".into()),
            Event::Introduced("1.5-1".into()),
        ];
        assert!(!range_affects(&r, &v("1.0-3")));
        assert!(range_affects(&r, &v("1.6-1")));
    }

    #[test]
    fn release_shape_helpers() {
        let d = jammy(
            vec![
                adv("CVE-1", Some("1:8.9p1-3ubuntu0.10"), None),
                adv("CVE-2", Some("1:8.4p1-1"), None),
            ],
            vec![],
        );
        assert_eq!(d.newest_fix().unwrap().to_string(), "1:8.9p1-3ubuntu0.10");
        assert!(d.ships_upstream("8.9p1"));
        assert!(!d.ships_upstream("9.6p1"));
    }
}
