//! Exploitability-adjusted CVE scores.

use jiff::Timestamp;

use super::rules::RuleBook;
use crate::model::vuln::{EnrichedCve, VulnBucket, VulnGroup, days_between};

pub fn score_cve(book: &RuleBook, cve: &EnrichedCve, scanned_at: Timestamp) -> f32 {
    let v = &book.vuln;
    // Fix published by the distribution, installed revision unknown.
    let probably_patched = cve
        .distro
        .as_ref()
        .is_some_and(|d| d.status.bucket() == Some(VulnBucket::ProbablyPatched));
    let minor = cve.distro.as_ref().is_some_and(|d| d.is_minor());
    let mut score = cve
        .cve
        .cvss
        .as_ref()
        .map(|c| c.score)
        .unwrap_or(v.unknown_cvss);
    if cve.cve.kev.is_some() && !probably_patched {
        score = score.max(v.kev_floor);
    }
    let long_exposed = cve
        .cve
        .published_at()
        .is_some_and(|p| days_between(p, scanned_at) >= v.exposure_days);
    if score >= v.exposure_min_score && long_exposed && !probably_patched {
        score += v.exposure_bonus;
    }
    if !cve.exploits.is_empty() {
        score += v.exploit_bonus;
    }
    if cve.cve.epss.is_some_and(|e| e.score >= v.epss_threshold) {
        score += v.epss_bonus;
    }
    score = score.min(10.0);
    if probably_patched {
        score *= v.distro.probably_patched_factor;
    }
    if minor {
        score *= v.distro.minor_priority_factor;
    }
    (score * 10.0).round() / 10.0
}

/// Score every CVE, sort the group most-dangerous first and return the
/// group's score (its worst CVE).
pub fn score_group(book: &RuleBook, group: &mut VulnGroup, scanned_at: Timestamp) -> f32 {
    for cve in &mut group.cves {
        cve.adjusted_score = score_cve(book, cve, scanned_at);
    }
    group.cves.sort_by(|a, b| {
        b.cve
            .kev
            .is_some()
            .cmp(&a.cve.kev.is_some())
            .then(b.adjusted_score.total_cmp(&a.adjusted_score))
            .then(epss(b).total_cmp(&epss(a)))
            .then(a.cve.id.cmp(&b.cve.id))
    });
    group.max_adjusted()
}

fn epss(c: &EnrichedCve) -> f32 {
    c.cve.epss.map(|e| e.score).unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::vuln::{CveRecord, Cvss, EpssInfo, ExploitRef, KevInfo};

    fn cve(score: f32) -> EnrichedCve {
        EnrichedCve {
            cve: CveRecord {
                id: "CVE-1".into(),
                description: String::new(),
                cvss: Some(Cvss {
                    score,
                    version: "3.1".into(),
                }),
                published: None,
                products: Default::default(),
                kev: None,
                epss: None,
            },
            exploits: Vec::new(),
            distro: None,
            adjusted_score: 0.0,
        }
    }

    fn scanned() -> Timestamp {
        "2026-12-01T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn kev_floor_and_bonuses() {
        let book = RuleBook::load(None).unwrap();
        let score = |c: &EnrichedCve| score_cve(&book, c, scanned());
        let mut c = cve(5.3);
        assert_eq!(score(&c), 5.3);
        c.cve.kev = Some(KevInfo {
            date_added: String::new(),
            name: String::new(),
            ransomware: false,
        });
        assert_eq!(score(&c), 9.0);
        c.exploits.push(ExploitRef {
            edb_id: "1".into(),
            title: String::new(),
        });
        c.cve.epss = Some(EpssInfo {
            score: 0.9,
            percentile: 0.99,
        });
        assert_eq!(score(&c), 10.0);
    }

    #[test]
    fn distribution_status_lowers_scores() {
        use crate::model::vuln::{DistroStatus, DistroVerdict, NoFixReason};
        let book = RuleBook::load(None).unwrap();
        let mut c = cve(8.1);
        c.cve.published = Some("2024-07-01T00:00:00.000".into());
        c.cve.kev = Some(KevInfo {
            date_added: String::new(),
            name: String::new(),
            ransomware: false,
        });
        // Open: KEV floor and exposure bonus as usual.
        assert_eq!(score_cve(&book, &c, scanned()), 10.0);
        // Probably fixed by a backport: plain CVSS × 0.3, no KEV floor.
        c.distro = Some(DistroVerdict {
            status: DistroStatus::ProbablyPatched {
                fixed_in: "1:8.9p1-3ubuntu0.10".into(),
            },
            priority: None,
        });
        assert_eq!(score_cve(&book, &c, scanned()), 2.4);
        // No fix, but the distribution rates it negligible: × 0.5.
        let mut c = cve(5.4);
        c.distro = Some(DistroVerdict {
            status: DistroStatus::NoFix {
                reason: NoFixReason::NotYetFixed,
            },
            priority: Some("negligible".into()),
        });
        assert_eq!(score_cve(&book, &c, scanned()), 2.7);
    }

    #[test]
    fn serious_cves_public_for_long_score_higher() {
        let book = RuleBook::load(None).unwrap();
        let score = |base: f32, published: &str| {
            let mut c = cve(base);
            c.cve.published = Some(published.into());
            score_cve(&book, &c, scanned())
        };
        // Default rules: ≥ 7.0 and public ≥ 180 days → +1.0.
        assert_eq!(score(7.5, "2025-06-01T00:00:00.000"), 8.5);
        assert_eq!(score(7.5, "2026-11-01T00:00:00.000"), 7.5);
        assert_eq!(score(5.0, "2020-01-01T00:00:00.000"), 5.0);
    }
}
