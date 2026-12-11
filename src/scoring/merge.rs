//! Merge findings with the same rule, group key and title into one finding
//! listing all affected assets, so the report shows "HSTS missing on 12 hosts"
//! instead of 12 rows.

use std::collections::BTreeMap;

use crate::model::Finding;
use crate::model::RuleId;

pub fn merge(findings: Vec<Finding>) -> Vec<Finding> {
    let mut merged: BTreeMap<(RuleId, String, String), Finding> = BTreeMap::new();
    for f in findings {
        let key = (f.rule, f.group_key.clone(), f.title.clone());
        match merged.get_mut(&key) {
            None => {
                merged.insert(key, f);
            }
            Some(existing) => absorb(existing, f),
        }
    }
    merged
        .into_values()
        .map(|mut f| {
            f.evidence.sort();
            f
        })
        .collect()
}

fn absorb(into: &mut Finding, other: Finding) {
    into.assets.extend(other.assets);
    for e in other.evidence {
        if !into.evidence.contains(&e) {
            into.evidence.push(e);
        }
    }
    for r in other.references {
        if !into.references.contains(&r) {
            into.references.push(r);
        }
    }
    into.confidence = into.confidence.max(other.confidence);
    if let (Some(a), Some(b)) = (&mut into.vuln, other.vuln) {
        a.origins.extend(b.origins);
        for cve in b.cves {
            if !a.cves.iter().any(|c| c.cve.id == cve.cve.id) {
                a.cves.push(cve);
            }
        }
        for r in b.resolved {
            if !a.resolved.iter().any(|x| x.id == r.id) {
                a.resolved.push(r);
            }
        }
    }
}
