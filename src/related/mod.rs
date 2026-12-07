//! Possible related domains: other domains linked from the partner's own
//! home pages (group companies, brands, products). Built only from pages
//! the web check already downloaded; never scanned, only suggested, because
//! a link can just as well point to a customer or a supplier.

mod links;
mod third_party;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::checks::web::{WebProbe, is_homepage};
use crate::model::Inventory;

#[derive(Debug, Clone, Serialize)]
pub struct RelatedDomain {
    pub domain: String,
    /// Partner home pages that link to it.
    pub linked_from: BTreeSet<String>,
}

pub fn from_homepages(inv: &Inventory, probes: &[WebProbe]) -> Vec<RelatedDomain> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for probe in probes.iter().filter(|p| is_homepage(inv, &p.host)) {
        for resp in [probe.https.as_ref(), probe.http.as_ref()]
            .into_iter()
            .flatten()
        {
            for domain in links::linked_domains(&resp.body_head) {
                if !inv.in_scope(&domain) && !third_party::is_third_party(&domain) {
                    found.entry(domain).or_default().insert(probe.host.clone());
                }
            }
        }
    }
    found
        .into_iter()
        .map(|(domain, linked_from)| RelatedDomain {
            domain,
            linked_from,
        })
        .collect()
}
