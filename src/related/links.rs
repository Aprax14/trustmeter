//! Extract the registrable domains (eTLD+1) that a page links to.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

/// `href` attributes with an absolute or protocol-relative URL.
static HREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bhref\s*=\s*["']?(?:https?:)?//([a-z0-9.-]+\.[a-z]{2,})"#)
        .expect("valid regex")
});

/// Registrable domains linked from `html`, e.g. `https://www.shop.example.co.uk/x`
/// → `example.co.uk` (Public Suffix List aware).
pub fn linked_domains(html: &str) -> BTreeSet<String> {
    HREF.captures_iter(html)
        .filter_map(|c| {
            let host = c[1].trim_end_matches('.').to_ascii_lowercase();
            psl::domain_str(&host).map(str::to_string)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::linked_domains;

    #[test]
    fn extracts_registrable_domains() {
        let html = r#"
            <a href="https://www.example.org/">Group company</a>
            <a href='http://shop.example.co.uk/x'>Shop</a>
            <a href=//cdn.Example.COM/y>cdn</a>
            <a href="/relative/link">rel</a>
            <a href="mailto:info@example.net">mail</a>
            <img src="https://images.example.net/a.png">
        "#;
        let found: Vec<String> = linked_domains(html).into_iter().collect();
        assert_eq!(found, vec!["example.co.uk", "example.com", "example.org"]);
    }
}
