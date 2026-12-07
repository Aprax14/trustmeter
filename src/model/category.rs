use serde::Serialize;

/// Finding categories. Each one has its own penalty cap in the grade and
/// maps to the NIS2 Art. 21(2) measure it gives evidence about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Vulnerabilities,
    NetworkExposure,
    Tls,
    EmailSecurity,
    DnsDomain,
    WebSecurity,
    Reputation,
    Context,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::Vulnerabilities,
        Category::NetworkExposure,
        Category::Tls,
        Category::EmailSecurity,
        Category::DnsDomain,
        Category::WebSecurity,
        Category::Reputation,
        Category::Context,
    ];

    /// Key used in the rules TOML (`[grade.category_cap]`).
    pub fn key(self) -> &'static str {
        match self {
            Category::Vulnerabilities => "vulnerabilities",
            Category::NetworkExposure => "network_exposure",
            Category::Tls => "tls",
            Category::EmailSecurity => "email_security",
            Category::DnsDomain => "dns_domain",
            Category::WebSecurity => "web_security",
            Category::Reputation => "reputation",
            Category::Context => "context",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Category::Vulnerabilities => "Software vulnerabilities",
            Category::NetworkExposure => "Network exposure",
            Category::Tls => "TLS / certificates",
            Category::EmailSecurity => "Email security",
            Category::DnsDomain => "DNS & domain",
            Category::WebSecurity => "Web security",
            Category::Reputation => "Reputation",
            Category::Context => "Supply-chain context",
        }
    }

    /// The NIS2 Directive (EU 2022/2555) Art. 21(2) measure this category
    /// provides external evidence for.
    pub fn nis2_measure(self) -> &'static str {
        match self {
            Category::Vulnerabilities => {
                "Art. 21(2)(e) — security in acquisition, development and maintenance, incl. vulnerability handling"
            }
            Category::NetworkExposure => {
                "Art. 21(2)(i) — access control & asset management; 21(2)(g) basic cyber hygiene"
            }
            Category::Tls => "Art. 21(2)(h) — cryptography and encryption",
            Category::EmailSecurity => {
                "Art. 21(2)(j) — secured communications; 21(2)(g) basic cyber hygiene"
            }
            Category::DnsDomain => {
                "Art. 21(2)(g) — basic cyber hygiene; 21(2)(c) business continuity"
            }
            Category::WebSecurity => {
                "Art. 21(2)(e) — secure maintenance; 21(2)(g) basic cyber hygiene"
            }
            Category::Reputation => "Art. 21(2)(b) — incident handling (indicators of compromise)",
            Category::Context => "Art. 21(2)(d) & 21(3) — supply-chain security context",
        }
    }
}
