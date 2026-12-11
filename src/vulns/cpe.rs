//! CPE identifiers: parsing (2.2 URI and 2.3 formatted string), NVD match
//! strings, and mapping HTTP banners to CPEs.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cpe {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: Option<String>,
}

impl Cpe {
    /// Parse `cpe:/a:vendor:product:version` or `cpe:2.3:a:vendor:product:version:…`.
    pub fn parse(s: &str) -> Option<Cpe> {
        let fields: Vec<&str> = if let Some(rest) = s.strip_prefix("cpe:2.3:") {
            rest.split(':').collect()
        } else {
            let rest = s.strip_prefix("cpe:/")?;
            rest.split(':').collect()
        };
        let get = |i: usize| {
            fields
                .get(i)
                .map(|f| f.to_string())
                .filter(|f| !f.is_empty() && f != "*" && f != "-")
        };
        Some(Cpe {
            part: get(0)?,
            vendor: get(1)?,
            product: get(2)?,
            version: get(3),
        })
    }

    pub fn new(vendor: &str, product: &str, version: &str) -> Cpe {
        Cpe {
            part: "a".into(),
            vendor: vendor.into(),
            product: product.into(),
            version: Some(version.into()),
        }
    }

    /// `vendor:product`, used to attribute CVEs to products.
    pub fn vendor_product(&self) -> String {
        format!("{}:{}", self.vendor, self.product)
    }

    /// NVD `virtualMatchString` for this product and version.
    pub fn match_string(&self) -> Option<String> {
        self.version.as_ref().map(|v| {
            format!(
                "cpe:2.3:{}:{}:{}:{}",
                self.part, self.vendor, self.product, v
            )
        })
    }

    /// Same version without a trailing patch suffix (OpenSSH "8.9p1" → "8.9"),
    /// used as a fallback when NVD knows no exact match.
    pub fn base_version(&self) -> Option<Cpe> {
        static SUFFIX: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^(\d+(?:\.\d+)*)[a-z]+\d*$").expect("valid regex"));
        let v = self.version.as_deref()?;
        let base = SUFFIX.captures(v)?.get(1)?.as_str().to_string();
        Some(Cpe {
            version: Some(base),
            ..self.clone()
        })
    }
}

impl fmt::Display for Cpe {
    /// "php 8.3.30", "http server 2.4.52 (apache)", "nginx 1.22.1 (f5)".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.product.replace('_', " "))?;
        if let Some(v) = &self.version {
            write!(f, " {v}")?;
        }
        if self.vendor != self.product {
            write!(f, " ({})", self.vendor)?;
        }
        Ok(())
    }
}

/// A product name and version as written in an HTTP header.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BannerProduct {
    /// Lower-case, e.g. "werkzeug", "microsoft-iis".
    pub name: String,
    pub version: String,
    /// Version as written, with any package suffix: "8.1.2-1ubuntu2.14".
    pub token: String,
}

/// Every `Name/1.2.3` or `Name(1.2.3)` in a `Server` / `X-Powered-By` value,
/// e.g. "Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2" → apache 2.4.52, openssl 3.0.2.
/// Which official product a name means is decided by `data/product_map.json`.
pub fn banner_products(value: &str) -> Vec<BannerProduct> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"([A-Za-z][A-Za-z0-9._+-]*)[/(]v?(\d+(?:\.\d+)+[a-z]?\d*)(-[0-9A-Za-z.+~-]*)?")
            .expect("valid regex")
    });
    TOKEN
        .captures_iter(value)
        .map(|c| BannerProduct {
            name: c[1].to_ascii_lowercase(),
            version: c[2].to_string(),
            token: format!("{}{}", &c[2], c.get(3).map_or("", |m| m.as_str())),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_formats() {
        let a = Cpe::parse("cpe:/a:openbsd:openssh:8.9p1").unwrap();
        assert_eq!(a.match_string().unwrap(), "cpe:2.3:a:openbsd:openssh:8.9p1");
        assert_eq!(a.base_version().unwrap().version.as_deref(), Some("8.9"));
        let b = Cpe::parse("cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*").unwrap();
        assert_eq!(b.vendor_product(), "apache:http_server");
        assert!(Cpe::parse("cpe:/a:php:php").unwrap().version.is_none());
    }

    #[test]
    fn banner_products_are_extracted_generically() {
        let names = |v: &str| -> Vec<(String, String)> {
            banner_products(v)
                .into_iter()
                .map(|b| (b.name, b.version))
                .collect()
        };
        assert_eq!(
            names("Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2 mod_wsgi/4.6.8 Python/3.8"),
            vec![
                ("apache".into(), "2.4.52".into()),
                ("openssl".into(), "3.0.2".into()),
                ("mod_wsgi".into(), "4.6.8".into()),
                ("python".into(), "3.8".into()),
            ]
        );
        assert_eq!(
            names("Microsoft-IIS/10.0"),
            vec![("microsoft-iis".into(), "10.0".into())]
        );
        assert_eq!(
            names("Jetty(9.4.43.v20210629)"),
            vec![("jetty".into(), "9.4.43".into())]
        );
        assert_eq!(names("Werkzeug/2.0.1 Python/3.9.2").len(), 2);
        assert_eq!(names("OpenSSL/1.0.2k-fips")[0].1, "1.0.2k");
        let php = banner_products("PHP/8.1.2-1ubuntu2.14");
        assert_eq!(
            (php[0].version.as_str(), php[0].token.as_str()),
            ("8.1.2", "8.1.2-1ubuntu2.14")
        );
        assert_eq!(banner_products("Apache/2.4.52 (Ubuntu)")[0].token, "2.4.52");
        assert!(names("nginx").is_empty());
        assert!(names("cloudflare").is_empty());
    }

    #[test]
    fn display_shows_vendor_only_when_different() {
        assert_eq!(Cpe::new("php", "php", "8.3.30").to_string(), "php 8.3.30");
        assert_eq!(
            Cpe::new("f5", "nginx", "1.22.1").to_string(),
            "nginx 1.22.1 (f5)"
        );
    }
}
