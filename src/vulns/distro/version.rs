//! Debian package versions (`[epoch:]upstream[-revision]`), ordered with
//! the dpkg algorithm. Ubuntu uses the same scheme.
//! Reference: deb-version(7), `verrevcmp` in dpkg's lib/dpkg/version.c.

use std::cmp::Ordering;
use std::fmt;

/// Equality follows dpkg ordering: "1.0-00" equals "1.0-0".
#[derive(Debug, Clone)]
pub struct DebVersion {
    pub epoch: u32,
    pub upstream: String,
    /// Empty when the version has no revision (native packages).
    pub revision: String,
}

impl DebVersion {
    pub fn parse(s: &str) -> Option<DebVersion> {
        let s = s.trim();
        let (epoch, rest) = match s.split_once(':') {
            Some((e, rest)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
                (e.parse().ok()?, rest)
            }
            Some(_) => return None,
            None => (0, s),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((u, r)) => (u, r),
            None => (rest, ""),
        };
        if !upstream.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        Some(DebVersion {
            epoch,
            upstream: upstream.to_string(),
            revision: revision.to_string(),
        })
    }

    /// Order of the upstream parts only (epoch first), ignoring revisions.
    pub fn cmp_upstream(&self, other: &DebVersion) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| verrevcmp(&self.upstream, &other.upstream))
    }

    /// Same upstream version as a banner shows it (no epoch there).
    pub fn same_upstream(&self, upstream: &str) -> bool {
        verrevcmp(&self.upstream, upstream) == Ordering::Equal
    }
}

impl Ord for DebVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_upstream(other)
            .then_with(|| verrevcmp(&self.revision, &other.revision))
    }
}

impl PartialEq for DebVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DebVersion {}

impl PartialOrd for DebVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for DebVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch > 0 {
            write!(f, "{}:", self.epoch)?;
        }
        write!(f, "{}", self.upstream)?;
        if !self.revision.is_empty() {
            write!(f, "-{}", self.revision)?;
        }
        Ok(())
    }
}

/// Weight of a non-digit character: `~` sorts before everything, even the
/// end of the string; letters sort before other characters.
fn order(c: u8) -> i32 {
    match c {
        b'~' => -1,
        0 => 0,
        c if c.is_ascii_digit() => 0,
        c if c.is_ascii_alphabetic() => c as i32,
        c => c as i32 + 256,
    }
}

fn verrevcmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let at = |i: usize| a.get(i).copied().unwrap_or(0);
    let bt = |j: usize| b.get(j).copied().unwrap_or(0);
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while (at(i) != 0 && !at(i).is_ascii_digit()) || (bt(j) != 0 && !bt(j).is_ascii_digit()) {
            let (ac, bc) = (order(at(i)), order(bt(j)));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while at(i) == b'0' {
            i += 1;
        }
        while bt(j) == b'0' {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while at(i).is_ascii_digit() && bt(j).is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = at(i).cmp(&bt(j));
            }
            i += 1;
            j += 1;
        }
        if at(i).is_ascii_digit() {
            return Ordering::Greater;
        }
        if bt(j).is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> DebVersion {
        DebVersion::parse(s).unwrap()
    }

    #[test]
    fn parses_epoch_upstream_revision() {
        let x = v("1:8.9p1-3ubuntu0.10");
        assert_eq!((x.epoch, x.upstream.as_str()), (1, "8.9p1"));
        assert_eq!(x.revision, "3ubuntu0.10");
        assert_eq!(x.to_string(), "1:8.9p1-3ubuntu0.10");
        // The last hyphen separates the revision.
        assert_eq!(v("2.4.62-1~deb12u2").upstream, "2.4.62");
        assert_eq!(v("1.0-beta-2").upstream, "1.0-beta");
        assert_eq!(v("3.0.2").revision, "");
        assert!(DebVersion::parse("x:1.0").is_none());
        assert!(DebVersion::parse("abc").is_none());
    }

    #[test]
    fn dpkg_ordering() {
        // Numbers compare numerically, not as text.
        assert!(v("1:8.9p1-3ubuntu0.10") > v("1:8.9p1-3ubuntu0.9"));
        assert!(v("1:8.9p1-3ubuntu0.4") < v("1:8.9p1-3ubuntu0.10"));
        // The epoch wins over everything.
        assert!(v("1:3.9p1-1") > v("9.2p1-2"));
        assert!(v("1:3.9p1-1") < v("1:9.2p1-2+deb12u3"));
        // `~` sorts before the end of the string.
        assert!(v("2.4.62-1~deb12u2") < v("2.4.62-1"));
        assert!(v("1.0~rc1") < v("1.0"));
        // Letters sort before other characters, and `+` after the end.
        assert!(v("9.2p1-2") < v("9.2p1-2+deb12u3"));
        assert!(v("1.0a") < v("1.0+"));
        assert_eq!(v("1.0-00"), v("1.0-0"));
        assert_eq!(v("1.10").cmp_upstream(&v("1.10-5")), Ordering::Equal);
    }
}
