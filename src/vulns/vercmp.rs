//! Version ordering shared by the NVD range checks and Debian/Ubuntu
//! packages: the dpkg algorithm (`verrevcmp` in dpkg's lib/dpkg/version.c,
//! deb-version(7)).

use std::cmp::Ordering;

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

/// Compare two version strings with dpkg's algorithm: digit runs
/// numerically, other characters by weight. Works for upstream versions
/// too ("7.6p1" < "9.3" < "9.3p1", "1.0.2" < "1.0.2k", "8.0~rc1" < "8.0").
pub fn verrevcmp(a: &str, b: &str) -> Ordering {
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

    #[test]
    fn upstream_versions() {
        assert_eq!(verrevcmp("7.6p1", "9.3"), Ordering::Less);
        assert_eq!(verrevcmp("9.3p1", "9.3"), Ordering::Greater);
        assert_eq!(verrevcmp("10.2p1", "9.3"), Ordering::Greater);
        assert_eq!(verrevcmp("1.0.2k", "1.0.2"), Ordering::Greater);
        assert_eq!(verrevcmp("8.0~rc1", "8.0"), Ordering::Less);
        assert_eq!(verrevcmp("2.4.52", "2.4.52"), Ordering::Equal);
    }
}
