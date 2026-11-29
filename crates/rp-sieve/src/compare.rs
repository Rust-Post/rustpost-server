//! Comparators (RFC 4790 §9) and match types (RFC 5228 §2.7.1, RFC 5231).

use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Comparator {
    Octet,
    AsciiCasemap,
    AsciiNumeric,
}

impl Comparator {
    /// By collation name, case-insensitively.
    pub fn from_name(name: &str) -> Option<Comparator> {
        match name.to_ascii_lowercase().as_str() {
            "i;octet" => Some(Comparator::Octet),
            "i;ascii-casemap" => Some(Comparator::AsciiCasemap),
            "i;ascii-numeric" => Some(Comparator::AsciiNumeric),
            _ => None,
        }
    }

    /// Whether `:contains` and `:matches` work with it.
    pub fn substring(self) -> bool {
        self != Comparator::AsciiNumeric
    }

    fn fold(self, b: u8) -> u8 {
        match self {
            Comparator::AsciiCasemap => b.to_ascii_uppercase(),
            _ => b,
        }
    }

    pub fn equals(self, a: &str, b: &str) -> bool {
        self.order(a, b) == Ordering::Equal
    }

    pub fn order(self, a: &str, b: &str) -> Ordering {
        match self {
            Comparator::Octet => a.as_bytes().cmp(b.as_bytes()),
            Comparator::AsciiCasemap => a
                .bytes()
                .map(|x| x.to_ascii_uppercase())
                .cmp(b.bytes().map(|x| x.to_ascii_uppercase())),
            Comparator::AsciiNumeric => match (number(a), number(b)) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(x), Some(y)) => x.len().cmp(&y.len()).then_with(|| x.cmp(y)),
            },
        }
    }

    /// The substring operation: `needle` occurs in `hay`.
    pub fn contains(self, hay: &str, needle: &str) -> bool {
        match self {
            Comparator::Octet => hay.contains(needle),
            Comparator::AsciiCasemap => {
                if needle.is_ascii() && needle.bytes().all(|b| !b.is_ascii_alphabetic()) {
                    return hay.contains(needle);
                }
                hay.to_ascii_uppercase()
                    .contains(&needle.to_ascii_uppercase())
            }
            Comparator::AsciiNumeric => false,
        }
    }
}

/// The digits of an `i;ascii-numeric` value without leading zeros, or
/// None for positive infinity (no leading digit).
fn number(s: &str) -> Option<&str> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let trimmed = s[..digits].trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relation {
    Gt,
    Ge,
    Lt,
    Le,
    Eq,
    Ne,
}

impl Relation {
    pub fn from_name(name: &str) -> Option<Relation> {
        match name.to_ascii_lowercase().as_str() {
            "gt" => Some(Relation::Gt),
            "ge" => Some(Relation::Ge),
            "lt" => Some(Relation::Lt),
            "le" => Some(Relation::Le),
            "eq" => Some(Relation::Eq),
            "ne" => Some(Relation::Ne),
            _ => None,
        }
    }

    pub fn holds(self, ord: Ordering) -> bool {
        match self {
            Relation::Gt => ord == Ordering::Greater,
            Relation::Ge => ord != Ordering::Less,
            Relation::Lt => ord == Ordering::Less,
            Relation::Le => ord != Ordering::Greater,
            Relation::Eq => ord == Ordering::Equal,
            Relation::Ne => ord != Ordering::Equal,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchType {
    Is,
    Contains,
    Matches,
    Value(Relation),
    Count(Relation),
}

/// The work budget ran out inside a wildcard match.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Exhausted;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Glob {
    Star,
    One,
    Lit(u8),
}

fn compile_glob(pattern: &str) -> Vec<Glob> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut bytes = pattern.bytes();
    while let Some(b) = bytes.next() {
        out.push(match b {
            b'*' => Glob::Star,
            b'?' => Glob::One,
            b'\\' => Glob::Lit(bytes.next().unwrap_or(b'\\')),
            b => Glob::Lit(b),
        });
    }
    out
}

/// The `:matches` operation. `?` is one octet and `*` any octets (RFC
/// 5228 §2.7.1: both built-in comparators define a character as an
/// octet). Wildcards match as little as possible, leftmost first (RFC
/// 5229 §3.2). On a match returns the match variables: `${0}` is the
/// whole value, then one string per wildcard. `work` is charged one unit
/// per step of the matcher and the match gives up when it reaches
/// `limit`.
pub(crate) fn wildcard(
    comparator: Comparator,
    value: &str,
    pattern: &str,
    work: &mut u64,
    limit: u64,
) -> Result<Option<Vec<String>>, Exhausted> {
    let globs = compile_glob(pattern);
    let text = value.as_bytes();
    let fold = |b: u8| comparator.fold(b);
    // starts[i]: offset in text where glob i begins to match.
    let mut starts = vec![0usize; globs.len() + 1];
    let (mut p, mut t) = (0usize, 0usize);
    // The last star seen: its glob index and how far it reaches now.
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        *work += 1;
        if *work > limit {
            return Err(Exhausted);
        }
        if p < globs.len() {
            match globs[p] {
                Glob::Star => {
                    starts[p] = t;
                    star = Some((p, t));
                    p += 1;
                    if p == globs.len() {
                        // A trailing star takes the rest.
                        t = text.len();
                    }
                    continue;
                }
                Glob::One => {
                    starts[p] = t;
                    p += 1;
                    t += 1;
                    continue;
                }
                Glob::Lit(c) if fold(c) == fold(text[t]) => {
                    starts[p] = t;
                    p += 1;
                    t += 1;
                    continue;
                }
                Glob::Lit(_) => {}
            }
        }
        match star {
            Some((sp, reach)) => {
                star = Some((sp, reach + 1));
                p = sp + 1;
                t = reach + 1;
            }
            None => return Ok(None),
        }
    }
    while p < globs.len() && globs[p] == Glob::Star {
        starts[p] = t;
        p += 1;
    }
    if p != globs.len() {
        return Ok(None);
    }
    starts[globs.len()] = text.len();
    let mut vars = vec![value.to_owned()];
    for (i, g) in globs.iter().enumerate() {
        let piece = match g {
            Glob::Star => &text[starts[i]..starts[i + 1]],
            Glob::One => &text[starts[i]..starts[i] + 1],
            Glob::Lit(_) => continue,
        };
        vars.push(String::from_utf8_lossy(piece).into_owned());
    }
    Ok(Some(vars))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(c: Comparator, value: &str, pattern: &str) -> Option<Vec<String>> {
        let mut work = 0;
        wildcard(c, value, pattern, &mut work, u64::MAX).unwrap()
    }

    fn caps(v: &[&str]) -> Option<Vec<String>> {
        Some(v.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn ascii_numeric_follows_rfc4790_examples() {
        let n = Comparator::AsciiNumeric;
        assert_eq!(n.order("0", "1"), Ordering::Less);
        assert_eq!(n.order("1", "4294967298"), Ordering::Less);
        assert!(n.equals("4294967298", "04294967298"));
        assert!(n.equals("4294967298", "4294967298b"));
        assert_eq!(n.order("04294967298", ""), Ordering::Less);
        assert!(n.equals("", "x"));
        assert!(n.equals("x", "y"));
        assert!(n.equals("000", "0"));
    }

    #[test]
    fn casemap_maps_only_ascii() {
        let c = Comparator::AsciiCasemap;
        assert!(c.equals("FrobNitzm", "frobnitzm"));
        assert!(!c.equals("Ñ", "ñ"));
        assert!(c.contains("You can Make Money Fast", "MAKE MONEY FAST"));
        assert!(!Comparator::Octet.contains("You can Make Money Fast", "MAKE MONEY FAST"));
        assert_eq!(c.order("a", "B"), Ordering::Less);
        assert_eq!(c.order("m", "N"), Ordering::Less);
        // "_" (0x5F) sorts after upper-case letters, so after "a" too.
        assert_eq!(c.order("_", "a"), Ordering::Greater);
        assert!(c.contains("frobnitzm", ""));
        assert!(c.contains("frobnitzm", "nit"));
        assert!(!c.contains("frobnitzm", "fbm"));
    }

    #[test]
    fn wildcards_are_non_greedy() {
        let c = Comparator::AsciiCasemap;
        assert_eq!(
            m(c, "[acme-users] [fwd] version 1.0 is out", "[*] *"),
            caps(&[
                "[acme-users] [fwd] version 1.0 is out",
                "acme-users",
                "[fwd] version 1.0 is out"
            ])
        );
        assert_eq!(
            m(c, "coyote@ACME.Example.COM", "coyote@**.com"),
            caps(&["coyote@ACME.Example.COM", "", "ACME.Example"])
        );
        assert_eq!(
            m(c, "Some List <list@example.org>", "*<*@*"),
            caps(&[
                "Some List <list@example.org>",
                "Some List ",
                "list",
                "example.org>"
            ])
        );
        assert_eq!(m(c, "abc", "a?c"), caps(&["abc", "b"]));
        assert_eq!(m(c, "abc", "?*"), caps(&["abc", "a", "bc"]));
        assert_eq!(m(c, "", "?*"), None);
        assert_eq!(m(c, "", "*"), caps(&["", ""]));
        assert_eq!(m(c, "abab", "*ab"), caps(&["abab", "ab"]));
        assert_eq!(m(c, "x", "x*"), caps(&["x", ""]));
        assert_eq!(m(c, "a*b", "a\\*b"), caps(&["a*b"]));
        assert_eq!(m(c, "axb", "a\\*b"), None);
        assert_eq!(m(c, "a?", "a\\?"), caps(&["a?"]));
        assert_eq!(m(c, "a\\", "a\\\\"), caps(&["a\\"]));
        assert_eq!(
            m(c, "make lots of MONEY now fast", "*make*money*fast*"),
            caps(&["make lots of MONEY now fast", "", " lots of ", " now ", ""])
        );
        assert_eq!(m(Comparator::Octet, "ABC", "a*"), None);
        // "?" is one octet, so a two-octet character needs two.
        assert_eq!(m(c, "ñ", "?"), None);
        assert!(m(c, "ñ", "??").is_some());
    }

    #[test]
    fn wildcard_work_is_bounded() {
        let value = "a".repeat(4000);
        let pattern = format!("{}b", "*a".repeat(50));
        let mut work = 0;
        assert_eq!(
            wildcard(Comparator::Octet, &value, &pattern, &mut work, 1_000),
            Err(Exhausted)
        );
        let mut work = 0;
        assert_eq!(
            wildcard(Comparator::Octet, &value, &pattern, &mut work, u64::MAX),
            Ok(None)
        );
        assert!(work < 4000 * 101 + 1, "the matcher is O(n·m): {work}");
    }

    #[test]
    fn relations() {
        assert!(Relation::Ge.holds(Ordering::Equal));
        assert!(!Relation::Gt.holds(Ordering::Equal));
        assert!(Relation::Ne.holds(Ordering::Less));
        assert_eq!(Relation::from_name("GE"), Some(Relation::Ge));
        assert_eq!(Relation::from_name("gte"), None);
    }
}
