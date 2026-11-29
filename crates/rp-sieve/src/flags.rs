//! IMAP flag lists for `imap4flags` (RFC 5232 §2).

/// System flags a script may set, in their canonical spelling. `\Recent`
/// is not settable (RFC 5232 §2) and other backslash names are not flags.
const SYSTEM: [&str; 5] = ["\\Seen", "\\Answered", "\\Flagged", "\\Deleted", "\\Draft"];

/// One flag, normalised: system flags in canonical case, keywords
/// lower-cased. None when the flag is not valid and must be ignored.
pub(crate) fn normalize(flag: &str) -> Option<String> {
    if let Some(name) = flag.strip_prefix('\\') {
        return SYSTEM
            .iter()
            .find(|s| s[1..].eq_ignore_ascii_case(name))
            .map(|s| (*s).to_owned());
    }
    // flag-keyword = atom (RFC 3501): ASCII, no controls, no
    // atom-specials.
    let valid = !flag.is_empty()
        && flag
            .bytes()
            .all(|b| b > 0x20 && b < 0x7f && !b"(){%*\"\\]".contains(&b));
    valid.then(|| flag.to_ascii_lowercase())
}

/// Splits each string at spaces, drops empty and invalid flags,
/// normalises and removes duplicates (first occurrence wins the order).
pub(crate) fn parse_list<'a>(strings: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in strings {
        for word in s.split([' ', '\t', '\r', '\n']) {
            if let Some(flag) = normalize(word)
                && !out.contains(&flag)
            {
                out.push(flag);
            }
        }
    }
    out
}

pub(crate) fn add(set: &mut Vec<String>, flags: Vec<String>) {
    for flag in flags {
        if !set.contains(&flag) {
            set.push(flag);
        }
    }
}

pub(crate) fn remove(set: &mut Vec<String>, flags: &[String]) {
    set.retain(|f| !flags.contains(f));
}

/// A flag set as a variable value (RFC 5232 §3).
pub(crate) fn join(set: &[String]) -> String {
    set.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_split_validated_and_folded() {
        assert_eq!(
            parse_list(["\\Deleted \\Answered"]),
            vec!["\\Deleted", "\\Answered"]
        );
        assert_eq!(
            parse_list(["  \\seen   $Forwarded ", "", "\\SEEN"]),
            vec!["\\Seen", "$forwarded"]
        );
        assert_eq!(
            parse_list(["\\Recent", "\\Bogus", "a(b", "ñ", "x*", "Junk"]),
            vec!["junk"]
        );
    }

    #[test]
    fn add_and_remove_are_set_operations() {
        let mut set = parse_list(["A B"]);
        add(&mut set, parse_list(["b C"]));
        assert_eq!(join(&set), "a b c");
        remove(&mut set, &parse_list(["A", "z"]));
        assert_eq!(join(&set), "b c");
    }
}
