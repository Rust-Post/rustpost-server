//! A lexical scan for the commands a run on existing mail may not use
//! (docs/sieve.md 3.10). `rp-sieve` refuses the extensions left out of a
//! run's set; `redirect` is in the base language and `:create` is a tag, so
//! they are found here, outside strings and comments.

/// A use of something a run may not do: its position and what it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Forbidden {
    pub line: u32,
    pub column: u32,
    pub what: String,
}

const COMMANDS: [&str; 4] = ["redirect", "vacation", "reject", "ereject"];

pub(crate) fn forbidden_in_run(text: &str) -> Vec<Forbidden> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i += 2;
                continue;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        let start = i;
        if b == b':' || b.is_ascii_alphabetic() || b == b'_' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = text[start..i].to_ascii_lowercase();
            if word == "text:" || (word == "text" && bytes.get(i) == Some(&b':')) {
                // A multi-line string runs to a line that is only ".".
                if let Some(end) = text[i..]
                    .find("\r\n.\r\n")
                    .or_else(|| text[i..].find("\n.\n"))
                {
                    i += end + 3;
                } else {
                    i = bytes.len();
                }
                continue;
            }
            let hit = word == ":create" || COMMANDS.contains(&word.as_str());
            if hit {
                let (line, column) = super::position(text, start);
                found.push(Forbidden {
                    line,
                    column,
                    what: word,
                });
            }
            continue;
        }
        i += 1;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_commands_outside_strings_and_comments() {
        let script = "require [\"fileinto\", \"mailbox\"]; # redirect in a comment\r\n\
            /* vacation */ if header :contains \"subject\" \"redirect\" {\r\n\
            \x20   fileinto :create \"A\"; Redirect \"x@y.test\";\r\n\
            }\r\n";
        let found = forbidden_in_run(script);
        let whats: Vec<_> = found
            .iter()
            .map(|f| (f.what.as_str(), f.line, f.column))
            .collect();
        assert_eq!(whats, [(":create", 3, 14), ("redirect", 3, 27)]);
        assert!(forbidden_in_run("keep;\r\n").is_empty());
        let multi = "require \"vacation\";\r\nvacation text:\r\nredirect me\r\n.\r\n;\r\n";
        let found = forbidden_in_run(multi);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].line, found[0].column), (2, 1));
    }
}
