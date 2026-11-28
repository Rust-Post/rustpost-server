//! Whether an incoming scheduling email comes from who it says
//! (docs/calendar.md section 6.6), from our own `Authentication-Results`
//! fields (RFC 8601).

/// How much an invitation email can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// Submitted on this server by the sender.
    Local,
    /// Authentication passed for the sender's domain.
    Verified,
    Unverified,
}

impl Trust {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
        }
    }

    pub fn is_trusted(self) -> bool {
        !matches!(self, Self::Unverified)
    }
}

/// One `method=result` with its properties (`smtp.mailfrom`, `header.d`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Check {
    method: String,
    result: String,
    props: Vec<(String, String)>,
}

impl Check {
    fn prop(&self, name: &str) -> Option<&str> {
        self.props
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Removes RFC 5322 comments, keeping quoted strings intact.
fn strip_comments(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let (mut depth, mut quoted, mut escaped) = (0u32, false, false);
    for c in value.chars() {
        if escaped {
            escaped = false;
            if depth == 0 {
                out.push(c);
            }
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                if depth == 0 {
                    out.push(c);
                }
            }
            '"' if depth == 0 => {
                quoted = !quoted;
                out.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn unquote(value: &str) -> String {
    let value = value.trim();
    match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        Some(inner) => inner.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => value.to_owned(),
    }
}

/// The authserv-id and the checks of one field value.
fn parse(value: &str) -> Option<(String, Vec<Check>)> {
    let clean = strip_comments(value);
    let mut parts = clean.split(';');
    let id = parts.next()?.split_whitespace().next()?.to_owned();
    let mut checks = Vec::new();
    for part in parts {
        let mut tokens = part.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        let Some((method, result)) = first.split_once('=') else {
            continue;
        };
        let method = method.split('/').next().unwrap_or(method);
        let props = tokens
            .filter_map(|token| token.split_once('='))
            .map(|(key, value)| (key.to_owned(), unquote(value)))
            .collect();
        checks.push(Check {
            method: method.to_ascii_lowercase(),
            result: result.to_ascii_lowercase(),
            props,
        });
    }
    Some((id, checks))
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn domain(address: &str) -> String {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .unwrap_or(address)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// The trust of a message whose single `From` address is `from`
/// (lowercase), given its `Authentication-Results` values. `local_account`
/// holds every address of the local account `from` belongs to (empty when
/// it is not local).
pub fn evaluate(results: &[String], hostname: &str, from: &str, local_account: &[String]) -> Trust {
    let checks: Vec<Check> = results
        .iter()
        .filter_map(|value| parse(value))
        .filter(|(id, _)| same_host(id, hostname))
        .flat_map(|(_, checks)| checks)
        .collect();
    let from_domain = domain(from);

    let local = checks.iter().any(|check| {
        check.method == "auth"
            && check.result == "pass"
            && check.prop("smtp.mailfrom").is_some_and(|mailfrom| {
                let mailfrom = mailfrom.to_ascii_lowercase();
                mailfrom == from || local_account.contains(&mailfrom)
            })
    });
    if local {
        return Trust::Local;
    }

    let dmarc: Vec<&Check> = checks.iter().filter(|c| c.method == "dmarc").collect();
    let dmarc_pass = dmarc.iter().any(|check| {
        check.result == "pass"
            && check
                .prop("header.from")
                .is_some_and(|d| domain(d) == from_domain)
    });
    if dmarc_pass {
        return Trust::Verified;
    }
    // Only when the domain publishes no DMARC policy do DKIM and SPF count
    // on their own.
    let no_policy = !dmarc.is_empty() && dmarc.iter().all(|check| check.result == "none");
    if no_policy {
        let dkim = checks.iter().any(|check| {
            check.method == "dkim"
                && check.result == "pass"
                && check.prop("header.d").is_some_and(|d| {
                    let d = d.trim_end_matches('.').to_ascii_lowercase();
                    from_domain == d || from_domain.ends_with(&format!(".{d}"))
                })
        });
        let spf = checks.iter().any(|check| {
            check.method == "spf"
                && check.result == "pass"
                && check
                    .prop("smtp.mailfrom")
                    .is_some_and(|mailfrom| domain(mailfrom) == from_domain)
        });
        if dkim || spf {
            return Trust::Verified;
        }
    }
    Trust::Unverified
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "mail.example.org";

    fn trust(fields: &[&str], from: &str, local: &[&str]) -> Trust {
        let fields: Vec<String> = fields.iter().map(|f| f.to_string()).collect();
        let local: Vec<String> = local.iter().map(|a| a.to_string()).collect();
        evaluate(&fields, HOST, from, &local)
    }

    #[test]
    fn the_matrix_of_section_6_6() {
        let cases: &[(&[&str], &str, &[&str], Trust)] = &[
            // Local submission, by the sender or another of their addresses.
            (
                &["mail.example.org; auth=pass smtp.mailfrom=ana@example.org"],
                "ana@example.org",
                &["ana@example.org"],
                Trust::Local,
            ),
            (
                &["mail.example.org; auth=pass smtp.mailfrom=sales@example.org"],
                "ana@example.org",
                &["ana@example.org", "sales@example.org"],
                Trust::Local,
            ),
            // Someone else's local submission does not vouch for the From.
            (
                &["mail.example.org; auth=pass smtp.mailfrom=bob@example.org"],
                "ana@example.org",
                &["ana@example.org"],
                Trust::Unverified,
            ),
            // DMARC pass for the From domain.
            (
                &[
                    "mail.example.org;\r\n\tspf=pass smtp.mailfrom=bo@partner.test;\r\n\tdkim=none;\r\n\tdmarc=pass (p=none) header.from=partner.test;\r\n\tiprev=pass policy.iprev=127.0.0.1",
                ],
                "bo@partner.test",
                &[],
                Trust::Verified,
            ),
            // DMARC pass for another domain.
            (
                &["mail.example.org; dmarc=pass header.from=other.test"],
                "bo@partner.test",
                &[],
                Trust::Unverified,
            ),
            // No policy published: aligned SPF or DKIM count.
            (
                &[
                    "mail.example.org; spf=pass smtp.mailfrom=bo@partner.test; dkim=none; dmarc=none header.from=partner.test",
                ],
                "bo@partner.test",
                &[],
                Trust::Verified,
            ),
            (
                &[
                    "mail.example.org; spf=fail smtp.mailfrom=bo@partner.test; dkim=pass header.d=partner.test; dmarc=none",
                ],
                "bo@mail.partner.test",
                &[],
                Trust::Verified,
            ),
            (
                &[
                    "mail.example.org; spf=pass smtp.mailfrom=x@elsewhere.test; dkim=none; dmarc=none header.from=partner.test",
                ],
                "bo@partner.test",
                &[],
                Trust::Unverified,
            ),
            // A failing or erroring DMARC wins over passing SPF.
            (
                &[
                    "mail.example.org; spf=pass smtp.mailfrom=bo@partner.test; dmarc=fail (p=none) header.from=partner.test",
                ],
                "bo@partner.test",
                &[],
                Trust::Unverified,
            ),
            (
                &[
                    "mail.example.org; spf=pass smtp.mailfrom=bo@partner.test; dmarc=temperror header.from=partner.test",
                ],
                "bo@partner.test",
                &[],
                Trust::Unverified,
            ),
            // Only our own fields count.
            (
                &["elsewhere.test; dmarc=pass header.from=partner.test"],
                "bo@partner.test",
                &[],
                Trust::Unverified,
            ),
            (
                &["elsewhere.test; auth=pass smtp.mailfrom=ana@example.org"],
                "ana@example.org",
                &["ana@example.org"],
                Trust::Unverified,
            ),
            // Missing field.
            (&[], "bo@partner.test", &[], Trust::Unverified),
            // Comments, case and a version number.
            (
                &[
                    "MAIL.example.org. 1; (all good) DMARC=Pass (p=reject) header.from=\"Partner.Test\"",
                ],
                "bo@partner.test",
                &[],
                Trust::Verified,
            ),
        ];
        for (fields, from, local, expected) in cases {
            assert_eq!(
                trust(fields, from, local),
                *expected,
                "{fields:?} from {from}"
            );
        }
    }

    #[test]
    fn a_forged_local_field_stripped_on_delivery_leaves_no_trust() {
        // What local delivery and inbound SMTP do first: fields naming us
        // go. Here only the forged copy would have said pass.
        let raw = b"Authentication-Results: mail.example.org; dmarc=pass header.from=bank.test\r\n\
            Authentication-Results: elsewhere.test; spf=pass\r\n\
            From: x@bank.test\r\n\r\nbody\r\n";
        let (stripped, removed) = rp_antispam::strip_forged_results(raw, HOST);
        assert_eq!(removed, 1);
        let fields = rp_mime::header_values(&stripped, "Authentication-Results");
        assert_eq!(
            evaluate(&fields, HOST, "x@bank.test", &[]),
            Trust::Unverified
        );
    }
}
