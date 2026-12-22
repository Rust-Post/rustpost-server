//! Every rule the engine can report, with its default weight
//! (docs/spam-engine.md 5). Ids are stable: they appear in header fields,
//! traces, saved settings and exported configurations.

use serde::{Deserialize, Serialize};

/// What a rule is about. Each category's contribution is capped
/// (docs/spam-engine.md 3, "Categories").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Structure,
    Content,
    Url,
    Phishing,
    Attachment,
    Bayes,
    Ml,
    Campaign,
    Reputation,
    Rspamd,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Structure,
        Category::Content,
        Category::Url,
        Category::Phishing,
        Category::Attachment,
        Category::Bayes,
        Category::Ml,
        Category::Campaign,
        Category::Reputation,
        Category::Rspamd,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Structure => "structure",
            Category::Content => "content",
            Category::Url => "url",
            Category::Phishing => "phishing",
            Category::Attachment => "attachment",
            Category::Bayes => "bayes",
            Category::Ml => "ml",
            Category::Campaign => "campaign",
            Category::Reputation => "reputation",
            Category::Rspamd => "rspamd",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == text)
    }

    /// The default `(max positive, max negative)` contribution.
    pub fn default_caps(self) -> (f64, f64) {
        match self {
            Category::Structure => (4.0, 0.0),
            Category::Content => (4.0, 0.0),
            Category::Url => (5.0, 0.0),
            Category::Phishing => (8.0, 0.0),
            Category::Attachment => (6.0, 0.0),
            Category::Bayes => (5.0, -3.0),
            Category::Ml => (4.0, -2.0),
            Category::Campaign => (4.0, -1.0),
            Category::Reputation => (4.0, -4.0),
            Category::Rspamd => (15.0, -10.0),
        }
    }
}

/// One rule of the catalog.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RuleDef {
    pub id: &'static str,
    pub analyzer: &'static str,
    pub category: Category,
    /// The weight a hit of strength 1 scores with the default settings.
    pub weight: f64,
    /// Correlated rules share a group; only the strongest of a group counts.
    pub group: Option<&'static str>,
    pub description: &'static str,
}

/// The analyzers, in the order the console lists them.
pub const ANALYZERS: [&str; 10] = [
    HEURISTICS, URLS, URL_LISTS, URL_FEEDS, BAYES, ML, CAMPAIGN, REPUTATION, RSPAMD, LLM,
];

pub const HEURISTICS: &str = "heuristics";
pub const URLS: &str = "urls";
/// The DNS lists of link domains (`urls.dnsbl`): the only part of the URL
/// checks that waits on the network, so it is an analyzer of its own.
pub const URL_LISTS: &str = "url-lists";
/// The downloaded lists of dangerous hosts (`urls.feeds`, crate::url_feeds).
pub const URL_FEEDS: &str = "url-feeds";
pub const BAYES: &str = "bayes";
pub const ML: &str = "ml";
pub const CAMPAIGN: &str = "campaign";
pub const REPUTATION: &str = "reputation";
pub const RSPAMD: &str = "rspamd";
/// The local phishing and scam model (docs/classify.md).
pub const LLM: &str = "llm";

/// The rule id of the engine's own note that it analyzed only the start of
/// a message. It scores nothing.
pub const TRUNCATED: &str = "TRUNCATED";

const fn rule(
    id: &'static str,
    analyzer: &'static str,
    category: Category,
    weight: f64,
    group: Option<&'static str>,
    description: &'static str,
) -> RuleDef {
    RuleDef {
        id,
        analyzer,
        category,
        weight,
        group,
        description,
    }
}

use Category as C;

pub static RULES: &[RuleDef] = &[
    // --- heuristics: structure ------------------------------------------
    rule(
        TRUNCATED,
        HEURISTICS,
        C::Structure,
        0.0,
        None,
        "only the start of the message was analyzed, it is larger than the limit",
    ),
    rule(
        "HTML_ONLY",
        HEURISTICS,
        C::Structure,
        0.5,
        None,
        "the message has HTML but no plain text alternative",
    ),
    rule(
        "IMAGE_ONLY",
        HEURISTICS,
        C::Structure,
        1.5,
        Some("image"),
        "the message is images with almost no text",
    ),
    rule(
        "HTML_IMAGE_RATIO",
        HEURISTICS,
        C::Structure,
        1.0,
        Some("image"),
        "the HTML is mostly images and little text",
    ),
    rule(
        "HTML_HIDDEN_TEXT",
        HEURISTICS,
        C::Structure,
        1.5,
        Some("html-hidden"),
        "the HTML has text that is not displayed",
    ),
    rule(
        "HTML_TINY_FONT",
        HEURISTICS,
        C::Structure,
        1.0,
        Some("html-hidden"),
        "the HTML has text in a zero or tiny font size",
    ),
    rule(
        "HTML_COLOR_MATCH",
        HEURISTICS,
        C::Structure,
        1.5,
        Some("html-hidden"),
        "the HTML has text in the same color as its background",
    ),
    rule(
        "HTML_OBFUSCATED",
        HEURISTICS,
        C::Structure,
        1.0,
        None,
        "the HTML splits or encodes words to hide them from filters",
    ),
    rule(
        "HTML_FORM",
        HEURISTICS,
        C::Phishing,
        1.5,
        Some("form"),
        "the message contains a form that submits data",
    ),
    rule(
        "HTML_PASSWORD_FIELD",
        HEURISTICS,
        C::Phishing,
        3.0,
        Some("form"),
        "the message contains a password field",
    ),
    rule(
        "MIME_MALFORMED",
        HEURISTICS,
        C::Structure,
        1.0,
        None,
        "the MIME structure is broken",
    ),
    rule(
        "MIME_TOO_DEEP",
        HEURISTICS,
        C::Structure,
        1.0,
        None,
        "the MIME structure is nested deeper or has more parts than the limit",
    ),
    rule(
        "MIME_MISSING_TEXT",
        HEURISTICS,
        C::Structure,
        0.5,
        None,
        "a multipart/alternative part has an empty text alternative",
    ),
    // --- heuristics: content ----------------------------------------------
    rule(
        "UNICODE_ZERO_WIDTH",
        HEURISTICS,
        C::Content,
        1.0,
        None,
        "zero-width characters are hidden inside words",
    ),
    rule(
        "UNICODE_MIXED_SCRIPT",
        HEURISTICS,
        C::Content,
        1.0,
        None,
        "words mix letters of different scripts that look alike",
    ),
    rule(
        "UNICODE_BIDI",
        HEURISTICS,
        C::Content,
        1.5,
        None,
        "the text uses bidirectional overrides",
    ),
    rule(
        "SUBJECT_CAPS",
        HEURISTICS,
        C::Content,
        0.5,
        Some("caps"),
        "the subject is mostly capital letters",
    ),
    rule(
        "SUBJECT_PUNCT",
        HEURISTICS,
        C::Content,
        0.5,
        None,
        "the subject has runs of exclamation or question marks",
    ),
    rule(
        "BODY_CAPS",
        HEURISTICS,
        C::Content,
        0.5,
        Some("caps"),
        "the text is mostly capital letters",
    ),
    rule(
        "BODY_PUNCT",
        HEURISTICS,
        C::Content,
        0.3,
        None,
        "the text has many runs of exclamation or question marks",
    ),
    rule(
        "OBFUSCATED_WORDS",
        HEURISTICS,
        C::Content,
        1.0,
        None,
        "spam words are spelled with symbols, digits or spaces to hide them",
    ),
    rule(
        "FINANCIAL_OFFER",
        HEURISTICS,
        C::Content,
        1.0,
        None,
        "the text offers money, prizes, loans or investments",
    ),
    rule(
        "CREDENTIAL_REQUEST",
        HEURISTICS,
        C::Phishing,
        1.5,
        None,
        "the text asks to confirm a password, account or payment details",
    ),
    rule(
        "URGENCY",
        HEURISTICS,
        C::Content,
        0.8,
        None,
        "the text presses for immediate action",
    ),
    rule(
        "ACCOUNT_THREAT",
        HEURISTICS,
        C::Phishing,
        1.2,
        None,
        "the text threatens to suspend or close an account",
    ),
    // --- heuristics: headers ----------------------------------------------
    rule(
        "REPLYTO_MISMATCH",
        HEURISTICS,
        C::Phishing,
        1.0,
        None,
        "replies go to a different domain than the author's, at a free mail provider or a new domain",
    ),
    rule(
        "DISPLAY_NAME_SPOOF",
        HEURISTICS,
        C::Phishing,
        2.5,
        Some("impersonation"),
        "the display name is an address different from the sender's",
    ),
    rule(
        "DISPLAY_NAME_BRAND",
        HEURISTICS,
        C::Phishing,
        2.0,
        Some("impersonation"),
        "the display name names a protected brand the sender does not belong to",
    ),
    // --- heuristics: attachments ------------------------------------------
    rule(
        "ATTACH_EXECUTABLE",
        HEURISTICS,
        C::Attachment,
        4.0,
        Some("attach-exec"),
        "an attachment is a program or script",
    ),
    rule(
        "ATTACH_DOUBLE_EXT",
        HEURISTICS,
        C::Attachment,
        3.0,
        Some("attach-exec"),
        "an attachment name hides its real extension behind another one",
    ),
    rule(
        "ATTACH_ARCHIVE_EXEC",
        HEURISTICS,
        C::Attachment,
        3.0,
        Some("attach-exec"),
        "an archive contains a program or script",
    ),
    rule(
        "ATTACH_TYPE_MISMATCH",
        HEURISTICS,
        C::Attachment,
        1.5,
        None,
        "an attachment's content does not match its name or declared type",
    ),
    rule(
        "ATTACH_HTML",
        HEURISTICS,
        C::Attachment,
        1.5,
        None,
        "an attachment is an HTML page",
    ),
    rule(
        "ATTACH_MACRO",
        HEURISTICS,
        C::Attachment,
        2.0,
        None,
        "an attachment is an office document with macros",
    ),
    // --- urls ---------------------------------------------------------------
    rule(
        "URL_HREF_MISMATCH",
        URLS,
        C::Phishing,
        2.0,
        None,
        "a link shows one domain and goes to another",
    ),
    rule(
        "URL_IP",
        URLS,
        C::Url,
        1.5,
        None,
        "a link goes to a bare IP address",
    ),
    rule(
        "URL_ENCODED_HOST",
        URLS,
        C::Url,
        1.0,
        None,
        "a link's host is percent-encoded, decimal or otherwise disguised",
    ),
    rule(
        "URL_CREDENTIALS",
        URLS,
        C::Url,
        2.0,
        None,
        "a link carries a user name or password before the host",
    ),
    rule(
        "URL_DEEP_SUBDOMAIN",
        URLS,
        C::Url,
        0.5,
        None,
        "a link's host has many subdomain levels",
    ),
    rule(
        "URL_PUNYCODE",
        URLS,
        C::Url,
        1.0,
        Some("lookalike"),
        "a link goes to an internationalized domain",
    ),
    rule(
        "URL_LOOKALIKE",
        URLS,
        C::Phishing,
        3.0,
        Some("lookalike"),
        "a link goes to a domain that imitates a protected one",
    ),
    rule(
        "URL_BRAND_SPOOF",
        URLS,
        C::Phishing,
        3.0,
        Some("lookalike"),
        "a link puts a protected brand in a domain that does not belong to it",
    ),
    rule(
        "URL_SHORTENER",
        URLS,
        C::Url,
        0.5,
        None,
        "a link goes through a URL shortener",
    ),
    rule(
        "URL_REDIRECT_PARAM",
        URLS,
        C::Url,
        0.5,
        None,
        "a link carries another URL as a redirect parameter",
    ),
    rule(
        "URL_LOGIN_PAGE",
        URLS,
        C::Phishing,
        1.0,
        None,
        "a link goes to a sign-in page outside the sender's domain",
    ),
    rule(
        "URL_SENDER_MISMATCH",
        URLS,
        C::Url,
        0.3,
        None,
        "no link goes to the sender's own domain",
    ),
    rule(
        "URL_BLOCKLISTED",
        URLS,
        C::Url,
        4.5,
        Some("url-list"),
        "a link goes to a domain on the local blocklist",
    ),
    rule(
        "URL_DNSBL",
        URL_LISTS,
        C::Url,
        4.0,
        Some("url-list"),
        "a link goes to a domain or address on a URL blocklist",
    ),
    rule(
        "URL_FEED_JUNK",
        URL_FEEDS,
        C::Url,
        4.5,
        Some("url-list"),
        "a link goes to a host on a downloaded list of dangerous sites; Junk at least",
    ),
    rule(
        "URL_FEED",
        URL_FEEDS,
        C::Url,
        4.0,
        Some("url-list"),
        "a link goes to a host on a downloaded list of suspicious sites",
    ),
    rule(
        "URL_ALLOWLISTED",
        URLS,
        C::Url,
        -0.5,
        None,
        "every link goes to a domain on the local allowlist",
    ),
    // --- bayes --------------------------------------------------------------
    rule(
        "BAYES_SPAM",
        BAYES,
        C::Bayes,
        4.0,
        Some("statistical-spam"),
        "the Bayesian classifier finds the message spam-like",
    ),
    rule(
        "BAYES_HAM",
        BAYES,
        C::Bayes,
        -2.0,
        Some("statistical-ham"),
        "the Bayesian classifier finds the message ham-like",
    ),
    // --- ml -----------------------------------------------------------------
    rule(
        "ML_SPAM",
        ML,
        C::Ml,
        3.0,
        Some("statistical-spam"),
        "the statistical model finds the message spam-like",
    ),
    rule(
        "ML_HAM",
        ML,
        C::Ml,
        -1.5,
        Some("statistical-ham"),
        "the statistical model finds the message ham-like",
    ),
    // --- campaign -------------------------------------------------------------
    rule(
        "CAMPAIGN_SPAM",
        CAMPAIGN,
        C::Campaign,
        3.0,
        None,
        "users reported near-identical messages as spam",
    ),
    rule(
        "CAMPAIGN_HAM",
        CAMPAIGN,
        C::Campaign,
        -1.0,
        None,
        "users marked near-identical messages as not spam",
    ),
    rule(
        "CAMPAIGN_BURST",
        CAMPAIGN,
        C::Campaign,
        0.5,
        None,
        "near-identical unauthenticated messages arrive from many senders",
    ),
    // --- reputation -------------------------------------------------------------
    rule(
        "REP_GOOD",
        REPUTATION,
        C::Reputation,
        -2.0,
        Some("known-sender"),
        "the authenticated sender has a good history here",
    ),
    rule(
        "REP_BAD",
        REPUTATION,
        C::Reputation,
        3.0,
        Some("bad-sender"),
        "the authenticated sender has a history of spam reports",
    ),
    rule(
        "REP_IP_BAD",
        REPUTATION,
        C::Reputation,
        2.0,
        Some("bad-sender"),
        "the sending address has a history of spam reports",
    ),
    rule(
        "KNOWN_CONTACT",
        REPUTATION,
        C::Reputation,
        -1.5,
        Some("known-sender"),
        "the authenticated sender is in the recipient's contacts",
    ),
    rule(
        "CORRESPONDENT",
        REPUTATION,
        C::Reputation,
        -2.0,
        Some("known-sender"),
        "the recipient has written to the authenticated sender",
    ),
    rule(
        "FIRST_TIME_SENDER",
        REPUTATION,
        C::Reputation,
        0.3,
        None,
        "this server has never seen the sender before",
    ),
    rule(
        "REP_SPIKE",
        REPUTATION,
        C::Reputation,
        1.0,
        None,
        "the sender suddenly sends far more than usual",
    ),
    // --- rspamd -------------------------------------------------------------
    rule(
        "RSPAMD_SCORE",
        RSPAMD,
        C::Rspamd,
        1.0,
        None,
        "Rspamd's score for the message",
    ),
    // --- llm (docs/classify.md) ----------------------------------------
    // In the statistical group: a third classifier reading the same words
    // as Bayes and the logistic model must not add to them, only stand in
    // while they are cold (and its false alarms on genuine notifications
    // stay bounded by theirs).
    rule(
        "LLM_PHISHING",
        LLM,
        C::Phishing,
        2.0,
        Some("statistical-spam"),
        "the local phishing model rates the message fraud (phishing or scam)",
    ),
    rule(
        "LLM_SPAM",
        LLM,
        C::Content,
        1.5,
        Some("statistical-spam"),
        "the local phishing model rates the message unwanted advertising",
    ),
];

/// The rule with this id.
pub fn rule_def(id: &str) -> Option<&'static RuleDef> {
    RULES.iter().find(|rule| rule.id == id)
}

/// Whether `id` is a symbol Rspamd reported in hybrid mode
/// (`RSPAMD:<SYMBOL>`), which is not in the catalog.
pub fn is_rspamd_symbol(id: &str) -> bool {
    id.starts_with("RSPAMD:")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_are_unique_upper_case_and_belong_to_an_analyzer() {
        let mut seen = HashSet::new();
        for rule in RULES {
            assert!(seen.insert(rule.id), "duplicate rule {}", rule.id);
            assert!(
                rule.id
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
                "{}",
                rule.id
            );
            assert!(ANALYZERS.contains(&rule.analyzer), "{}", rule.id);
            assert!(!rule.description.is_empty());
            assert!(rule.weight.abs() <= 10.0);
        }
    }

    #[test]
    fn no_single_content_rule_reaches_the_junk_threshold() {
        for rule in RULES {
            assert!(rule.weight < 5.0, "{} weighs {}", rule.id, rule.weight);
        }
    }

    #[test]
    fn groups_stay_within_one_sign() {
        let mut signs = std::collections::HashMap::new();
        for rule in RULES.iter().filter(|r| r.weight != 0.0) {
            if let Some(group) = rule.group {
                let sign = rule.weight > 0.0;
                assert_eq!(*signs.entry(group).or_insert(sign), sign, "{}", rule.id);
            }
        }
    }

    #[test]
    fn categories_round_trip() {
        for category in Category::ALL {
            assert_eq!(Category::parse(category.as_str()), Some(category));
            let (positive, negative) = category.default_caps();
            assert!(positive >= 0.0 && negative <= 0.0);
        }
    }
}
