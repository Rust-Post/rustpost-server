//! Runs the heuristics and URL analyzers over the fixture messages
//! (tests/fixtures/README.md) with the default settings: legitimate mail
//! stays well below the Junk threshold and fires no phishing rule, and each
//! spam or phishing sample fires the rules it was written to show.

use rp_spam::catalog::{self, Category};
use rp_spam::engine::{Envelope, Purpose, Recipient, Report, Status};
use rp_spam::score::{self, Side};
use rp_spam::{Input, MessageView, Output, Settings, SpamAnalyzer, heuristics, urls};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const LOCAL: &str = "rustpost.test";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// The From domain when the fixture's Authentication-Results says DMARC
/// passed for it, as the SMTP server would have found.
fn authenticated(view: &MessageView) -> Option<String> {
    let results = view.field("authentication-results")?;
    let at = results.find("dmarc=pass header.from=")?;
    let domain = results[at + "dmarc=pass header.from=".len()..]
        .split(|c: char| c.is_whitespace() || c == ';')
        .next()?;
    Some(domain.to_ascii_lowercase())
}

fn input(path: &Path) -> Input {
    let text = std::fs::read_to_string(path).unwrap();
    let raw = text
        .replace("\r\n", "\n")
        .replace('\n', "\r\n")
        .into_bytes();
    let settings = Settings::default();
    let view = MessageView::parse(&raw, &settings.limits);
    Input {
        authenticated_domain: authenticated(&view),
        view: Arc::new(view),
        raw: Arc::new(raw),
        envelope: Envelope {
            recipients: vec![Recipient {
                address: format!("ana@{LOCAL}"),
                domain: LOCAL.into(),
                ..Recipient::default()
            }],
            ..Envelope::default()
        },
        auth: rp_antispam::AuthResults::temp_error(),
        settings: Arc::new(settings),
        revision: 1,
        local_domains: Arc::new(vec![LOCAL.into()]),
        purpose: Purpose::Test,
    }
}

/// Polls a CPU analyzer's future, which must be ready at once.
fn now(analyzer: &dyn SpamAnalyzer, input: &Input) -> Output {
    let waker = std::task::Waker::noop();
    let mut context = std::task::Context::from_waker(waker);
    let mut future = analyzer.analyze(input);
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(Ok(output)) => output,
        other => panic!(
            "{} did not answer at once: {:?}",
            analyzer.name(),
            other.is_ready()
        ),
    }
}

struct Result {
    name: String,
    rules: Vec<String>,
    score: f64,
}

fn analyze(path: &Path) -> Result {
    let input = input(path);
    let reports: Vec<Report> = [heuristics(), urls()]
        .iter()
        .map(|analyzer| Report {
            analyzer: analyzer.name(),
            status: Status::Ok,
            duration_ms: 0.0,
            output: now(analyzer.as_ref(), &input),
        })
        .collect();
    for report in &reports {
        for hit in &report.output.hits {
            for evidence in &hit.evidence {
                assert!(
                    evidence.len() <= 200 && !evidence.contains("?"),
                    "{}: evidence {evidence:?} of {}",
                    path.display(),
                    hit.rule
                );
            }
        }
    }
    let score = score::content(&input.settings, &reports, 0, Side::Native);
    let mut rules: Vec<String> = reports
        .iter()
        .flat_map(|r| r.output.hits.iter().map(|h| h.rule.to_string()))
        .collect();
    rules.sort();
    Result {
        name: path.file_name().unwrap().to_string_lossy().into_owned(),
        rules,
        score: score.score,
    }
}

fn all(class: &str) -> Vec<Result> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(fixtures().join(class))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "eml"))
        .collect();
    paths.sort();
    paths.iter().map(|p| analyze(p)).collect()
}

#[test]
fn legitimate_mail_stays_well_below_junk() {
    let results = all("legit");
    assert!(results.len() >= 12, "fixtures missing");
    let mut failures = Vec::new();
    for result in &results {
        eprintln!(
            "legit {:<28} {:>5.2} {:?}",
            result.name, result.score, result.rules
        );
        let phishing: Vec<&String> = result
            .rules
            .iter()
            .filter(|r| catalog::rule_def(r).is_some_and(|d| d.category == Category::Phishing))
            .collect();
        if result.score >= 2.0 || !phishing.is_empty() {
            failures.push(format!(
                "{}: score {:.2}, rules {:?}",
                result.name, result.score, result.rules
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn spam_and_phishing_fire_the_rules_they_show() {
    let expected: &[(&str, &[&str])] = &[
        (
            "attachment-double-ext.eml",
            &[
                "ATTACH_EXECUTABLE",
                "ATTACH_DOUBLE_EXT",
                "ATTACH_ARCHIVE_EXEC",
                "ATTACH_TYPE_MISMATCH",
            ],
        ),
        (
            "bec-ceo-fraud.eml",
            &["DISPLAY_NAME_SPOOF", "REPLYTO_MISMATCH", "URGENCY"],
        ),
        ("image-only.eml", &["IMAGE_ONLY", "HTML_ONLY"]),
        ("malformed-mime.eml", &["MIME_MALFORMED"]),
        (
            "phishing-es-banco.eml",
            &[
                "DISPLAY_NAME_BRAND",
                "URL_BRAND_SPOOF",
                "URL_LOGIN_PAGE",
                "ACCOUNT_THREAT",
                "CREDENTIAL_REQUEST",
                "URGENCY",
            ],
        ),
        (
            "phishing-login-form.eml",
            &[
                "HTML_FORM",
                "HTML_PASSWORD_FIELD",
                "URL_IP",
                "DISPLAY_NAME_BRAND",
                "CREDENTIAL_REQUEST",
                "ACCOUNT_THREAT",
                "URGENCY",
            ],
        ),
        (
            "phishing-paypal-lookalike.eml",
            &[
                "URL_HREF_MISMATCH",
                "URL_LOOKALIKE",
                "URL_BRAND_SPOOF",
                "URL_LOGIN_PAGE",
                "DISPLAY_NAME_BRAND",
                "ACCOUNT_THREAT",
                "CREDENTIAL_REQUEST",
                "URGENCY",
            ],
        ),
        (
            "qr-image-only.eml",
            &["IMAGE_ONLY", "HTML_ONLY", "DISPLAY_NAME_BRAND"],
        ),
        (
            "spam-es-prestamo.eml",
            &[
                "FINANCIAL_OFFER",
                "SUBJECT_CAPS",
                "SUBJECT_PUNCT",
                "URGENCY",
            ],
        ),
        (
            "spam-pills-hidden-text.eml",
            &[
                "HTML_HIDDEN_TEXT",
                "HTML_TINY_FONT",
                "OBFUSCATED_WORDS",
                "URL_SHORTENER",
                "HTML_ONLY",
            ],
        ),
        (
            "unicode-homoglyph.eml",
            &[
                "UNICODE_MIXED_SCRIPT",
                "UNICODE_ZERO_WIDTH",
                "DISPLAY_NAME_BRAND",
                "URL_PUNYCODE",
                "URL_LOOKALIKE",
                "CREDENTIAL_REQUEST",
            ],
        ),
    ];
    let results = all("spam");
    assert_eq!(
        results.len(),
        expected.len(),
        "every spam fixture has expectations"
    );
    let mut failures = Vec::new();
    for result in &results {
        eprintln!(
            "spam  {:<30} {:>5.2} {:?}",
            result.name, result.score, result.rules
        );
        let (_, wanted) = expected
            .iter()
            .find(|(name, _)| *name == result.name)
            .unwrap_or_else(|| panic!("no expectations for {}", result.name));
        let missing: Vec<&&str> = wanted
            .iter()
            .filter(|rule| !result.rules.iter().any(|r| r == **rule))
            .collect();
        if !missing.is_empty() {
            failures.push(format!(
                "{}: missing {missing:?}, fired {:?}",
                result.name, result.rules
            ));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn phishing_samples_reach_junk_on_content_alone() {
    for result in all("spam")
        .iter()
        .filter(|r| r.name.starts_with("phishing-"))
    {
        assert!(result.score >= 5.0, "{}: {:.2}", result.name, result.score);
    }
}
