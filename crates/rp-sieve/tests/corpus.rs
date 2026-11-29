//! Scripts in the styles of the clients of docs/sieve.md 1 and the
//! webmail's generated scripts (section 5.7, `tests/webmail`), a
//! mutation test, and the step benchmark of risk 9.

mod common;

use std::path::Path;

use common::*;
use rp_sieve::*;

fn scripts(dir: &str) -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(dir);
    let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "sieve"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn client_corpus_compiles() {
    let corpus = scripts("corpus");
    assert!(corpus.len() >= 4);
    for (name, text) in &corpus {
        if let Err(e) = compile(text, Extensions::ALL, &CompileLimits::DEFAULT) {
            panic!("{name}: {e:?}");
        }
    }
}

#[test]
fn client_corpus_runs() {
    let get = |name: &str| {
        scripts("corpus")
            .into_iter()
            .find(|(n, _)| n == name)
            .unwrap()
            .1
    };
    let thunderbird = get("thunderbird-addon.sieve");
    let mut r = Run::new(
        "From: Ana <ana@example.net>\r\nDate: Sat, 28 Nov 2026 10:00:00 +0000\r\n\r\nhi\r\n",
    );
    assert_eq!(
        r.run(&thunderbird).actions,
        vec![Action::FileInto {
            mailbox: "Work/Clients".into(),
            mailbox_id: None,
            special_use: None,
            create: true,
            copy: false,
            flags: vec![]
        }]
    );
    r.message = TestMessage::parse("Subject: no headers\r\n\r\n");
    assert!(matches!(
        &r.run(&thunderbird).actions[..],
        [Action::Reject {
            extended: false,
            ..
        }]
    ));

    let plus = get("sieve-connect-user.sieve");
    r.to = "me+Travel@example.org".into();
    r.message = TestMessage::parse(MESSAGE_A);
    let o = r.run(&plus);
    assert!(
        matches!(&o.actions[..], [Action::FileInto { mailbox, create: true, .. }] if mailbox == "Plus/travel")
    );
    r.to = "me@example.org".into();
    r.message = TestMessage::parse("List-Id: Dev list <dev.example.org>\r\n\r\n");
    assert_eq!(
        r.run(&plus).actions,
        vec![fileinto("Lists/dev.example.org")]
    );
}

#[test]
fn webmail_fixtures_compile_and_are_generated() {
    // `webmail` holds hand-written scripts in the generator's shape;
    // `webmail-generated` is the webmail generator's own output, copied byte
    // for byte from the web repository's rule fixtures.
    let fixtures: Vec<_> = scripts("webmail")
        .into_iter()
        .chain(scripts("webmail-generated"))
        .collect();
    assert!(fixtures.len() >= 17 + 41);
    for (name, text) in &fixtures {
        assert!(marker::is_generated(text), "{name}: marker");
        let checked = match compile(text, Extensions::ALL, &CompileLimits::DEFAULT) {
            Ok(c) => c,
            Err(e) => panic!("{name}: {e:?}"),
        };
        assert!(
            checked.warnings.is_empty(),
            "{name}: {:?}",
            checked.warnings
        );
        // The require line names exactly what is used.
        let required = checked.script.required();
        for cap in required.names() {
            assert!(text.contains(&format!("\"{cap}\"")), "{name}: {cap}");
        }
        // Changing the code part breaks the marker.
        let edited = text.replacen("\r\n\r\n", "\r\n\r\n# edited\r\n", 1);
        assert!(!marker::is_generated(&edited), "{name}");
        // Every generated script is also fine for a run on stored mail
        // when it has no forward.
        if !text.contains("redirect") {
            assert!(
                compile_run(text, Extensions::ALL, &CompileLimits::DEFAULT).is_ok(),
                "{name}"
            );
        }
    }
}

#[test]
fn webmail_rules_behave_as_described() {
    let get = |name: &str| {
        scripts("webmail")
            .into_iter()
            .find(|(n, _)| n == name)
            .unwrap()
            .1
    };
    let mut r =
        Run::new("List-Id: News <news.example.org>\r\nFrom: news@example.org\r\n\r\nhi\r\n");
    let filed = Action::FileInto {
        mailbox: "Newsletters".into(),
        mailbox_id: Some("M12".into()),
        special_use: None,
        create: false,
        copy: false,
        flags: flags(&["\\Seen"]),
    };
    assert_eq!(
        summary(&r.run(&get("list-id.sieve"))),
        ok(vec![filed], false)
    );
    let o = r.run(&get("spam.sieve"));
    assert_eq!(o.actions, vec![]);
    assert_eq!(o.implicit_keep, Some(flags(&["ham"])));
    r.spam = Some(Spam {
        value: 8,
        text: "score=9.0 required=5.0".into(),
    });
    assert_eq!(
        summary(&r.run(&get("spam.sieve"))),
        ok(vec![Action::Discard], false)
    );
    let o = r.run(&get("forward.sieve"));
    assert_eq!(o.actions, vec![]);
    r.message = TestMessage::parse("From: Carl <carl@example.org>\r\n\r\n");
    assert_eq!(
        summary(&r.run(&get("forward.sieve"))),
        ok(vec![redirect("carl@elsewhere.example")], false)
    );
    r.message = TestMessage::parse("Subject: x\r\n\r\n");
    let o = r.run(&get("header-not-exists.sieve"));
    assert!(
        matches!(&o.actions[..], [Action::FileInto { special_use: Some(su), .. }] if su == "\\Trash")
    );
    assert_eq!(summary(&r.run(&get("empty.sieve"))), ok(vec![], true));
}

const JUNK: [&str; 16] = [
    ";",
    "{",
    "}",
    "(",
    ")",
    "[",
    "]",
    ",",
    "\"",
    "\\",
    ":",
    "text:\r\n",
    "\r\n.\r\n",
    "${",
    "/*",
    "#",
];

/// No input panics or runs away: random edits of the corpus either fail
/// to compile or run within the budget (as rp-ical's mutation test).
#[test]
fn compile_and_run_survive_mutations() {
    let mut corpus: Vec<String> = scripts("corpus")
        .into_iter()
        .chain(scripts("webmail"))
        .map(|(_, t)| t)
        .collect();
    corpus.push(
        std::fs::read_to_string(file!())
            .unwrap_or_default()
            .chars()
            .take(2000)
            .collect(),
    );
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n.max(1) as u64) as usize
    };
    let mut r = Run::new(MESSAGE_A);
    r.message.parts = vec![("text/plain".into(), "body text".into())];
    r.max_steps = 5_000;
    let (mut compiled, mut failed) = (0, 0);
    for round in 0..3000 {
        let mut text = corpus[round % corpus.len()].clone();
        for _ in 0..1 + next(5) {
            let mut at = next(text.len() + 1);
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            match next(3) {
                0 => text.insert_str(at, JUNK[next(JUNK.len())]),
                1 => {
                    let mut end = (at + next(20)).min(text.len());
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.replace_range(at..end, "");
                }
                _ => {
                    let mut end = (at + 1 + next(10)).min(text.len());
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    let piece = text[at..end].to_owned();
                    text.insert_str(at, &piece);
                }
            }
        }
        match compile(&text, Extensions::ALL, &CompileLimits::DEFAULT) {
            Ok(c) => {
                compiled += 1;
                let o = r.run_compiled(&c.script);
                assert!(o.steps <= r.max_steps);
                if o.error.is_some() {
                    assert!(o.actions.is_empty());
                }
            }
            Err(e) => {
                failed += 1;
                assert!(!e.is_empty() && e.len() <= 10);
                assert!(
                    e.windows(2)
                        .all(|w| (w[0].line, w[0].column) <= (w[1].line, w[1].column))
                );
                assert!(
                    e.iter()
                        .all(|d| d.line >= 1 && d.column >= 1 && !d.is_warning())
                );
            }
        }
    }
    assert!(
        compiled > 100 && failed > 100,
        "{compiled} compiled, {failed} failed"
    );
}

/// Risk 9 of docs/sieve.md: a 200-rule generated script with body tests
/// against a 1 MiB message stays far below the step budget. Run with
/// `--release --ignored --nocapture` for the timing.
#[test]
fn two_hundred_rules_fit_the_budget() {
    let mut script =
        String::from("require [\"body\", \"fileinto\", \"imap4flags\", \"mailboxid\"];\r\n");
    for i in 0..200 {
        script.push_str(&format!(
            "# Rule {i}: r{i}\r\nif allof (address :all :contains \"from\" \"sender{i}@\", header :contains \"subject\" \"topic {i}\", not anyof (body :text :contains \"word{i}\")) {{\r\n    addflag \"\\\\Seen\";\r\n    fileinto :mailboxid \"M{i}\" \"Folder {i}\";\r\n    stop;\r\n}}\r\n"
        ));
        // Half the rules test the body first.
        if i % 2 == 0 {
            script.push_str(&format!(
                "if body :text :contains \"needle{i}\" {{ addflag \"k{i}\"; }}\r\n"
            ));
        }
    }
    let body = "lorem ipsum dolor sit amet ".repeat((1 << 20) / 27);
    let mut r = Run::new(&format!(
        "From: x@example.org\r\nSubject: topic\r\n\r\n{body}"
    ));
    let compiled = r.compile(&script);
    let started = std::time::Instant::now();
    let o = r.run_compiled(&compiled);
    let elapsed = started.elapsed();
    assert!(o.error.is_none(), "{:?}", o.error);
    assert!(o.steps < DEFAULT_MAX_STEPS / 5, "{} steps", o.steps);
    eprintln!(
        "200 rules, 1 MiB body: {} steps in {elapsed:?} (two runs)",
        o.steps
    );
    r.max_steps = o.steps;
    assert!(r.run_compiled(&compiled).error.is_none());
}
