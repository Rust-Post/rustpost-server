#![no_main]

use libfuzzer_sys::fuzz_target;
use rp_sieve::*;

/// A fixed message: a few header fields and a body.
struct Fixed;

impl Message for Fixed {
    fn header(&self, name: &str) -> Vec<String> {
        match name.to_ascii_lowercase().as_str() {
            "from" => vec!["Ana <ana@example.org>".into()],
            "to" => vec!["me@example.org, team: a@x.example, b@y.example;".into()],
            "subject" => vec!["[list] hello *world*".into()],
            "date" => vec!["Sat, 28 Nov 2026 10:00:00 +0100".into()],
            "received" => vec!["from a by b; Sat, 28 Nov 2026 09:00:00 +0000".into(); 3],
            _ => Vec::new(),
        }
    }
    fn addresses(&self, name: &str) -> Vec<Address> {
        self.header(name).iter().flat_map(|v| parse_addresses(v)).collect()
    }
    fn size(&self) -> u64 {
        4096
    }
    fn body(&self, _: BodyTransform, _: &[String], _: usize) -> Vec<String> {
        vec!["Hello there, this is the body.\r\n".repeat(20)]
    }
    fn has_attachment(&self) -> bool {
        true
    }
}

struct Boxes;

impl Mailboxes for Boxes {
    fn exists(&self, path: &str) -> bool {
        path.eq_ignore_ascii_case("inbox") || path == "Work"
    }
    fn id_exists(&self, id: &str) -> bool {
        id == "M1"
    }
    fn special_use_exists(&self, _: Option<&str>, attributes: &[String]) -> bool {
        attributes.iter().all(|a| a == "\\Junk")
    }
}

// No input may panic; whatever compiles runs within its step budget, and
// runs are deterministic.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = marker::is_generated(text);
    let _ = compile_run(text, Extensions::ALL, &CompileLimits::DEFAULT);
    let Ok(checked) = compile(text, Extensions::ALL, &CompileLimits::DEFAULT) else {
        return;
    };
    let _ = checked.script.mailbox_warnings(&Boxes);
    let ctx = Context {
        message: &Fixed,
        mailboxes: &Boxes,
        envelope: Some(Envelope { from: "ana@example.org", to: "me+tag@example.org" }),
        spam: Some(Spam { value: 3, text: "score=2.0 required=5.0".into() }),
        now: jiff::Timestamp::from_second(1_795_856_400).unwrap(),
        zone: jiff::tz::TimeZone::UTC,
        max_steps: 10_000,
        max_actions: 64,
    };
    let outcome = run(&checked.script, &ctx);
    assert!(outcome.steps <= 10_000);
    assert_eq!(run(&checked.script, &ctx), outcome);
});
