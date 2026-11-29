//! RFC 5230 (vacation) and its interaction rules.

mod common;

use common::*;
use rp_sieve::*;

fn vacation(o: &Outcome) -> VacationAction {
    assert!(o.error.is_none(), "{:?}", o.error);
    o.actions
        .iter()
        .find_map(|a| match a {
            Action::Vacation(v) => Some(v.clone()),
            _ => None,
        })
        .expect("a vacation action")
}

#[test]
fn s4_2_responses_are_tracked_per_reason() {
    let script = "require \"vacation\";\r\nif header :contains \"subject\" \"cyrus\" {\r\n    vacation \"I'm out -- send mail to cyrus-bugs\";\r\n} else {\r\n    vacation \"I'm out -- call me at +1 304 555 0123\";\r\n}";
    let a = vacation(&run_on("Subject: Cyrus bug\r\n\r\n", script));
    let b = vacation(&run_on("Subject: come over for dinner\r\n\r\n", script));
    assert_eq!(a.reason, "I'm out -- send mail to cyrus-bugs");
    assert_eq!(b.reason, "I'm out -- call me at +1 304 555 0123");
    assert_ne!(a.identity, b.identity, "separate responses are REQUIRED");
    // The same response twice has the same identity.
    assert_eq!(
        vacation(&run_on("Subject: cyrus again\r\n\r\n", script)).identity,
        a.identity
    );
}

#[test]
fn s4_2_handles() {
    let script = "require \"vacation\";\r\nif header :contains \"subject\" \"lunch\" {\r\n    vacation :handle \"ran-away\" \"I'm out and can't meet for lunch\";\r\n} else {\r\n    vacation :handle \"ran-away\" \"I'm out\";\r\n}";
    let a = vacation(&run_on("Subject: lunch?\r\n\r\n", script));
    let b = vacation(&run_on("Subject: dinner?\r\n\r\n", script));
    assert_eq!(a.identity, b.identity);
    assert_ne!(a.reason, b.reason);
}

#[test]
fn identity_keeps_parameters_apart() {
    // The same text in different parameters must not give the same
    // identity (RFC 5230 §4.2 implementation note).
    let id = |args: &str| {
        vacation(&run_on(
            MESSAGE_A,
            &format!("require \"vacation\"; vacation {args};"),
        ))
        .identity
    };
    let base = id("\"x\"");
    assert_ne!(id(":subject \"x\" \"\""), id("\"x\""));
    assert_ne!(id(":subject \"a\" \"b\""), id(":subject \"ab\" \"\""));
    assert_ne!(id(":mime \"x\""), base);
    assert_ne!(id(":from \"a@example.org\" \"x\""), base);
    assert_ne!(id(":handle \"x\" \"x\""), base);
    // :days and :addresses do not change the response.
    assert_eq!(id(":days 3 :addresses [\"a@example.org\"] \"x\""), base);
}

#[test]
fn s4_1_days() {
    let days = |args: &str| {
        vacation(&run_on(
            MESSAGE_A,
            &format!("require \"vacation\"; vacation {args} \"x\";"),
        ))
        .interval_seconds
    };
    assert_eq!(days(""), 7 * 86_400);
    assert_eq!(days(":days 23"), 23 * 86_400);
    assert_eq!(days(":days 0"), 86_400);
    assert_eq!(days(":days 400"), 30 * 86_400);
    let w = warnings("require \"vacation\"; vacation :days 400 \"x\";");
    assert_eq!((w[0].code, w[0].column), (Code::VacationClamped, 30));
    assert!(warnings("require \"vacation\"; vacation :days 30 \"x\";").is_empty());
    assert_eq!(
        warnings("require \"vacation\"; vacation :days 0 \"x\";")[0].code,
        Code::VacationClamped
    );
}

#[test]
fn s4_3_subject_and_from() {
    let v = vacation(&run_on(
        MESSAGE_A,
        "require \"vacation\"; vacation :subject \"Away\" :from \"Road Runner <rr@acme.example.com>\" \"x\";",
    ));
    assert_eq!(v.subject.as_deref(), Some("Away"));
    assert_eq!(v.from.as_deref(), Some("rr@acme.example.com"));
    assert_eq!(
        first_error("require \"vacation\"; vacation :from \"nobody\" \"x\";").0,
        Code::BadArgument
    );
    assert_eq!(
        vacation(&run_on(MESSAGE_A, "require \"vacation\"; vacation \"x\";")).subject,
        None
    );
}

#[test]
fn s4_4_mime() {
    let script = "require \"vacation\";\r\nvacation :mime text:\r\nContent-Type: multipart/alternative; boundary=foo\r\n\r\n--foo\r\n\r\nI'm at the beach relaxing.  Mmmm, surf...\r\n\r\n--foo--\r\n.\r\n;";
    let v = vacation(&run_on(MESSAGE_A, script));
    assert!(v.mime);
    assert!(
        v.reason
            .starts_with("Content-Type: multipart/alternative; boundary=foo\r\n\r\n--foo\r\n")
    );
    assert!(v.reason.ends_with("--foo--\r\n"));
}

#[test]
fn s4_8_examples() {
    let script = "require \"vacation\";\r\nvacation :days 23 :addresses [\"tjs@example.edu\",\r\n                              \"ts4z@landru.example.edu\"]\r\n\"I'm away until October 19.\r\nIf it's an emergency, call 911, I guess.\" ;";
    let o = run_on(MESSAGE_A, script);
    let v = vacation(&o);
    assert_eq!(v.interval_seconds, 23 * 86_400);
    assert_eq!(
        v.addresses,
        vec![
            "tjs@example.edu".to_owned(),
            "ts4z@landru.example.edu".to_owned()
        ]
    );
    assert_eq!(
        v.reason,
        "I'm away until October 19.\r\nIf it's an emergency, call 911, I guess."
    );
    // Vacation does not cancel the implicit keep.
    assert_eq!(o.implicit_keep, Some(vec![]));

    let script = "require \"vacation\";\r\nif header :contains \"from\" \"boss@example.edu\" {\r\n    redirect \"pleeb@isp.example.org\";\r\n} else {\r\n    vacation \"Sorry, I'm away, I'll read your\r\nmessage when I get around to it.\";\r\n}";
    let o = run_on("From: boss@example.edu\r\n\r\n", script);
    assert_eq!(
        summary(&o),
        ok(vec![redirect("pleeb@isp.example.org")], false)
    );
    let o = run_on(MESSAGE_A, script);
    assert_eq!(o.actions.len(), 1);
    assert_eq!(o.implicit_keep, Some(vec![]));
}

#[test]
fn s4_7_interactions() {
    // Twice is an error; with discard, keep, fileinto or redirect it is not.
    let o = run_on(
        MESSAGE_A,
        "require \"vacation\"; vacation \"a\"; vacation \"b\";",
    );
    let e = o.error.expect("error");
    assert_eq!((e.code, e.column), (RuntimeCode::DuplicateVacation, 35));
    assert_eq!(o.actions, vec![]);
    let o = run_on(
        MESSAGE_A,
        "require [\"vacation\", \"fileinto\"]; vacation \"a\"; discard; keep; fileinto \"Work\"; redirect \"x@example.org\";",
    );
    assert!(o.error.is_none());
    assert_eq!(o.actions.len(), 5);
    // Only an executed vacation counts.
    let o = run_on(
        MESSAGE_A,
        "require \"vacation\"; if false { vacation \"a\"; } vacation \"b\";",
    );
    assert!(o.error.is_none());
}

#[test]
fn needs_require() {
    assert_eq!(first_error("vacation \"x\";"), (Code::MissingRequire, 1, 1));
    assert_eq!(
        first_error("require \"vacation\"; vacation :seconds 60 \"x\";").0,
        Code::MissingRequire
    );
    assert_eq!(
        first_error("require \"vacation\"; vacation :weeks 1 \"x\";").0,
        Code::UnknownTag
    );
    assert_eq!(
        first_error("require \"vacation\"; vacation;").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("require \"vacation\"; vacation :days \"7\" \"x\";").0,
        Code::BadArgument
    );
}
