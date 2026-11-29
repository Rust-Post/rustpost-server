//! RFC 5232 (imap4flags) with the internal variable, and RFC 3894
//! (copy). The examples that name a variable are in `extensions.rs`.

mod common;

use common::*;
use rp_sieve::*;

#[test]
fn s3_1_setflag() {
    let mut r = Run::new(MESSAGE_A);
    r.message.size = Some(600 * 1024);
    let script =
        "require \"imap4flags\";\r\nif size :over 500K {\r\n    setflag \"\\\\Deleted\";\r\n}";
    let o = r.run(script);
    // The internal variable applies to the implicit keep.
    assert_eq!(o.implicit_keep, Some(flags(&["\\Deleted"])));
    r.message.size = None;
    assert_eq!(r.run(script).implicit_keep, Some(vec![]));
}

#[test]
fn s3_2_addflag_is_additive() {
    let one = run_on(
        MESSAGE_A,
        "require \"imap4flags\"; addflag \"\\\\Deleted\"; addflag \"\\\\Answered\";",
    );
    for script in [
        "require \"imap4flags\"; addflag [\"\\\\Deleted\", \"\\\\Answered\"];",
        "require \"imap4flags\"; addflag \"\\\\Deleted \\\\Answered\";",
    ] {
        assert_eq!(run_on(MESSAGE_A, script).implicit_keep, one.implicit_keep);
    }
    let other = run_on(
        MESSAGE_A,
        "require \"imap4flags\"; addflag \"\\\\Answered \\\\Deleted\";",
    );
    let mut a = one.implicit_keep.unwrap();
    let mut b = other.implicit_keep.unwrap();
    a.sort();
    b.sort();
    assert_eq!(a, b);
}

#[test]
fn s3_3_removeflag() {
    let o = run_on(
        MESSAGE_A,
        "require \"imap4flags\"; addflag \"$MDNRequired Work\"; removeflag [\"$mdnrequired\", \"\", \"never-set\"];",
    );
    assert_eq!(o.implicit_keep, Some(flags(&["work"])));
    let o = run_on(
        MESSAGE_A,
        "require \"imap4flags\"; addflag \"a b\"; setflag \"c\";",
    );
    assert_eq!(o.implicit_keep, Some(flags(&["c"])));
}

#[test]
fn s4_hasflag() {
    let t = |setup: &str, test: &str| {
        let o = run_on(
            MESSAGE_A,
            &format!("require \"imap4flags\"; {setup} if {test} {{ discard; }}"),
        );
        o.actions.contains(&Action::Discard)
    };
    assert!(t("setflag \"A B\";", "hasflag :is \"b A\""));
    assert!(t("setflag \"A B\";", "hasflag [\"b\",\"A\"]"));
    assert!(!t("setflag \"A B\";", "hasflag \"c\""));
    assert!(t(
        "setflag \"NonJunk Junk gnus-forward $Forwarded\";",
        "hasflag :contains \"forward\""
    ));
    assert!(!t("setflag \"NonJunk\";", "hasflag :contains \"label\""));
}

#[test]
fn s5_flags_argument() {
    let o = run_on(
        MESSAGE_A,
        "require [\"imap4flags\", \"fileinto\"]; addflag \"\\\\Seen\"; fileinto :flags \"\\\\Flagged\" \"Work\"; fileinto \"Archive\";",
    );
    assert_eq!(
        summary(&o),
        ok(
            vec![
                fileinto_flags("Work", &["\\Flagged"]),
                fileinto_flags("Archive", &["\\Seen"])
            ],
            false
        )
    );
    // keep :flags; the internal variable is used without it.
    let o = run_on(
        MESSAGE_A,
        "require \"imap4flags\"; addflag \"x\"; keep :flags [\"\\\\Seen\", \"\\\\Recent\", \"bad(flag\"];",
    );
    assert_eq!(
        o.actions,
        vec![Action::Keep {
            flags: flags(&["\\Seen"])
        }]
    );
    // With duplicate elimination the last flags win.
    let o = run_on(
        MESSAGE_A,
        "require [\"imap4flags\", \"fileinto\"]; fileinto :flags \"a\" \"Work\"; fileinto :flags \"b\" \"Work\"; keep :flags \"c\"; keep;",
    );
    assert_eq!(
        summary(&o),
        ok(vec![fileinto_flags("Work", &["b"]), keep()], false)
    );
    // Flags set later do not change earlier actions.
    let o = run_on(
        MESSAGE_A,
        "require [\"imap4flags\", \"fileinto\"]; fileinto \"Work\"; addflag \"\\\\Seen\";",
    );
    assert_eq!(summary(&o), ok(vec![fileinto("Work")], false));
    assert_eq!(first_error("keep :flags \"x\";").0, Code::MissingRequire);
    assert_eq!(
        first_error("require \"imap4flags\"; addflag \"var\" \"x\";").0,
        Code::MissingRequire
    );
}

#[test]
fn rfc3894_copy() {
    let o = run_on(
        MESSAGE_A,
        "require [\"copy\", \"fileinto\"];\r\nfileinto :copy \"incoming\";",
    );
    assert_eq!(
        summary(&o),
        ok(
            vec![Action::FileInto {
                mailbox: "incoming".into(),
                mailbox_id: None,
                special_use: None,
                create: false,
                copy: true,
                flags: vec![]
            }],
            true
        )
    );
    let o = run_on(
        MESSAGE_A,
        "require \"copy\"; redirect :copy \"a@example.org\";",
    );
    assert_eq!(
        summary(&o),
        ok(
            vec![Action::Redirect {
                address: "a@example.org".into(),
                copy: true
            }],
            true
        )
    );
    // A copy and a plain fileinto to one mailbox are one action that is
    // not a copy.
    let o = run_on(
        MESSAGE_A,
        "require [\"copy\", \"fileinto\"]; fileinto :copy \"x\"; fileinto \"x\";",
    );
    assert_eq!(summary(&o), ok(vec![fileinto("x")], false));
    assert_eq!(
        first_error("require \"fileinto\"; fileinto :copy \"x\";"),
        (Code::MissingRequire, 1, 30)
    );
}
