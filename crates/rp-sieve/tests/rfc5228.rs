//! RFC 5228 (the base language): every example, written from the RFC
//! text, with the expected outcome; grammar edge cases; action rules.

mod common;

use common::*;
use rp_sieve::*;

#[test]
fn s2_3_comments() {
    let script = "if size :over 100k { # this is a comment\r\n    discard;\r\n}\r\n";
    assert_eq!(summary(&run_on(MESSAGE_A, script)), ok(vec![], true));
    let script = "if size :over 100K { /* this is a comment\r\n    this is still a comment */ discard /* this is a comment\r\n    */ ;\r\n}\r\n";
    assert_eq!(summary(&run_on(MESSAGE_A, script)), ok(vec![], true));
    // The same scripts discard a message over 100 KiB.
    let mut r = Run::new(MESSAGE_A);
    r.message.size = Some(200 * 1024);
    assert_eq!(summary(&r.run(script)), ok(vec![Action::Discard], false));
}

#[test]
fn s2_4_1_numbers_and_quantifiers() {
    let mut r = Run::new(MESSAGE_A);
    for (size, script, over) in [
        (1025, "if size :over 1K { discard; }", true),
        (1024, "if size :over 1K { discard; }", false),
        ((1 << 20) + 1, "if size :over 1M { discard; }", true),
        (1 << 30, "if size :over 1G { discard; }", false),
        ((1 << 30) + 1, "if size :over 1g { discard; }", true),
        (
            2_147_483_647,
            "if size :under 2147483648 { discard; }",
            true,
        ),
    ] {
        r.message.size = Some(size);
        let discarded = r.run(script).actions == vec![Action::Discard];
        assert_eq!(discarded, over, "{size} {script}");
    }
}

#[test]
fn s2_4_2_strings() {
    let r = Run::new("Subject: say \"hi\" \\ there\r\n\r\n");
    // "\a" is just "a"; "\\" and "\"" are the only real escapes.
    let script = r#"if header :is "subject" "s\ay \"hi\" \\ there" { discard; }"#;
    assert_eq!(r.run(script).actions, vec![Action::Discard]);
    // Multi-line strings: dot-stuffing, and the CRLF before the final
    // period belongs to the value.
    let compiled = r.compile("require \"vacation\";\r\nvacation text:\r\nline one\r\n.line two\r\n..line three\r\n\r\n.\r\n;\r\n");
    let Action::Vacation(v) = &r.run_compiled(&compiled).actions[0] else {
        panic!()
    };
    assert_eq!(v.reason, "line one\r\n.line two\r\n.line three\r\n\r\n");
}

#[test]
fn s2_4_2_1_string_lists() {
    let mut r = Run::new("To: someone@example.org\r\nCc: me00@landru.example.com\r\n\r\n");
    let script = r#"if header :contains ["To", "Cc"] ["me@example.com", "me00@landru.example.com"] { discard; }"#;
    assert_eq!(r.run(script).actions, vec![Action::Discard]);
    r.message = TestMessage::parse("To: x@example.org\r\n\r\n");
    assert_eq!(r.run(script).actions, vec![]);
    // A single string is a list of one.
    assert_eq!(
        r.run("if exists \"To\" { discard; }").actions,
        r.run("if exists [\"To\"] { discard; }").actions
    );
}

#[test]
fn s2_4_2_2_headers() {
    let r = Run::new("From   : coyote@desert.example.org\r\n\r\n");
    // Spaces before the colon are not part of the name.
    assert_eq!(
        r.run("if exists \"From\" { discard; }").actions,
        vec![Action::Discard]
    );
    // "From:" never matches, and an invalid name is not an error.
    assert_eq!(r.run("if exists \"From:\" { discard; }").actions, vec![]);
    assert_eq!(
        r.run("if header :contains \"Fr om\" \"\" { discard; }")
            .actions,
        vec![]
    );
    let r = Run::new("Subject: folded\r\n  over two lines\r\n\r\n");
    assert_eq!(
        r.run("if header :is \"subject\" \"folded  over two lines\" { discard; }")
            .actions,
        vec![Action::Discard]
    );
}

#[test]
fn s2_5_1_test_lists() {
    let script = "if anyof (not exists [\"From\", \"Date\"],\r\n        header :contains \"from\" \"fool@example.com\") {\r\n    discard;\r\n}";
    assert_eq!(summary(&run_on(MESSAGE_A, script)), ok(vec![], true));
    assert_eq!(summary(&run_on(MESSAGE_B, script)), ok(vec![], true));
    assert_eq!(
        summary(&run_on("From: x@y.example\r\n\r\n", script)),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(
        summary(&run_on(
            "From: Fool <FOOL@example.com>\r\nDate: x\r\n\r\n",
            script
        )),
        ok(vec![Action::Discard], false)
    );
}

#[test]
fn s2_7_1_match_types() {
    let r = Run::new("X-Word: frobnitzm\r\nX-Empty:\r\n\r\n");
    let t = |test: &str| {
        !r.run(&format!("if {test} {{ discard; }}"))
            .actions
            .is_empty()
    };
    assert!(t("header :contains \"x-word\" \"frob\""));
    assert!(t("header :contains \"x-word\" \"nit\""));
    assert!(!t("header :contains \"x-word\" \"fbm\""));
    assert!(t("header :contains \"x-word\" \"\""));
    assert!(t("header :is \"x-word\" \"frobnitzm\""));
    assert!(
        t("header \"x-word\" \"FROBNITZM\""),
        "the default is :is with i;ascii-casemap"
    );
    assert!(!t("header :is \"x-word\" \"\""));
    assert!(t("header :is \"x-empty\" \"\""));
    assert!(t("header :matches \"x-word\" \"f*z?\""));
    assert!(t("header :matches \"x-word\" \"*\""));
    assert!(!t("header :matches \"x-word\" \"f*z\""));
    assert!(!t("header :matches \"x-word\" \"frob\\\\*\""));
    let r = Run::new("Subject: 50% off*\r\n\r\n");
    assert!(
        !r.run("if header :matches \"subject\" \"*off\\\\*\" { discard; }")
            .actions
            .is_empty()
    );
    assert!(
        r.run("if header :matches \"subject\" \"*off\\\\?\" { discard; }")
            .actions
            .is_empty()
    );
}

#[test]
fn s2_7_3_comparators() {
    let script = "if header :contains :comparator \"i;octet\" \"Subject\"\r\n        \"MAKE MONEY FAST\" {\r\n    discard;\r\n}";
    assert_eq!(
        run_on("Subject: You can MAKE MONEY FAST\r\n\r\n", script).actions,
        vec![Action::Discard]
    );
    assert_eq!(
        run_on("Subject: You can Make Money Fast\r\n\r\n", script).actions,
        vec![]
    );
    assert_eq!(run_on(MESSAGE_A, script).actions, vec![]);
    assert_eq!(run_on(MESSAGE_B, script).actions, vec![]);
    // Built-in comparators may be required; unknown ones are an error.
    run_on(
        MESSAGE_A,
        "require [\"comparator-i;octet\", \"comparator-i;ascii-casemap\"];",
    );
    assert_eq!(
        first_error("if header :comparator \"i;klingon\" \"a\" \"b\" {}"),
        (Code::UnknownComparator, 1, 23)
    );
    assert_eq!(
        first_error("if header :comparator \"i;ascii-numeric\" \"a\" \"b\" {}").0,
        Code::MissingRequire
    );
}

#[test]
fn s2_7_4_address_parts() {
    let r = Run::new("From: Wile E. Coyote <Coyote@Desert.Example.ORG>\r\nTo: root\r\n\r\n");
    let t = |test: &str| {
        !r.run(&format!("if {test} {{ discard; }}"))
            .actions
            .is_empty()
    };
    assert!(t("address :all :is \"from\" \"coyote@desert.example.org\""));
    assert!(
        t("address \"from\" \"coyote@desert.example.org\""),
        ":all is the default"
    );
    assert!(t("address :localpart :is \"from\" \"coyote\""));
    assert!(t("address :domain :is \"from\" \"desert.example.org\""));
    assert!(!t(
        "address :all :is :comparator \"i;octet\" \"from\" \"coyote@desert.example.org\""
    ));
    assert!(
        !t("address :contains \"from\" \"Wile\""),
        "the phrase is never matched"
    );
    assert!(t("address :localpart :is \"to\" \"root\""));
    assert!(
        !t("address :domain :contains \"to\" \"\""),
        "no domain: :domain never matches"
    );
}

#[test]
fn s2_10_2_implicit_keep() {
    assert_eq!(
        summary(&run_on(MESSAGE_A, "if size :over 500K { discard; }")),
        ok(vec![], true)
    );
    assert_eq!(summary(&run_on(MESSAGE_A, "")), ok(vec![], true));
    // Every one of fileinto, keep, redirect and discard cancels it.
    assert_eq!(run_on(MESSAGE_A, "keep;").implicit_keep, None);
    assert_eq!(run_on(MESSAGE_A, "discard;").implicit_keep, None);
    assert_eq!(
        run_on(MESSAGE_A, "redirect \"a@example.org\";").implicit_keep,
        None
    );
    assert_eq!(
        run_on(MESSAGE_A, "require \"fileinto\"; fileinto \"Work\";").implicit_keep,
        None
    );
    // stop keeps it when nothing cancelled it.
    assert_eq!(
        summary(&run_on(MESSAGE_A, "stop; discard;")),
        ok(vec![], true)
    );
}

#[test]
fn s2_10_3_message_uniqueness() {
    let o = run_on(
        MESSAGE_A,
        "require \"fileinto\"; fileinto \"Work\"; keep; fileinto \"Work\"; keep; redirect \"a@example.org\"; redirect \"A@EXAMPLE.ORG\"; discard; discard;",
    );
    assert_eq!(
        summary(&o),
        ok(
            vec![
                fileinto("Work"),
                keep(),
                redirect("a@example.org"),
                Action::Discard
            ],
            false
        )
    );
}

#[test]
fn s3_1_if_elsif_else() {
    let script = "require \"fileinto\";\r\nif header :contains \"from\" \"coyote\" {\r\n    discard;\r\n} elsif header :contains [\"subject\"] [\"$$$\"] {\r\n    discard;\r\n} else {\r\n    fileinto \"INBOX\";\r\n}";
    assert_eq!(
        summary(&run_on(MESSAGE_A, script)),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(
        summary(&run_on(MESSAGE_B, script)),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(
        summary(&run_on("From: x@y.example\r\n\r\n", script)),
        ok(vec![fileinto("INBOX")], false)
    );

    let script = "if header :contains [\"From\"] [\"coyote\"] {\r\n    redirect \"acm@example.com\";\r\n} elsif header :contains \"Subject\" \"$$$\" {\r\n    redirect \"postmaster@example.com\";\r\n} else {\r\n    redirect \"field@example.com\";\r\n}";
    assert_eq!(
        summary(&run_on(MESSAGE_A, script)),
        ok(vec![redirect("acm@example.com")], false)
    );
    assert_eq!(
        summary(&run_on(MESSAGE_B, script)),
        ok(vec![redirect("postmaster@example.com")], false)
    );
    assert_eq!(
        summary(&run_on("Subject: hi\r\n\r\n", script)),
        ok(vec![redirect("field@example.com")], false)
    );

    // "else if" is not Sieve; elsif and else must follow if or elsif.
    assert_eq!(
        first_error("if true { keep; } else if true { keep; }").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("keep;\r\nelsif true { keep; }"),
        (Code::MisplacedCommand, 2, 1)
    );
    assert_eq!(
        first_error("else { keep; }"),
        (Code::MisplacedCommand, 1, 1)
    );
    assert_eq!(
        first_error("if true {} else {} else {}"),
        (Code::MisplacedCommand, 1, 20)
    );
    assert_eq!(
        first_error("if true {} keep; else {}"),
        (Code::MisplacedCommand, 1, 18)
    );
}

#[test]
fn s3_2_require() {
    run_on(MESSAGE_A, "require [\"fileinto\", \"vacation\"];");
    run_on(MESSAGE_A, "require \"fileinto\";\r\nrequire \"vacation\";");
    assert_eq!(
        first_error("keep;\r\nrequire \"fileinto\";"),
        (Code::MisplacedCommand, 2, 1)
    );
    assert_eq!(
        first_error("if true { require \"fileinto\"; }"),
        (Code::MisplacedCommand, 1, 11)
    );
    assert_eq!(
        first_error("require [\"fileinto\", \"klingon\"];"),
        (Code::UnsupportedExtension, 1, 22)
    );
    // A capability is case-sensitive.
    assert_eq!(
        first_error("require \"FileInto\";").0,
        Code::UnsupportedExtension
    );
    // Extensions not required are treated as unsupported.
    assert_eq!(first_error("fileinto \"x\";"), (Code::MissingRequire, 1, 1));
    // A policy without an extension refuses its require.
    let policy = Extensions::ALL.without("vacation");
    let err = compile("require \"vacation\";", policy, &CompileLimits::DEFAULT).unwrap_err();
    assert_eq!(err[0].code, Code::UnsupportedExtension);
}

#[test]
fn s3_3_stop() {
    let o = run_on(
        MESSAGE_A,
        "require \"fileinto\"; if true { fileinto \"Work\"; stop; } discard;",
    );
    assert_eq!(summary(&o), ok(vec![fileinto("Work")], false));
}

#[test]
fn s4_1_fileinto() {
    let script = "require \"fileinto\";\r\nif header :contains [\"from\"] \"coyote\" {\r\n    fileinto \"INBOX.harassment\";\r\n}";
    assert_eq!(
        summary(&run_on(MESSAGE_A, script)),
        ok(vec![fileinto("INBOX.harassment")], false)
    );
    assert_eq!(summary(&run_on(MESSAGE_B, script)), ok(vec![], true));
    assert_eq!(
        first_error("require \"fileinto\"; fileinto \"\";").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("require \"fileinto\"; fileinto \"a//b\";").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("require \"fileinto\"; fileinto [\"a\", \"b\"];").0,
        Code::BadArgument
    );
}

#[test]
fn s4_2_redirect() {
    assert_eq!(
        summary(&run_on(MESSAGE_A, "redirect \"bart@example.com\";")),
        ok(vec![redirect("bart@example.com")], false)
    );
    // The display-name form gives the addr-spec.
    assert_eq!(
        run_on(MESSAGE_A, "redirect \"Bart <bart@example.com>\";").actions,
        vec![redirect("bart@example.com")]
    );
    assert_eq!(
        first_error("redirect \"not an address\";"),
        (Code::BadArgument, 1, 10)
    );
    assert_eq!(
        first_error("redirect \"a@example.com, b@example.com\";").0,
        Code::BadArgument
    );
}

#[test]
fn s4_3_keep() {
    let mut r = Run::new(MESSAGE_A);
    assert_eq!(
        summary(&r.run("if size :under 1M { keep; } else { discard; }")),
        ok(vec![keep()], false)
    );
    assert_eq!(
        summary(&r.run("if not size :under 1M { discard; }")),
        ok(vec![], true)
    );
    r.message.size = Some(2 << 20);
    assert_eq!(
        summary(&r.run("if size :under 1M { keep; } else { discard; }")),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(
        summary(&r.run("if not size :under 1M { discard; }")),
        ok(vec![Action::Discard], false)
    );
}

#[test]
fn s4_4_discard() {
    let script = "if header :contains [\"from\"] [\"idiot@example.com\"] {\r\n    discard;\r\n}";
    assert_eq!(
        summary(&run_on("From: idiot@example.com\r\n\r\n", script)),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(summary(&run_on(MESSAGE_A, script)), ok(vec![], true));
    // Discard is compatible with everything: fileinto + discard = fileinto.
    let o = run_on(
        MESSAGE_A,
        "require \"fileinto\"; fileinto \"Work\"; discard;",
    );
    assert_eq!(
        summary(&o),
        ok(vec![fileinto("Work"), Action::Discard], false)
    );
}

#[test]
fn s5_1_address() {
    let script = "if address :is :all \"from\" \"tim@example.com\" {\r\n    discard;\r\n}";
    assert_eq!(
        run_on("From: Tim <tim@example.com>\r\n\r\n", script).actions,
        vec![Action::Discard]
    );
    assert_eq!(
        run_on("From: tim@example.com.evil\r\n\r\n", script).actions,
        vec![]
    );
    // Any address of the field, and addresses inside groups.
    let r = Run::new("To: a@x.example, Friends: tim@example.com, b@y.example;\r\n\r\n");
    assert_eq!(
        r.run("if address :is \"to\" \"tim@example.com\" { discard; }")
            .actions,
        vec![Action::Discard]
    );
}

#[test]
fn s5_2_and_5_3_allof_anyof() {
    for (test, want) in [
        ("allof (false, false)", false),
        ("allof (false, true)", false),
        ("allof (true, true)", true),
        ("anyof (false, false)", false),
        ("anyof (false, true)", true),
        ("anyof (true, true)", true),
        ("not false", true),
        ("not true", false),
        ("true", true),
        ("false", false),
    ] {
        let o = run_on(MESSAGE_A, &format!("if {test} {{ discard; }}"));
        assert_eq!(o.actions == vec![Action::Discard], want, "{test}");
    }
    assert_eq!(first_error("if allof true {}").0, Code::BadArgument);
    assert_eq!(first_error("if not (true) {}").0, Code::BadArgument);
}

#[test]
fn s5_4_envelope() {
    let script = "require \"envelope\";\r\nif envelope :all :is \"from\" \"tim@example.com\" {\r\n    discard;\r\n}";
    let mut r = Run::new(MESSAGE_A);
    r.from = "tim@example.com".into();
    assert_eq!(r.run(script).actions, vec![Action::Discard]);
    r.from = "<@relay.example:tim@example.com>".into();
    assert_eq!(
        r.run(script).actions,
        vec![Action::Discard],
        "source routes are dropped"
    );
    r.from = "coyote@desert.example.org".into();
    assert_eq!(r.run(script).actions, vec![]);
    // The null reverse-path is "" whatever the address part.
    r.from = String::new();
    for part in [":all", ":localpart", ":domain"] {
        let s =
            format!("require \"envelope\"; if envelope {part} :is \"from\" \"\" {{ discard; }}");
        assert_eq!(r.run(&s).actions, vec![Action::Discard], "{part}");
    }
    // "to" is the address this recipient was named by; parts are case
    // insensitive.
    let s =
        "require \"envelope\"; if envelope :domain :is \"TO\" \"acme.example.com\" { discard; }";
    assert_eq!(r.run(s).actions, vec![Action::Discard]);
    // Without an envelope (stored mail) envelope tests are false.
    r.envelope = false;
    assert_eq!(r.run(s).actions, vec![]);
    assert_eq!(
        first_error("require \"envelope\"; if envelope \"auth\" \"x\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("if envelope \"from\" \"x\" {}"),
        (Code::MissingRequire, 1, 4)
    );
}

#[test]
fn s5_5_exists() {
    let script = "if not exists [\"From\",\"Date\"] {\r\n    discard;\r\n}";
    assert_eq!(run_on(MESSAGE_A, script).actions, vec![]);
    assert_eq!(
        run_on("From: a@b.example\r\n\r\n", script).actions,
        vec![Action::Discard]
    );
}

#[test]
fn s5_7_header() {
    let r = Run::new("X-Caffeine: C8H10N4O2\r\n\r\n");
    let t = |test: &str| {
        !r.run(&format!("if {test} {{ discard; }}"))
            .actions
            .is_empty()
    };
    assert!(!t("header :is [\"X-Caffeine\"] [\"\"]"));
    assert!(t("header :contains [\"X-Caffeine\"] [\"\"]"));
    assert!(!t("header :contains [\"X-Missing\"] [\"\"]"));
    // Absent or blank Cc.
    assert!(t("not header :matches \"Cc\" \"?*\""));
    let r = Run::new("Cc:   \r\n\r\n");
    assert!(
        !r.run("if not header :matches \"Cc\" \"?*\" { discard; }")
            .actions
            .is_empty()
    );
    let r = Run::new("Cc: x@y.example\r\n\r\n");
    assert!(
        r.run("if not header :matches \"Cc\" \"?*\" { discard; }")
            .actions
            .is_empty()
    );
}

#[test]
fn s5_9_size() {
    let mut r = Run::new(MESSAGE_A);
    r.message.size = Some(4000);
    assert_eq!(r.run("if size :over 4000 { discard; }").actions, vec![]);
    assert_eq!(r.run("if size :under 4000 { discard; }").actions, vec![]);
    assert_eq!(first_error("if size 4000 {}").0, Code::BadArgument);
    assert_eq!(
        first_error("if size :over :under 4000 {}").0,
        Code::IncompatibleArguments
    );
    assert_eq!(
        first_error("if size :over \"4000\" {}").0,
        Code::BadArgument
    );
}

/// The extended example of RFC 5228 §9.
#[test]
fn s9_extended_example() {
    let script = "#\r\n# Example Sieve Filter\r\n# Declare any optional features or extension used by the script\r\n#\r\nrequire [\"fileinto\"];\r\n\r\n#\r\n# Handle messages from known mailing lists\r\n# Move messages from IETF filter discussion list to filter mailbox\r\n#\r\nif header :is \"Sender\" \"owner-ietf-mta-filters@imc.org\"\r\n        {\r\n        fileinto \"filter\";  # move to \"filter\" mailbox\r\n        }\r\n#\r\n# Keep all messages to or from people in my company\r\n#\r\nelsif address :DOMAIN :is [\"From\", \"To\"] \"example.com\"\r\n        {\r\n        keep;               # keep in \"In\" mailbox\r\n        }\r\n\r\n#\r\n# Try and catch unsolicited email.  If a message is not to me,\r\n# or it contains a subject known to be spam, file it away.\r\n#\r\nelsif anyof (NOT address :all :contains\r\n               [\"To\", \"Cc\", \"Bcc\"] \"me@example.com\",\r\n             header :matches \"subject\"\r\n               [\"*make*money*fast*\", \"*university*dipl*mas*\"])\r\n        {\r\n        fileinto \"spam\";   # move to \"spam\" mailbox\r\n        }\r\nelse\r\n        {\r\n        # Move all other (non-company) mail to \"personal\"\r\n        # mailbox.\r\n        fileinto \"personal\";\r\n        }\r\n";
    let list = "Sender: owner-ietf-mta-filters@imc.org\r\nTo: me@example.com\r\n\r\n";
    assert_eq!(
        summary(&run_on(list, script)),
        ok(vec![fileinto("filter")], false)
    );
    let company = "From: boss@example.com\r\nTo: me@example.org\r\n\r\n";
    assert_eq!(summary(&run_on(company, script)), ok(vec![keep()], false));
    assert_eq!(
        summary(&run_on(MESSAGE_A, script)),
        ok(vec![fileinto("spam")], false)
    );
    let spam = "From: x@y.example\r\nTo: friends@y.example\r\nCc: me@example.com\r\nSubject: MAKE MONEY FAST now\r\n\r\n";
    assert_eq!(
        summary(&run_on(spam, script)),
        ok(vec![fileinto("spam")], false)
    );
    let personal = "From: friend@y.example\r\nCc: Me <me@example.com>\r\nSubject: lunch\r\n\r\n";
    assert_eq!(
        summary(&run_on(personal, script)),
        ok(vec![fileinto("personal")], false)
    );
}

#[test]
fn grammar_edge_cases() {
    // Bracket comments do not nest.
    assert_eq!(
        first_error("/* outer /* inner */ still */ keep;").0,
        Code::Syntax
    );
    run_on(MESSAGE_A, "/**/keep/***/;/* ** / */");
    // Identifiers and tags are case-insensitive; strings are not.
    assert_eq!(
        summary(&run_on(
            MESSAGE_A,
            "IF HEADER :CONTAINS \"FROM\" \"coyote\" { DISCARD; }"
        )),
        ok(vec![Action::Discard], false)
    );
    // A multi-line string after a hash comment.
    run_on(
        MESSAGE_A,
        "if header :contains \"subject\" text: # comment\r\npresent\r\n.\r\n{ keep; }",
    );
    // Bare LF line ends work.
    assert_eq!(
        summary(&run_on(MESSAGE_A, "if true\n{\n  discard;\n}\n")),
        ok(vec![Action::Discard], false)
    );
    // Unterminated strings and comments, with the position of their start.
    assert_eq!(
        first_error("keep;\r\nif header \"a\" \"b {}"),
        (Code::UnterminatedString, 2, 15)
    );
    assert_eq!(
        first_error("keep; /* never closed"),
        (Code::UnterminatedComment, 1, 7)
    );
    assert_eq!(
        first_error("vacation text:\r\nno end"),
        (Code::UnterminatedString, 1, 10)
    );
    // NUL is never allowed.
    assert_eq!(first_error("keep;\0").0, Code::Syntax);
}

#[test]
fn diagnostics_have_positions_and_are_sorted() {
    // The example of docs/sieve.md 4.1.
    let script =
        "require \"fileinto\";\r\nif header :contains \"subject\" \"x\" { filein \"Work\"; }";
    let e = errors(script);
    assert_eq!(e.len(), 1);
    assert_eq!(
        (e[0].code, e[0].line, e[0].column),
        (Code::UnknownCommand, 2, 37)
    );
    assert_eq!(
        e[0].to_string(),
        "line 2, column 37: unknown command \"filein\""
    );
    assert_eq!(e[0].code.as_str(), "unknown_command");

    let script = "frob;\r\nif blah {}\r\nkeep :foo;\r\nfileinto \"x\";\r\nif header :is :contains \"a\" \"b\" {}\r\nredirect \"bad\";\r\nkeep { }";
    let e = errors(script);
    let got: Vec<_> = e.iter().map(|d| (d.code, d.line, d.column)).collect();
    assert_eq!(
        got,
        vec![
            (Code::UnknownCommand, 1, 1),
            (Code::UnknownTest, 2, 4),
            (Code::UnknownTag, 3, 6),
            (Code::MissingRequire, 4, 1),
            (Code::IncompatibleArguments, 5, 15),
            (Code::BadArgument, 6, 10),
            (Code::BadArgument, 7, 1),
        ]
    );
    // At most 10, the first ten by position.
    let many: String = (1..=15).map(|i| format!("cmd{i};\r\n")).collect();
    let e = errors(&many);
    assert_eq!(e.len(), 10);
    assert_eq!(e[9].line, 10);
    // A syntax error is reported alone.
    let e = errors("frob;\r\nkeep");
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].code, Code::Syntax);
}

#[test]
fn argument_rules() {
    assert_eq!(
        first_error("if header :is :is \"a\" \"b\" {}"),
        (Code::BadArgument, 1, 15)
    );
    assert_eq!(
        first_error("if header \"a\" :is \"b\" {}"),
        (Code::BadArgument, 1, 15)
    );
    assert_eq!(first_error("if header \"a\" {}").0, Code::BadArgument);
    assert_eq!(
        first_error("if header :comparator \"a\" \"b\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("if header :comparator [\"i;octet\"] \"a\" \"b\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("if address :all :domain \"from\" \"x\" {}").0,
        Code::IncompatibleArguments
    );
    assert_eq!(first_error("keep \"x\";").0, Code::BadArgument);
    assert_eq!(first_error("discard true;").0, Code::BadArgument);
    assert_eq!(first_error("if true;").0, Code::BadArgument);
    assert_eq!(first_error("if true false {}").0, Code::BadArgument);
    assert_eq!(first_error("if (true, false) {}").0, Code::BadArgument);
    assert_eq!(first_error("if keep {}").0, Code::UnknownTest);
    assert_eq!(first_error("header \"a\" \"b\";").0, Code::UnknownCommand);
    assert_eq!(
        first_error("if header :contains :comparator \"i;ascii-numeric\" \"a\" \"b\" {}").0,
        Code::MissingRequire
    );
    assert_eq!(
        first_error("if true { stop \"now\"; }").0,
        Code::BadArgument
    );
}

#[test]
fn limits() {
    let limits = CompileLimits::DEFAULT;
    // Script size.
    let big = format!("#{}\r\nkeep;", "x".repeat(limits.max_bytes - 8));
    assert!(compile(&big, Extensions::ALL, &limits).is_ok());
    let e = compile(&format!("{big} "), Extensions::ALL, &limits).unwrap_err();
    assert_eq!((e[0].code, e[0].line, e[0].column), (Code::TooLarge, 1, 1));
    // Nesting of blocks and of tests: 32 each.
    let blocks = |n: usize| format!("{}{}", "if true {".repeat(n), "}".repeat(n));
    assert!(compile(&blocks(32), Extensions::ALL, &limits).is_ok());
    assert_eq!(first_error(&blocks(33)).0, Code::TooDeep);
    let tests = |n: usize| {
        format!(
            "if {}true{} {{}}",
            "allof(".repeat(n - 1),
            ")".repeat(n - 1)
        )
    };
    assert!(compile(&tests(32), Extensions::ALL, &limits).is_ok());
    assert_eq!(first_error(&tests(33)).0, Code::TooDeep);
    // Commands plus tests.
    let nodes = |n: usize| "keep;".repeat(n);
    let wide = CompileLimits {
        max_bytes: 1 << 20,
        ..limits
    };
    assert!(compile(&nodes(10_000), Extensions::ALL, &wide).is_ok());
    let e = compile(&nodes(10_001), Extensions::ALL, &wide).unwrap_err();
    assert_eq!(e[0].code, Code::TooManyNodes);
    // String length.
    let s = |n: usize| format!("if header :is \"x\" \"{}\" {{}}", "a".repeat(n));
    assert!(compile(&s(65_536), Extensions::ALL, &wide).is_ok());
    let e = compile(&s(65_537), Extensions::ALL, &wide).unwrap_err();
    assert_eq!((e[0].code, e[0].column), (Code::TooLarge, 19));
}

#[test]
fn step_budget_is_exact_and_identical() {
    // A worst case for the base language: many keys against many fields.
    let fields: String = (0..200)
        .map(|i| format!("X-Field: value number {i}\r\n"))
        .collect();
    let keys: Vec<String> = (0..500).map(|i| format!("\"key{i}\"")).collect();
    let script = format!(
        "if header :contains \"x-field\" [{}] {{ discard; }}",
        keys.join(", ")
    );
    let mut r = Run::new(&format!("{fields}\r\n"));
    let o = r.run(&script);
    let err = o.error.as_ref().expect("budget");
    assert_eq!(err.code, RuntimeCode::Budget);
    assert_eq!((err.line, err.column), (1, 4));
    assert_eq!(o.steps, DEFAULT_MAX_STEPS);
    assert_eq!(o.actions, vec![]);
    assert_eq!(o.implicit_keep, Some(vec![]));
    // Enough budget: the exact count, every time.
    r.max_steps = 1_000_000;
    let o = r.run(&script);
    assert!(o.error.is_none());
    // Two for if and header, one per comparison, and one more per 16 KiB
    // of values compared.
    let scanned: u64 = (0..200)
        .map(|i| format!(" value number {i}").trim().len() as u64 * 500)
        .sum();
    let need = 2 + 200 * 500 + scanned / 16_384;
    assert_eq!(o.steps, need);
    // One step below the need fails; at the need it succeeds.
    r.max_steps = need;
    assert!(r.run(&script).error.is_none());
    r.max_steps = need - 1;
    assert_eq!(
        r.run(&script).error.map(|e| e.code),
        Some(RuntimeCode::Budget)
    );
}

#[test]
fn action_limits() {
    let mut r = Run::new(MESSAGE_A);
    let redirects: String = (0..64)
        .map(|i| format!("redirect :copy \"a{i}@example.org\";"))
        .collect();
    let script = format!("require \"copy\"; {redirects}");
    assert!(r.run(&script).error.is_none());
    let o = r.run(&format!("{script} discard;"));
    assert_eq!(o.error.map(|e| e.code), Some(RuntimeCode::TooManyActions));
    r.max_actions = 100;
    let filed: String = (0..16).map(|i| format!("fileinto \"F{i}\";")).collect();
    assert!(
        r.run(&format!("require \"fileinto\"; {filed}"))
            .error
            .is_none()
    );
    let o = r.run(&format!("require \"fileinto\"; {filed} fileinto \"F99\";"));
    let e = o.error.unwrap();
    assert_eq!((e.code, e.column), (RuntimeCode::TooManyActions, 252));
    assert_eq!(o.implicit_keep, Some(vec![]));
}

#[test]
fn redirect_limit_warning() {
    let five: String = (0..5)
        .map(|i| format!("redirect \"a{i}@example.org\";\r\n"))
        .collect();
    let w = warnings(&five);
    assert_eq!(w.len(), 1);
    assert_eq!(
        (w[0].code, w[0].line, w[0].column),
        (Code::RedirectLimit, 5, 1)
    );
    let four: String = (0..4)
        .map(|i| format!("redirect \"a{i}@example.org\";\r\n"))
        .collect();
    assert!(warnings(&four).is_empty());
}

#[test]
fn runtime_errors_are_atomic() {
    // Everything before the error is discarded; only the implicit keep
    // stays, without flags.
    let script = "require [\"fileinto\", \"imap4flags\"]; addflag \"\\\\Seen\"; fileinto \"Work\"; redirect \"a@example.org\"; discard;";
    let mut r = Run::new(MESSAGE_A);
    r.max_actions = 2;
    let o = r.run(script);
    let e = o.error.expect("error");
    assert_eq!(
        (e.code, e.line, e.column),
        (RuntimeCode::TooManyActions, 1, 98)
    );
    assert_eq!(
        e.to_string(),
        "line 1, column 98: the script asked for more than 2 actions"
    );
    assert_eq!(o.actions, vec![]);
    assert_eq!(o.implicit_keep, Some(vec![]));
}

#[test]
fn literal_mailboxes_and_warnings() {
    let script = "require [\"fileinto\"];\r\nfileinto \"Archiv/2026\"; fileinto \"Work\"; fileinto \"Work\";";
    let c = compile(script, Extensions::ALL, &CompileLimits::DEFAULT).unwrap();
    assert_eq!(
        c.script.literal_mailboxes(),
        vec!["Archiv/2026".to_owned(), "Work".to_owned()]
    );
    let w = c.script.mailbox_warnings(&TestMailboxes::standard());
    assert_eq!(w.len(), 1);
    assert_eq!(
        w[0].to_string(),
        "line 2, column 10: mailbox \"Archiv/2026\" does not exist; mail will go to the Inbox"
    );
    assert_eq!(w[0].code, Code::UnknownMailbox);
    assert!(c.script.requires("fileinto"));
    assert!(!c.script.requires("vacation"));
}

#[test]
fn compiled_scripts_can_be_shared() {
    fn shareable<T: Send + Sync + 'static>() {}
    shareable::<Compiled>();
    shareable::<Checked>();
}
