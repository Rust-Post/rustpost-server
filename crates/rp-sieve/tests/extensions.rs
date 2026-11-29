//! The extensions beyond A1: the examples of RFC 5229, 5231, 5232 (with
//! variables), 5233, 5173, 5235, 5260, 5429, 5490, 6131, 8579, 9042,
//! encoded-character, and vnd.rustpost.attachment.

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

/// The value a script stores in variable "r", through a fileinto
/// target: `fileinto "${r}"` must give a valid mailbox name.
fn var(script: &str) -> String {
    let o = run_on(
        MESSAGE_A,
        &format!("require [\"variables\", \"vacation\"]; {script} vacation \"${{r}}\";"),
    );
    vacation(&o).reason
}

#[test]
fn every_extension_is_advertised_in_order() {
    assert_eq!(
        Extensions::ALL.names().join(" "),
        "fileinto reject ereject envelope encoded-character imap4flags copy body variables vacation vacation-seconds relational comparator-i;ascii-numeric subaddress date index mailbox mailboxid special-use spamtest vnd.rustpost.attachment"
    );
}

#[test]
fn encoded_character() {
    let script = "require \"encoded-character\";\r\nif header :contains \"Subject\" \"$${hex:24 24}\" {\r\n    discard;\r\n}";
    assert_eq!(
        summary(&run_on(MESSAGE_B, script)),
        ok(vec![Action::Discard], false)
    );
    assert_eq!(summary(&run_on(MESSAGE_A, script)), ok(vec![], true));
    // Without the require the text is literal.
    let literal = "if header :contains \"Subject\" \"${hex:24}\" { discard; }";
    assert_eq!(
        run_on("Subject: costs ${hex:24}\r\n\r\n", literal).actions,
        vec![Action::Discard]
    );
    assert_eq!(
        first_error("require \"encoded-character\";\r\nif header :is \"x\" \"${unicode:DF01}\" {}"),
        (Code::BadEncodedCharacter, 2, 19)
    );
    assert_eq!(
        var("set \"r\" \"${hex:40}\";"),
        "${hex:40}",
        "not decoded without the require"
    );
}

#[test]
fn rfc5229_interpretation_of_strings() {
    let set = "set \"company\" \"ACME\";";
    assert_eq!(var(&format!("{set} set \"r\" \"&%${{}}!\";")), "&%${}!");
    assert_eq!(var(&format!("{set} set \"r\" \"${{doh!}}\";")), "${doh!}");
    assert_eq!(var(&format!("{set} set \"r\" \"[${{full}}]\";")), "[]");
    assert_eq!(var(&format!("{set} set \"r\" \"${{company}}\";")), "ACME");
    assert_eq!(var(&format!("{set} set \"r\" \"${{COMPANY}}\";")), "ACME");
    assert_eq!(
        var(&format!("{set} set \"r\" \"${{BAD${{Company}}\";")),
        "${BADACME"
    );
    assert_eq!(
        var(&format!(
            "{set} set \"r\" \"${{President, ${{Company}} Inc.}}\";"
        )),
        "${President, ACME Inc.}"
    );
    // §3.1: quoting is resolved first.
    assert_eq!(var("set \"foo\" \"F\"; set \"r\" \"${fo\\o}\";"), "F");
    assert_eq!(
        var("set \"foo\" \"F\"; set \"r\" \"${fo\\\\o}\";"),
        "${fo\\o}"
    );
    assert_eq!(var("set \"foo\" \"F\"; set \"r\" \"\\${foo}\";"), "F");
    assert_eq!(var("set \"foo\" \"F\"; set \"r\" \"\\\\${foo}\";"), "\\F");
    assert_eq!(
        var("set \"dollar\" \"$\"; set \"r\" \"regarding ${dollar}{beep}\";"),
        "regarding ${beep}"
    );
    // Encoded characters are decoded before variables.
    let script = "require [\"encoded-character\", \"variables\"];\r\nset \"name\" \"Ethelbert\";\r\nif header :contains \"Subject\" \"dear${hex:20 24 7b 4e}ame}\" { discard; }";
    assert_eq!(
        run_on("Subject: Oh dear Ethelbert!\r\n\r\n", script).actions,
        vec![Action::Discard]
    );
    // The value current when control reaches the statement.
    assert_eq!(
        var("set \"a\" \"1\"; set \"r\" \"${a}\"; set \"a\" \"2\";"),
        "1"
    );
    assert_eq!(
        first_error("require \"variables\"; set \"r\" \"${imap.mailbox}\";").0,
        Code::BadArgument
    );
}

#[test]
fn rfc5229_match_variables() {
    let script = "require [\"fileinto\", \"variables\"];\r\nif header :matches \"List-ID\" \"*<*@*\" {\r\n    fileinto \"INBOX.lists.${2}\"; stop;\r\n}\r\nif header :matches \"Subject\" \"[*] *\" {\r\n    fileinto \"INBOX.lists.${1}\"; stop;\r\n}\r\nif address :matches [\"To\", \"Cc\"] [\"coyote@**.com\",\r\n        \"wile@**.com\"] {\r\n    fileinto \"INBOX.business.${2}\"; stop;\r\n} else {\r\n    fileinto \"INBOX.other.${1}\";\r\n}";
    let o = run_on(
        "List-ID: Sieve list <sieve@ietf.example.org>\r\n\r\n",
        script,
    );
    assert_eq!(summary(&o), ok(vec![fileinto("INBOX.lists.sieve")], false));
    let o = run_on(
        "Subject: [acme-users] [fwd] version 1.0 is out\r\n\r\n",
        script,
    );
    assert_eq!(
        summary(&o),
        ok(vec![fileinto("INBOX.lists.acme-users")], false)
    );
    let o = run_on("To: coyote@ACME.Example.COM\r\n\r\n", script);
    assert_eq!(
        summary(&o),
        ok(vec![fileinto("INBOX.business.ACME.Example")], false)
    );
    // No successful match: no variables (the else branch gets "").
    let o = run_on("To: x@y.example\r\n\r\n", script);
    assert_eq!(summary(&o), ok(vec![fileinto("INBOX.other.")], false));
    // Short-circuit: the second test is never evaluated.
    let v =
        var("if anyof (true, address :domain :matches \"To\" \"*.com\") { set \"r\" \"[${1}]\"; }");
    assert_eq!(v, "[]");
    // ${0} is the whole value; a failed match keeps the earlier variables.
    let v = var(
        "if header :matches \"subject\" \"I have *\" {} if header :matches \"subject\" \"nothing*\" {} set \"r\" \"${0}|${1}|${01}\";",
    );
    assert_eq!(
        v,
        "I have a present for you|a present for you|a present for you"
    );
    assert_eq!(
        first_error("require \"variables\"; set \"r\" \"${10}\";").0,
        Code::BadArgument
    );
}

#[test]
fn rfc5229_set_and_modifiers() {
    let a = "set \"a\" \"juMBlEd lETteRS\";";
    assert_eq!(
        var(&format!("{a} set \"r\" \"${{a}}\";")),
        "juMBlEd lETteRS"
    );
    assert_eq!(var(&format!("{a} set :length \"r\" \"${{a}}\";")), "15");
    assert_eq!(
        var(&format!("{a} set :lower \"r\" \"${{a}}\";")),
        "jumbled letters"
    );
    assert_eq!(
        var(&format!("{a} set :upperfirst \"r\" \"${{a}}\";")),
        "JuMBlEd lETteRS"
    );
    assert_eq!(
        var(&format!("{a} set :upperfirst :lower \"r\" \"${{a}}\";")),
        "Jumbled letters"
    );
    assert_eq!(
        var(&format!("{a} set :lower :upperfirst \"r\" \"${{a}}\";")),
        "Jumbled letters"
    );
    assert_eq!(var("set :quotewildcard \"r\" \"Rock*\";"), "Rock\\*");
    assert_eq!(var("set :quotewildcard \"r\" \"a?b\\\\c\";"), "a\\?b\\\\c");
    assert_eq!(var("set :length \"r\" \"ñandú\";"), "5");
    assert_eq!(var("set :upper \"r\" \"straße\";"), "STRAßE");
    assert_eq!(var("set :lowerfirst \"r\" \"ABC\";"), "aBC");
    let script = "require [\"variables\", \"vacation\"];\r\nset \"honorific\"  \"Mr\";\r\nset \"first_name\" \"Wile\";\r\nset \"last_name\"  \"Coyote\";\r\nset \"vacation\" text:\r\nDear ${HONORIFIC} ${last_name},\r\nI'm out, please leave a message after the meep.\r\n.\r\n;\r\nvacation \"${vacation}\";";
    let v = vacation(&run_on(MESSAGE_A, script));
    assert_eq!(
        v.reason,
        "Dear Mr Coyote,\r\nI'm out, please leave a message after the meep.\r\n"
    );
    // set does not affect the implicit keep.
    assert_eq!(
        run_on(MESSAGE_A, "require \"variables\"; set \"a\" \"b\";").implicit_keep,
        Some(vec![])
    );
    // Long values are cut at 4,096 bytes.
    let long = "x".repeat(5000);
    assert_eq!(
        var(&format!(
            "set \"a\" \"{long}\"; set :length \"r\" \"${{a}}\";"
        )),
        "4096"
    );
    for (script, code) in [
        (
            "set :lower :upper \"a\" \"b\";",
            Code::IncompatibleArguments,
        ),
        ("set :bogus \"a\" \"b\";", Code::UnknownTag),
        ("set \"1\" \"b\";", Code::BadArgument),
        ("set \"a.b\" \"b\";", Code::BadArgument),
        ("set \"${x}\" \"b\";", Code::BadArgument),
        ("set \"a\";", Code::BadArgument),
    ] {
        assert_eq!(
            first_error(&format!("require \"variables\"; {script}")).0,
            code,
            "{script}"
        );
    }
    assert_eq!(first_error("set \"a\" \"b\";").0, Code::MissingRequire);
}

#[test]
fn rfc5229_string_test() {
    let script = "require \"variables\";\r\nset \"state\" \"${state} pending\";\r\nif string :matches \" ${state} \" \"* pending *\" { discard; }";
    assert_eq!(run_on(MESSAGE_A, script).actions, vec![Action::Discard]);
    let count = |sources: &str| {
        let s = format!(
            "require [\"variables\", \"relational\", \"comparator-i;ascii-numeric\"]; if string :count \"eq\" :comparator \"i;ascii-numeric\" {sources} \"2\" {{ discard; }}"
        );
        run_on(MESSAGE_A, &s).actions == vec![Action::Discard]
    };
    assert!(count("[\"a\", \"\", \"b\"]"));
    assert!(!count("[\"a\", \"\"]"));
    // No whitespace stripping.
    assert!(
        run_on(
            MESSAGE_A,
            "require \"variables\"; if string :is \" a\" \"a\" { discard; }"
        )
        .actions
        .is_empty()
    );
}

#[test]
fn too_many_variables() {
    let names = |n: usize| {
        (0..n)
            .map(|i| format!("set \"v{i}\" \"x\";"))
            .collect::<String>()
    };
    assert!(
        compile(
            &format!("require \"variables\"; {}", names(128)),
            Extensions::ALL,
            &CompileLimits::DEFAULT
        )
        .is_ok()
    );
    // A name set twice (in any case) counts once.
    let again = format!(
        "require \"variables\"; {} set \"V0\" \"again\";",
        names(128)
    );
    assert!(compile(&again, Extensions::ALL, &CompileLimits::DEFAULT).is_ok());
    let e = first_error(&format!("require \"variables\"; {}", names(129)));
    assert_eq!(e.0, Code::TooManyVariables);
}

#[test]
fn rfc5232_with_variables() {
    let script = "require [\"imap4flags\", \"variables\", \"fileinto\"];\r\nif header :contains \"from\" \"boss@frobnitzm.example.edu\" {\r\n    setflag \"flagvar\" \"\\\\Flagged\";\r\n    fileinto :flags \"${flagvar}\" \"INBOX.From Boss\";\r\n}";
    let o = run_on("From: boss@frobnitzm.example.edu\r\n\r\n", script);
    assert_eq!(
        summary(&o),
        ok(
            vec![fileinto_flags("INBOX.From Boss", &["\\Flagged"])],
            false
        )
    );

    let script = "require [\"imap4flags\", \"variables\", \"fileinto\"];\r\nif header :contains \"Disposition-Notification-To\"\r\n   \"mel@example.com\" {\r\n    addflag \"flagvar\" \"$MDNRequired\";\r\n}\r\nif header :contains \"from\" \"imap@cac.washington.example.edu\" {\r\n    removeflag \"flagvar\" \"$MDNRequired\";\r\n    fileinto :flags \"${flagvar}\" \"INBOX.imap-list\";\r\n}";
    let both = "Disposition-Notification-To: mel@example.com\r\nFrom: imap@cac.washington.example.edu\r\n\r\n";
    assert_eq!(
        summary(&run_on(both, script)),
        ok(vec![fileinto("INBOX.imap-list")], false)
    );
    // The internal variable is untouched by named variables.
    let o = run_on(
        "Disposition-Notification-To: mel@example.com\r\n\r\n",
        script,
    );
    assert_eq!(o.implicit_keep, Some(vec![]));

    let has = |test: &str| {
        let s = format!(
            "require [\"imap4flags\", \"variables\", \"relational\", \"comparator-i;ascii-numeric\"]; set \"MyVar\" \"NonJunk Junk gnus-forward $Forwarded NotJunk JunkRecorded $Junk $NotJunk\"; set \"MyFlags\" \"A B\"; if {test} {{ discard; }}"
        );
        run_on(MESSAGE_A, &s).actions == vec![Action::Discard]
    };
    for t in [
        "hasflag :contains \"MyVar\" \"Junk\"",
        "hasflag :contains \"MyVar\" \"forward\"",
        "hasflag :contains \"MyVar\" [\"label\", \"forward\"]",
        "hasflag :contains \"MyVar\" [\"junk\", \"forward\"]",
        "hasflag :contains \"MyVar\" \"junk forward\"",
        "hasflag :contains \"MyVar\" \"forward junk\"",
        "hasflag :count \"ge\" :comparator \"i;ascii-numeric\" \"MyFlags\" \"2\"",
    ] {
        assert!(has(t), "{t}");
    }
    assert!(!has("hasflag :contains \"MyVar\" \"label\""));
    assert!(!has("hasflag :contains \"MyVar\" [\"label1\", \"label2\"]"));
    assert!(!has(
        "hasflag :count \"ge\" :comparator \"i;ascii-numeric\" \"MyFlags\" \"3\""
    ));
}

#[test]
fn rfc5231_relational() {
    let msg = "received: from a\r\nreceived: from b\r\nsubject: example\r\nto: foo@example.com, baz@example.com\r\ncc: qux@example.com\r\n\r\n";
    let t = |test: &str| {
        let s = format!(
            "require [\"relational\", \"comparator-i;ascii-numeric\"]; if {test} {{ discard; }}"
        );
        run_on(msg, &s).actions == vec![Action::Discard]
    };
    assert!(t(
        "address :count \"ge\" :comparator \"i;ascii-numeric\" [\"to\", \"cc\"] [\"3\"]"
    ));
    assert!(!t(
        "anyof ( address :count \"ge\" :comparator \"i;ascii-numeric\" [\"to\"] [\"3\"], address :count \"ge\" :comparator \"i;ascii-numeric\" [\"cc\"] [\"3\"] )"
    ));
    assert!(!t(
        "header :count \"ge\" :comparator \"i;ascii-numeric\" [\"received\"] [\"3\"]"
    ));
    assert!(t(
        "header :count \"ge\" :comparator \"i;ascii-numeric\" [\"received\", \"subject\"] [\"3\"]"
    ));
    assert!(!t(
        "header :count \"ge\" :comparator \"i;ascii-numeric\" [\"to\", \"cc\"] [\"3\"]"
    ));
    assert!(
        t("header :value \"gt\" \"subject\" \"EXAMPLD\""),
        ":value with the default comparator"
    );
    assert!(t("header :value \"ne\" \"subject\" \"x\""));
    assert!(!t("header :value \"eq\" \"subject\" \"x\""));

    let script = "require [\"relational\", \"comparator-i;ascii-numeric\", \"fileinto\"];\r\n\r\nif header :value \"lt\" :comparator \"i;ascii-numeric\"\r\n          [\"x-priority\"] [\"3\"]\r\n{\r\n   fileinto \"Priority\";\r\n}\r\n\r\nelsif address :count \"gt\" :comparator \"i;ascii-numeric\"\r\n           [\"to\"] [\"5\"]\r\n{\r\n   # everything with more than 5 recipients in the \"to\" field\r\n   # is considered SPAM\r\n   fileinto \"SPAM\";\r\n}\r\n\r\nelsif address :value \"gt\" :all :comparator \"i;ascii-casemap\"\r\n           [\"from\"] [\"M\"]\r\n{\r\n   fileinto \"From N-Z\";\r\n} else {\r\n   fileinto \"From A-M\";\r\n}\r\n\r\nif allof ( address :count \"eq\" :comparator \"i;ascii-numeric\"\r\n                   [\"to\", \"cc\"] [\"1\"] ,\r\n           address :all :comparator \"i;ascii-casemap\"\r\n                   [\"to\", \"cc\"] [\"me@foo.example.com\"] )\r\n{\r\n   fileinto \"Only me\";\r\n}";
    let names = |o: &Outcome| -> Vec<String> {
        o.actions
            .iter()
            .map(|a| match a {
                Action::FileInto { mailbox, .. } => mailbox.clone(),
                _ => panic!(),
            })
            .collect()
    };
    assert_eq!(
        names(&run_on(
            "X-Priority: 1 (Highest)\r\nFrom: a@b.example\r\n\r\n",
            script
        )),
        vec!["Priority"]
    );
    assert_eq!(
        names(&run_on(
            "X-Priority: 3\r\nTo: a@x, b@x, c@x, d@x, e@x, f@x\r\n\r\n",
            script
        )),
        vec!["SPAM"]
    );
    assert_eq!(
        names(&run_on(
            "From: zed@example.org\r\nTo: me@foo.example.com\r\n\r\n",
            script
        )),
        vec!["From N-Z", "Only me"]
    );
    assert_eq!(
        names(&run_on(
            "From: abe@example.org\r\nTo: me@foo.example.com\r\nCc: x@y.example\r\n\r\n",
            script
        )),
        vec!["From A-M"]
    );
    // Missing X-Priority: no value, so :value is false.
    assert_eq!(
        first_error("require \"relational\"; if header :value \"gte\" \"a\" \"b\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("if header :count \"eq\" \"a\" \"b\" {}").0,
        Code::MissingRequire
    );
    assert_eq!(
        first_error("require \"comparator-i;ascii-numeric\"; if header :contains :comparator \"i;ascii-numeric\" \"a\" \"1\" {}").0,
        Code::BadArgument
    );
}

#[test]
fn rfc5233_subaddress() {
    let script = "require [\"envelope\", \"subaddress\", \"fileinto\"];\r\n\r\nif envelope :user \"to\" \"postmaster\" {\r\n    fileinto \"inbox.postmaster\";\r\n    stop;\r\n}\r\n\r\nif envelope :detail \"to\" \"mta-filters\" {\r\n    fileinto \"inbox.ietf-mta-filters\";\r\n}\r\n\r\nif envelope :detail \"to\" \"foo\" {\r\n    redirect \"ken@example.net\";\r\n}";
    let mut r = Run::new(MESSAGE_A);
    let mut to = |addr: &str| {
        r.to = addr.into();
        summary(&r.run(script))
    };
    assert_eq!(
        to("postmaster@example.com"),
        ok(vec![fileinto("inbox.postmaster")], false)
    );
    assert_eq!(
        to("postmaster+lists@example.com"),
        ok(vec![fileinto("inbox.postmaster")], false)
    );
    assert_eq!(
        to("ken+mta-filters@example.com"),
        ok(vec![fileinto("inbox.ietf-mta-filters")], false)
    );
    assert_eq!(
        to("ken+foo@example.com"),
        ok(vec![redirect("ken@example.net")], false)
    );
    assert_eq!(to("ken@example.com"), ok(vec![], true));
    // An empty detail is "", no separator is no match at all.
    let t = |header: &str, test: &str| {
        !run_on(
            &format!("To: {header}\r\n\r\n"),
            &format!("require \"subaddress\"; if {test} {{ discard; }}"),
        )
        .actions
        .is_empty()
    };
    assert!(t("ken+@example.com", "address :detail :is \"to\" \"\""));
    assert!(!t("ken@example.com", "address :detail :is \"to\" \"\""));
    assert!(!t(
        "ken@example.com",
        "address :detail :contains \"to\" \"\""
    ));
    assert!(t(
        "ken+a+b@example.com",
        "address :detail :is \"to\" \"a+b\""
    ));
    assert!(t("ken+a@example.com", "address :user :is \"to\" \"ken\""));
    assert_eq!(
        first_error("if address :user \"to\" \"ken\" {}").0,
        Code::MissingRequire
    );
}

#[test]
fn rfc5173_body() {
    let mut r =
        Run::new("From: a@b.example\r\nSubject: x\r\n\r\nPlease MAKE MONEY FAST with us.\r\n");
    let b = |r: &Run, test: &str| {
        r.run(&format!(
            "require [\"body\", \"fileinto\"]; if {test} {{ fileinto \"hit\"; }}"
        ))
        .actions
        .len()
            == 1
    };
    assert!(b(&r, "body :raw :contains \"MAKE MONEY FAST\""));
    assert!(
        b(&r, "body :contains \"make money fast\""),
        ":text is the default"
    );
    assert!(b(&r, "body :text :contains \"money\""));
    assert!(
        !b(&r, "body :raw :contains \"Subject\""),
        "the header is not body"
    );
    assert!(b(&r, "body :matches \"*money*\""));
    // A message without a body: every body test is false.
    r.message = TestMessage::parse("From: a@b.example\r\n");
    assert!(!b(&r, "body :raw :contains \"\""));
    // :content selects parts by type.
    r.message = TestMessage::parse("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x--\r\n");
    r.message.parts = vec![
        ("text/plain".into(), "the missile is ready\r\n".into()),
        ("audio/mp3".into(), "ID3".into()),
        ("text/html".into(), "<p>Hello</p>".into()),
    ];
    assert!(b(
        &r,
        "body :content \"text\" :contains [\"missile\", \"coordinates\"]"
    ));
    assert!(b(&r, "body :content \"audio/mp3\" :contains \"\""));
    assert!(!b(&r, "body :content \"image\" :contains \"\""));
    assert!(b(&r, "body :content \"text/html\" :contains \"Hello\""));
    assert!(!b(&r, "body :content \"text/plain\" :contains \"Hello\""));
    // :matches on body does not set match variables.
    let o = r.run("require [\"body\", \"variables\", \"vacation\"]; if header :matches \"content-type\" \"multipart/*;*\" {} if body :content \"text/plain\" :matches \"the * is ready*\" {} vacation \"${1}\";");
    assert_eq!(vacation(&o).reason, "mixed");
    assert_eq!(
        first_error("require \"body\"; if body :raw :text \"x\" {}").0,
        Code::IncompatibleArguments
    );
    assert_eq!(first_error("if body \"x\" {}").0, Code::MissingRequire);
}

#[test]
fn rfc5235_spamtest() {
    let script = "require [\"spamtest\", \"fileinto\", \"relational\", \"comparator-i;ascii-numeric\"];\r\n\r\nif spamtest :value \"eq\" :comparator \"i;ascii-numeric\" \"0\"\r\n{\r\n    fileinto \"INBOX.unclassified\";\r\n}\r\nelsif spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"3\"\r\n{\r\n    fileinto \"INBOX.spam-trap\";\r\n}";
    let mut r = Run::new(MESSAGE_A);
    assert_eq!(
        summary(&r.run(script)),
        ok(vec![fileinto("INBOX.unclassified")], false)
    );
    r.spam = Some(Spam {
        value: 7,
        text: "score=8.1 required=5.0".into(),
    });
    assert_eq!(
        summary(&r.run(script)),
        ok(vec![fileinto("INBOX.spam-trap")], false)
    );
    r.spam = Some(Spam {
        value: 1,
        text: "1 score=0.2 required=5.0".into(),
    });
    assert_eq!(summary(&r.run(script)), ok(vec![], true));
    // The normalized result and its :count.
    let t = |r: &Run, test: &str| {
        !r.run(&format!("require [\"spamtest\", \"relational\", \"comparator-i;ascii-numeric\"]; if {test} {{ discard; }}")).actions.is_empty()
    };
    assert!(t(&r, "spamtest :is \"1 score=0.2 required=5.0\""));
    r.spam = Some(Spam {
        value: 7,
        text: "score=8.1 required=5.0".into(),
    });
    assert!(t(&r, "spamtest :matches \"7 score=*\""));
    assert!(t(
        &r,
        "spamtest :count \"eq\" :comparator \"i;ascii-numeric\" \"1\""
    ));
    // The rule editor's spam condition (docs/sieve.md 5.7).
    assert!(t(
        &r,
        "spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"6\""
    ));
    r.spam = None;
    assert!(t(
        &r,
        "spamtest :count \"eq\" :comparator \"i;ascii-numeric\" \"0\""
    ));
    assert!(t(&r, "spamtest :is \"0\""));
    assert!(!t(
        &r,
        "spamtest :value \"ge\" :comparator \"i;ascii-numeric\" \"6\""
    ));
    assert_eq!(
        first_error("require \"spamtest\"; if spamtest :percent \"50\" {}").0,
        Code::UnknownTag
    );
    let c = compile(
        "require \"spamtest\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap();
    assert!(c.script.requires("spamtest"));
}

#[test]
fn rfc5260_date() {
    let boss = |date: &str| format!("From: boss@example.com\r\nDate: {date}\r\n\r\n");
    let script = "require [\"date\", \"relational\", \"fileinto\"];\r\nif allof(header :is \"from\" \"boss@example.com\",\r\n         date :value \"ge\" :originalzone \"date\" \"hour\" \"09\",\r\n         date :value \"lt\" :originalzone \"date\" \"hour\" \"17\")\r\n{ fileinto \"urgent\"; }";
    assert_eq!(
        run_on(&boss("Tue, 1 Apr 1997 09:06:31 -0800"), script).actions,
        vec![fileinto("urgent")]
    );
    assert_eq!(
        run_on(&boss("Tue, 1 Apr 1997 17:06:31 -0800"), script).actions,
        vec![]
    );
    assert_eq!(run_on(&boss("not a date"), script).actions, vec![]);

    let script = "require [\"date\", \"relational\", \"fileinto\"];\r\nif anyof(date :is \"received\" \"weekday\" \"0\",\r\n         date :is \"received\" \"weekday\" \"6\")\r\n{ fileinto \"weekend\"; }";
    let received = |d: &str| {
        format!(
            "Received: from a by b; {d}\r\nReceived: from c by a; Mon, 1 Dec 2025 10:00:00 +0000\r\n\r\n"
        )
    };
    assert_eq!(
        run_on(&received("Sat, 29 Nov 2025 10:00:00 +0000"), script).actions,
        vec![fileinto("weekend")]
    );
    assert_eq!(
        run_on(&received("Fri, 28 Nov 2025 10:00:00 +0000"), script).actions,
        vec![]
    );

    // Zones: the server's by default, a fixed one, or the original.
    let mut r = Run::new("Date: Fri, 28 Nov 2025 23:30:00 +0000\r\n\r\n");
    let part = |r: &Run, args: &str| {
        let o = r.run(&format!("require [\"date\", \"variables\", \"vacation\"]; if date :matches {args} \"*\" {{ vacation \"${{1}}\"; }}"));
        vacation(&o).reason
    };
    assert_eq!(part(&r, "\"date\" \"date\""), "2025-11-28");
    assert_eq!(part(&r, ":zone \"+0100\" \"date\" \"date\""), "2025-11-29");
    assert_eq!(part(&r, ":zone \"+0100\" \"date\" \"zone\""), "+0100");
    assert_eq!(part(&r, ":originalzone \"date\" \"zone\""), "+0000");
    assert_eq!(part(&r, "\"date\" \"iso8601\""), "2025-11-28T23:30:00Z");
    assert_eq!(
        part(&r, ":zone \"-0500\" \"date\" \"iso8601\""),
        "2025-11-28T18:30:00-05:00"
    );
    assert_eq!(
        part(&r, "\"date\" \"std11\""),
        "Fri, 28 Nov 2025 23:30:00 +0000"
    );
    assert_eq!(part(&r, "\"date\" \"julian\""), "61007");
    assert_eq!(part(&r, "\"date\" \"time\""), "23:30:00");
    assert_eq!(part(&r, "\"date\" \"year\""), "2025");
    assert_eq!(part(&r, "\"date\" \"month\""), "11");
    assert_eq!(part(&r, "\"date\" \"day\""), "28");
    assert_eq!(part(&r, "\"date\" \"minute\""), "30");
    assert_eq!(part(&r, "\"date\" \"second\""), "00");
    assert_eq!(part(&r, "\"date\" \"weekday\""), "5");
    r.zone = jiff::tz::TimeZone::fixed(jiff::tz::Offset::from_seconds(9 * 3600).unwrap());
    assert_eq!(part(&r, "\"date\" \"date\""), "2025-11-29");
    assert_eq!(part(&r, "\"date\" \"zone\""), "+0900");

    let count = |r: &Run, msg_date: Option<&str>| {
        let mut r2 =
            Run::new(&msg_date.map_or("X: y\r\n\r\n".to_owned(), |d| format!("Date: {d}\r\n\r\n")));
        r2.zone = r.zone.clone();
        r2.run("require [\"date\", \"relational\", \"comparator-i;ascii-numeric\"]; if date :count \"eq\" :comparator \"i;ascii-numeric\" \"date\" \"year\" \"1\" { discard; }").actions.len()
    };
    assert_eq!(count(&r, Some("1 Jan 2020 00:00 +0000")), 1);
    assert_eq!(count(&r, Some("31 Feb 2020 00:00 +0000")), 0);
    assert_eq!(count(&r, None), 0);

    for (script, code) in [
        (
            "if date :zone \"+01:00\" \"date\" \"date\" \"x\" {}",
            Code::BadArgument,
        ),
        (
            "if date :zone \"+0100\" :originalzone \"date\" \"date\" \"x\" {}",
            Code::IncompatibleArguments,
        ),
        ("if date \"date\" \"fortnight\" \"x\" {}", Code::BadArgument),
        ("if date \"date\" \"year\" {}", Code::BadArgument),
        (
            "if currentdate :originalzone \"year\" \"x\" {}",
            Code::UnknownTag,
        ),
    ] {
        assert_eq!(
            first_error(&format!("require \"date\"; {script}")).0,
            code,
            "{script}"
        );
    }
}

#[test]
fn rfc5260_currentdate() {
    // The context's now is Saturday 2026-11-28 09:00:00 UTC.
    let mut r = Run::new(MESSAGE_A);
    let script = "require [\"date\", \"relational\"];\r\nif anyof(currentdate :is \"weekday\" \"0\",\r\n         currentdate :is \"weekday\" \"6\",\r\n         currentdate :value \"lt\" \"hour\" \"09\",\r\n         currentdate :value \"ge\" \"hour\" \"17\")\r\n{ redirect \"pager@example.com\"; }";
    assert_eq!(r.run(script).actions, vec![redirect("pager@example.com")]);
    r.now = jiff::Timestamp::from_second(1_795_856_400 - 86_400).unwrap(); // Friday 09:00
    assert_eq!(r.run(script).actions, vec![]);
    r.now = jiff::Timestamp::from_second(1_795_856_400 - 86_400 - 3600).unwrap(); // Friday 08:00
    assert_eq!(r.run(script).actions, vec![redirect("pager@example.com")]);

    let script = "require [\"date\", \"relational\", \"vacation\"];\r\nif allof(currentdate :value \"ge\" \"date\" \"2026-11-28\",\r\n         currentdate :value \"le\" \"date\" \"2026-12-05\")\r\n{ vacation :days 7  \"I'm away during the first week in December.\"; }";
    r.now = jiff::Timestamp::from_second(1_795_856_400).unwrap();
    assert_eq!(r.run(script).actions.len(), 1);
    r.now = jiff::Timestamp::from_second(1_795_856_400 - 86_400).unwrap();
    assert_eq!(r.run(script).actions.len(), 0);

    r.now = jiff::Timestamp::from_second(1_795_856_400).unwrap();
    let script = "require [\"date\", \"variables\", \"fileinto\"];\r\nif currentdate :matches \"month\" \"*\" { set \"month\" \"${1}\"; }\r\nif currentdate :matches \"year\"  \"*\" { set \"year\"  \"${1}\"; }\r\nfileinto \"${month}-${year}\";";
    assert_eq!(r.run(script).actions, vec![fileinto("11-2026")]);
    let script = "require [\"date\", \"variables\", \"vacation\"]; if currentdate :zone \"-1000\" :matches \"std11\" \"*\" { vacation \"${0}\"; }";
    assert_eq!(
        vacation(&r.run(script)).reason,
        "Fri, 27 Nov 2026 23:00:00 -1000"
    );
}

#[test]
fn rfc5260_index() {
    let msg = "Received: from c by d; Tue, 27 Feb 2007 10:00:00 -0500\r\nReceived: from b by c; Mon, 26 Feb 2007 10:00:00 -0500\r\nReceived: from a by b; Sun, 25 Feb 2007 10:00:00 -0500\r\nTo: first@example.com\r\nTo: second@example.com, third@example.com\r\n\r\n";
    let script = "require [\"date\", \"relational\", \"index\"];\r\nif date :value \"gt\" :index 2 :zone \"-0500\" \"received\"\r\n        \"iso8601\" \"2007-02-26T09:00:00-05:00\"\r\n{ redirect \"aftercutoff@example.org\"; }";
    assert_eq!(
        run_on(msg, script).actions,
        vec![redirect("aftercutoff@example.org")]
    );
    let t = |test: &str| {
        !run_on(
            msg,
            &format!("require [\"index\", \"date\"]; if {test} {{ discard; }}"),
        )
        .actions
        .is_empty()
    };
    assert!(t("header :index 1 :contains \"received\" \"from c\""));
    assert!(t("header :index 1 :last :contains \"received\" \"from a\""));
    assert!(!t("header :index 4 :contains \"received\" \"\""));
    assert!(t("address :index 2 :is \"to\" \"third@example.com\""));
    assert!(!t("address :index 1 :is \"to\" \"third@example.com\""));
    assert!(t(
        "address :index 1 :last :is \"to\" \"second@example.com\""
    ));
    assert!(t("date :index 3 \"received\" \"day\" \"25\""));
    assert!(t("date :index 1 :last \"received\" \"day\" \"25\""));
    // Several names are counted in the order given.
    assert!(t(
        "header :index 4 :is [\"received\", \"to\"] \"first@example.com\""
    ));
    assert_eq!(
        first_error("require \"index\"; if header :last \"a\" \"b\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("require \"index\"; if header :index 0 \"a\" \"b\" {}").0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("if header :index 1 \"a\" \"b\" {}").0,
        Code::MissingRequire
    );
}

#[test]
fn rfc5429_reject_and_ereject() {
    let script = "require [\"ereject\"];\r\n\r\nif address \"from\" \"someone@example.com\" {\r\n    ereject \"I no longer accept mail from this address\";\r\n}";
    let o = run_on("From: someone@example.com\r\n\r\n", script);
    assert_eq!(
        summary(&o),
        ok(
            vec![Action::Reject {
                reason: "I no longer accept mail from this address".into(),
                extended: true
            }],
            false
        )
    );

    let script = "require [\"reject\"];\r\n\r\nif header :contains \"from\" \"coyote@desert.example.org\" {\r\n    reject text:\r\nI am not taking mail from you, and I don't\r\nwant your birdseed, either!\r\n.\r\n    ;\r\n}";
    let o = run_on(MESSAGE_A, script);
    assert_eq!(
        summary(&o),
        ok(
            vec![Action::Reject {
                reason:
                    "I am not taking mail from you, and I don't\r\nwant your birdseed, either!\r\n"
                        .into(),
                extended: false
            }],
            false
        )
    );

    let script = "require [\"ereject\", \"spamtest\", \"fileinto\",\r\n         \"comparator-i;ascii-numeric\", \"relational\"];\r\n\r\nif spamtest :value \"ge\"\r\n            :comparator \"i;ascii-numeric\" \"6\" {\r\n    ereject text:\r\nAntiSpam engine thinks your message is spam.\r\nIt is therefore being refused.\r\nPlease call 1-900-PAY-US if you want to reach us.\r\n.\r\n    ;\r\n} elsif spamtest :value \"ge\"\r\n                 :comparator \"i;ascii-numeric\" \"4\" {\r\n    fileinto \"Suspect\";\r\n}";
    let mut r = Run::new(MESSAGE_A);
    r.spam = Some(Spam {
        value: 9,
        text: String::new(),
    });
    assert!(matches!(
        &r.run(script).actions[..],
        [Action::Reject { extended: true, .. }]
    ));
    r.spam = Some(Spam {
        value: 4,
        text: String::new(),
    });
    assert_eq!(r.run(script).actions, vec![fileinto("Suspect")]);

    let mut r = Run::new(MESSAGE_A);
    r.message.size = Some(200 * 1024);
    let script = "require [\"reject\"];\r\n\r\nif size :over 100K {\r\n    reject text:\r\nYour message is too big.  If you want to send me a big attachment,\r\nput it on a public web site and send me a URL.\r\n.\r\n    ;\r\n}";
    assert!(matches!(
        &r.run(script).actions[..],
        [Action::Reject {
            extended: false,
            ..
        }]
    ));

    // Compatibility (docs/sieve.md 3.1).
    let err = |s: &str| {
        run_on(
            MESSAGE_A,
            &format!("require [\"reject\", \"ereject\", \"vacation\", \"fileinto\"]; {s}"),
        )
        .error
        .map(|e| e.code)
    };
    assert_eq!(
        err("reject \"a\"; reject \"b\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("reject \"a\"; ereject \"b\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("reject \"a\"; vacation \"b\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("vacation \"b\"; ereject \"a\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("keep; reject \"a\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("reject \"a\"; fileinto \"x\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(
        err("reject \"a\"; redirect \"a@example.org\";"),
        Some(RuntimeCode::IncompatibleActions)
    );
    assert_eq!(err("reject \"a\"; discard;"), None);
    assert_eq!(err("if false { reject \"a\"; } keep;"), None);
    // MDN-based reject with mailbox, RFC 5490's example.
    let script = "require [\"fileinto\", \"reject\", \"mailbox\"];\r\nif mailboxexists \"Partners\" {\r\n   fileinto \"Partners\";\r\n} else {\r\n   reject \"This message was not accepted by the Mailstore\";\r\n}";
    let mut r = Run::new(MESSAGE_A);
    assert_eq!(r.run(script).actions, vec![fileinto("Partners")]);
    r.mailboxes.names.retain(|n| n != "Partners");
    assert!(matches!(
        &r.run(script).actions[..],
        [Action::Reject { .. }]
    ));
}

#[test]
fn rfc5490_mailbox() {
    let mut r = Run::new(MESSAGE_A);
    let t = |r: &Run, test: &str| {
        !r.run(&format!("require \"mailbox\"; if {test} {{ discard; }}"))
            .actions
            .is_empty()
    };
    assert!(t(&r, "mailboxexists \"Work\""));
    assert!(t(&r, "mailboxexists [\"Work\", \"INBOX\"]"));
    assert!(!t(&r, "mailboxexists [\"Work\", \"Nope\"]"));
    r.mailboxes.names.clear();
    assert!(!t(&r, "mailboxexists \"Work\""));
    let o = r.run("require [\"fileinto\", \"mailbox\"]; fileinto :create \"New/Folder\";");
    assert_eq!(
        o.actions,
        vec![Action::from(ActionParts {
            create: true,
            ..fileinto_parts("New/Folder")
        })]
    );
    assert_eq!(
        first_error("require \"fileinto\"; fileinto :create \"x\";").0,
        Code::MissingRequire
    );
    // :create targets are never reported as unknown.
    let c = compile(
        "require [\"fileinto\", \"mailbox\"]; fileinto :create \"New\"; fileinto \"Other\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap();
    assert_eq!(c.script.literal_mailboxes(), vec!["Other".to_owned()]);
    assert_eq!(
        c.script.mailbox_warnings(&TestMailboxes::default()).len(),
        1
    );
}

fn fileinto_parts(mailbox: &str) -> ActionParts {
    ActionParts {
        mailbox: mailbox.into(),
        mailbox_id: None,
        special_use: None,
        create: false,
        copy: false,
        flags: vec![],
    }
}

/// Struct-update helper for `Action::FileInto` in assertions.
struct ActionParts {
    mailbox: String,
    mailbox_id: Option<String>,
    special_use: Option<String>,
    create: bool,
    copy: bool,
    flags: Vec<String>,
}

#[test]
fn rfc8579_special_use() {
    let r = Run::new(MESSAGE_A);
    let o = r.run("require \"fileinto\";\r\nrequire \"special-use\";\r\n\r\nfileinto :specialuse \"\\\\Junk\" \"Spam\";");
    assert_eq!(
        o.actions,
        vec![Action::from(ActionParts {
            special_use: Some("\\Junk".into()),
            ..fileinto_parts("Spam")
        })]
    );
    let o = r.run("require \"fileinto\";\r\nrequire \"special-use\";\r\nrequire \"mailbox\";\r\n\r\nfileinto :specialuse \"\\\\Junk\" :create \"Spam\";");
    assert_eq!(
        o.actions,
        vec![Action::from(ActionParts {
            special_use: Some("\\Junk".into()),
            create: true,
            ..fileinto_parts("Spam")
        })]
    );
    let t = |test: &str| {
        !r.run(&format!(
            "require \"special-use\"; if {test} {{ discard; }}"
        ))
        .actions
        .is_empty()
    };
    assert!(t("specialuse_exists \"\\\\Junk\""));
    assert!(t("specialuse_exists [\"\\\\Junk\", \"\\\\Trash\"]"));
    assert!(!t("specialuse_exists \"\\\\Sent\""));
    assert!(t("specialuse_exists \"Junk\" \"\\\\Junk\""));
    assert!(!t("specialuse_exists \"Work\" \"\\\\Junk\""));
    assert_eq!(
        first_error(
            "require [\"fileinto\", \"special-use\"]; fileinto :specialuse \"Junk\" \"x\";"
        )
        .0,
        Code::BadArgument
    );
    assert_eq!(
        first_error("require \"special-use\"; if specialuse_exists \"Junk\" {}").0,
        Code::BadArgument
    );
    // A warning only when neither the attribute nor the name is found.
    let c = compile("require [\"fileinto\", \"special-use\"]; fileinto :specialuse \"\\\\Junk\" \"Spam\"; fileinto :specialuse \"\\\\Sent\" \"Sent\";", Extensions::ALL, &CompileLimits::DEFAULT).unwrap();
    let w = c.script.mailbox_warnings(&TestMailboxes::standard());
    assert_eq!(w.len(), 1);
    assert!(w[0].message.contains("\"Sent\""));
}

#[test]
fn rfc9042_mailboxid() {
    let r = Run::new("From: coyote@desert.example.org\r\n\r\n");
    let script = "require \"fileinto\";\r\nrequire \"mailboxid\";\r\n\r\nif header :contains [\"from\"] \"coyote\" {\r\n    fileinto :mailboxid \"F6352ae03-b7f5-463c-896f-d8b48ee3\"\r\n             \"INBOX.harassment\";\r\n}";
    assert_eq!(
        r.run(script).actions,
        vec![Action::from(ActionParts {
            mailbox_id: Some("F6352ae03-b7f5-463c-896f-d8b48ee3".into()),
            ..fileinto_parts("INBOX.harassment")
        })]
    );
    let script = "require \"fileinto\";\r\nrequire \"mailboxid\";\r\nrequire \"mailbox\";\r\n\r\nfileinto :mailboxid \"Fnosuch\"\r\n         :create\r\n         \"INBOX.no-such-folder\";";
    assert_eq!(
        r.run(script).actions,
        vec![Action::from(ActionParts {
            mailbox_id: Some("Fnosuch".into()),
            create: true,
            ..fileinto_parts("INBOX.no-such-folder")
        })]
    );
    let script = "require \"fileinto\";\r\nrequire \"mailboxid\";\r\n\r\nif header :contains [\"from\"] \"coyote\" {\r\n    if mailboxidexists \"M12\" {\r\n        fileinto :mailboxid \"M12\"\r\n                            \"INBOX.name.will.not.be.used\";\r\n    } else {\r\n        fileinto \"INBOX.harassment\";\r\n    }\r\n}";
    assert_eq!(
        r.run(script).actions,
        vec![Action::from(ActionParts {
            mailbox_id: Some("M12".into()),
            ..fileinto_parts("INBOX.name.will.not.be.used")
        })]
    );
    assert_eq!(
        r.run(&script.replace("M12", "M99")).actions,
        vec![fileinto("INBOX.harassment")]
    );
    assert_eq!(
        first_error("require [\"fileinto\", \"mailboxid\", \"special-use\"]; fileinto :mailboxid \"M1\" :specialuse \"\\\\Junk\" \"x\";").0,
        Code::IncompatibleArguments
    );
    // A literal id that exists silences the warning for a missing name.
    let c = compile(
        "require [\"fileinto\", \"mailboxid\"]; fileinto :mailboxid \"M12\" \"Renamed\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap();
    assert!(
        c.script
            .mailbox_warnings(&TestMailboxes::standard())
            .is_empty()
    );
}

impl From<ActionParts> for Action {
    fn from(p: ActionParts) -> Action {
        Action::FileInto {
            mailbox: p.mailbox,
            mailbox_id: p.mailbox_id,
            special_use: p.special_use,
            create: p.create,
            copy: p.copy,
            flags: p.flags,
        }
    }
}

#[test]
fn rfc6131_vacation_seconds() {
    let script = "require [\"vacation-seconds\"];\r\nvacation :addresses [\"tjs@example.edu\", \"ts4z@landru.example.edu\"]\r\n         :seconds 1800\r\n         \"I am in a meeting, and do not have access to email.\";";
    // 1800 is below the minimum of 3600.
    assert_eq!(vacation(&run_on(MESSAGE_A, script)).interval_seconds, 3600);
    assert_eq!(warnings(script)[0].code, Code::VacationClamped);
    let script = "require [\"vacation-seconds\"];\r\n\r\nvacation :handle \"auto-resp\" :seconds 0\r\n    \"Your request has been received.  A service\r\n     representative will contact you as soon as\r\n     possible, usually within one business day.\";";
    assert_eq!(vacation(&run_on(MESSAGE_A, script)).interval_seconds, 3600);
    let s = |n: u64| {
        vacation(&run_on(
            MESSAGE_A,
            &format!("require \"vacation-seconds\"; vacation :seconds {n} \"x\";"),
        ))
        .interval_seconds
    };
    assert_eq!(s(7200), 7200);
    assert_eq!(s(2_592_000), 2_592_000);
    assert_eq!(s(2_147_483_647), 2_592_000);
    assert_eq!(
        first_error("require \"vacation-seconds\"; vacation :days 1 :seconds 3600 \"x\";").0,
        Code::IncompatibleArguments
    );
    // "vacation-seconds" implies "vacation".
    let c = compile(
        "require \"vacation-seconds\";",
        Extensions::ALL,
        &CompileLimits::DEFAULT,
    )
    .unwrap();
    assert!(c.script.requires("vacation"));
    let policy = Extensions::ALL.without("vacation");
    assert!(
        compile(
            "require \"vacation-seconds\";",
            policy,
            &CompileLimits::DEFAULT
        )
        .is_err()
    );
}

#[test]
fn variables_in_vacation_are_not_tracked_expanded() {
    let script = "require [\"vacation\", \"variables\"];\r\nif header :matches \"subject\" \"*\" {\r\n    vacation :subject \"Automatic response to: ${1}\"\r\n             \"I'm away -- send mail to foo in my absence\";\r\n}";
    let a = vacation(&run_on("Subject: one\r\n\r\n", script));
    let b = vacation(&run_on("Subject: two\r\n\r\n", script));
    assert_eq!(a.subject.as_deref(), Some("Automatic response to: one"));
    assert_eq!(b.subject.as_deref(), Some("Automatic response to: two"));
    assert_eq!(a.identity, b.identity);
}

#[test]
fn rustpost_attachment() {
    let mut r = Run::new(MESSAGE_A);
    let script = "require [\"vnd.rustpost.attachment\", \"fileinto\"]; if hasattachment { fileinto \"Files\"; }";
    assert_eq!(r.run(script).actions, vec![]);
    r.message.attachment = true;
    assert_eq!(r.run(script).actions, vec![fileinto("Files")]);
    assert_eq!(first_error("if hasattachment {}").0, Code::MissingRequire);
    assert_eq!(
        first_error("require \"vnd.rustpost.attachment\"; if hasattachment \"x\" {}").0,
        Code::BadArgument
    );
}

#[test]
fn compile_run_refuses_actions_for_stored_mail() {
    let check = |s: &str| compile_run(s, Extensions::ALL, &CompileLimits::DEFAULT);
    assert!(check("require [\"fileinto\", \"imap4flags\", \"mailboxid\"]; if header :contains \"List-Id\" \"x\" { addflag \"\\\\Seen\"; fileinto :mailboxid \"M12\" \"News\"; }").is_ok());
    for (s, column) in [
        ("redirect \"a@example.org\";", 1),
        ("require \"vacation\"; vacation \"x\";", 21),
        ("require \"reject\"; reject \"x\";", 19),
        ("require \"ereject\"; ereject \"x\";", 20),
        (
            "require [\"fileinto\", \"mailbox\"]; fileinto :create \"x\";",
            43,
        ),
    ] {
        let e = check(s).unwrap_err();
        assert_eq!(
            (e[0].code, e[0].column),
            (Code::NotAllowedInRun, column),
            "{s}"
        );
        assert_eq!(e[0].code.as_str(), "not_allowed_in_run");
    }
}
