use super::*;
use crate::decode::{Decoder, Event};
use crate::{SeqSet, Tagged};
use imap_codec::CommandCodec;

/// What imap-codec makes of a whole message, through `decode`'s mapping.
fn codec(message: &[u8]) -> Option<Command> {
    let (rest, command) =
        imap_codec::decode::Decoder::decode(&CommandCodec::default(), message).ok()?;
    if !rest.is_empty() {
        return None;
    }
    crate::decode::convert(command.body)
}

/// What this module makes of it, whether it uses an extension or not.
fn ours(message: &[u8]) -> Option<Command> {
    read(message).map(|(command, _)| command)
}

fn shown(message: &[u8]) -> String {
    message.escape_ascii().to_string()
}

/// Both parsers give the same command, and neither refuses it.
fn agree(message: &[u8]) {
    let expected = codec(message);
    assert!(expected.is_some(), "imap-codec refused {}", shown(message));
    assert_eq!(ours(message), expected, "{}", shown(message));
    // Read by imap-codec, so not taken from here.
    assert_eq!(parse(message), None, "{}", shown(message));
}

/// The events a decoder gives for `input`, in one piece.
fn events(input: &[u8]) -> Vec<Event> {
    let mut decoder = Decoder::new(64 * 1024);
    decoder.push(input);
    std::iter::from_fn(|| decoder.next_event()).collect()
}

/// The command a decoder gives for `input`, after any continuations.
fn command(input: &[u8]) -> Command {
    let got = events(input);
    match got.as_slice() {
        [continuations @ .., Event::Command(Tagged { command, .. })]
            if continuations
                .iter()
                .all(|event| *event == Event::SendContinuation) =>
        {
            command.clone()
        }
        _ => panic!("{}: {got:?}", shown(input)),
    }
}

fn is_bad(input: &[u8]) -> bool {
    matches!(events(input).last(), Some(Event::Bad { .. }))
}

fn search(keys: Vec<SearchKey>, uid: bool, ret: Option<SearchReturn>) -> Command {
    Command::Search {
        charset: None,
        keys,
        uid,
        ret,
    }
}

fn ret(edit: impl FnOnce(&mut SearchReturn)) -> Option<SearchReturn> {
    let mut ret = SearchReturn::default();
    edit(&mut ret);
    Some(ret)
}

fn not(key: SearchKey) -> SearchKey {
    SearchKey::Not(Box::new(key))
}

fn or(a: SearchKey, b: SearchKey) -> SearchKey {
    SearchKey::Or(Box::new(a), Box::new(b))
}

fn set(ranges: &[(u32, u32)]) -> NumSet {
    NumSet(
        ranges
            .iter()
            .map(|&(a, b)| (Bound::Value(a), Bound::Value(b)))
            .collect(),
    )
}

/// Days since 1970-01-01 of 1-Feb-1994, 1-Jan-2004, 28-Oct-2006 and
/// 12-Feb-2006.
const FEB_1994: i64 = 8797;
const JAN_2004: i64 = 12418;
const OCT_2006: i64 = 13449;
const FEB_2006: i64 = 13191;

#[test]
fn reads_every_existing_search_case_as_imap_codec_does() {
    for (key, _) in crate::decode::tests::rfc3501_search_keys() {
        for head in ["a SEARCH", "a UID SEARCH", "t1 uid search CHARSET UTF-8"] {
            agree(format!("{head} {key}\r\n").as_bytes());
            agree(format!("{head} ALL {key} (NOT {key})\r\n").as_bytes());
        }
    }
    for message in crate::decode::tests::SEARCH_COMMANDS {
        // One of them is BAD for both: a search string that is not UTF-8.
        assert_eq!(ours(message), codec(message), "{}", shown(message));
        assert_eq!(parse(message), None, "{}", shown(message));
    }
}

#[test]
fn the_dates_days_of_the_examples() {
    let days = |input: &str| match ours(format!("a SEARCH SINCE {input}\r\n").as_bytes()) {
        Some(Command::Search { keys, .. }) => keys,
        other => panic!("{input}: {other:?}"),
    };
    assert_eq!(days("1-Feb-1994"), vec![SearchKey::Since(FEB_1994)]);
    assert_eq!(days("01-jan-2004"), vec![SearchKey::Since(JAN_2004)]);
    assert_eq!(days("\"28-OCT-2006\""), vec![SearchKey::Since(OCT_2006)]);
    assert_eq!(days("12-Feb-2006"), vec![SearchKey::Since(FEB_2006)]);
}

/// RFC 9051 6.4.4's examples, which are also RFC 4731's (3.1), with the
/// MODSEQ ones of RFC 4731 3.2.
#[test]
fn reads_the_result_options_of_rfc_9051_and_rfc_4731() {
    let smith = vec![
        SearchKey::Flagged,
        SearchKey::Since(FEB_1994),
        not(SearchKey::From("Smith".into())),
    ];
    assert_eq!(
        command(b"A282 SEARCH RETURN (MIN COUNT) FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"\r\n"),
        search(
            smith.clone(),
            false,
            ret(|r| {
                r.min = true;
                r.count = true;
            })
        )
    );
    // An empty list means ALL.
    assert_eq!(
        command(b"A283 SEARCH RETURN () FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"\r\n"),
        search(smith, false, ret(|r| r.all = true))
    );
    assert_eq!(
        command(b"A284 SEARCH RETURN (MIN) UNSEEN\r\n"),
        search(vec![SearchKey::Unseen], false, ret(|r| r.min = true))
    );
    assert_eq!(
        command(b"A285 UID SEARCH RETURN (MIN MAX) 1:5000\r\n"),
        search(
            vec![SearchKey::Seq(set(&[(1, 5000)]))],
            true,
            ret(|r| {
                r.min = true;
                r.max = true;
            })
        )
    );
    assert_eq!(
        command(b"A286 SEARCH RETURN (COUNT) DELETED\r\n"),
        search(vec![SearchKey::Deleted], false, ret(|r| r.count = true))
    );
    for (options, expected) in [
        ("(MIN)", ret(|r| r.min = true)),
        ("(MAX)", ret(|r| r.max = true)),
        (
            "(MIN MAX)",
            ret(|r| {
                r.min = true;
                r.max = true;
            }),
        ),
        (
            "(MIN COUNT)",
            ret(|r| {
                r.min = true;
                r.count = true;
            }),
        ),
    ] {
        let line =
            format!("a1 SEARCH RETURN {options} MODSEQ \"/flags/\\\\draft\" all 620162338\r\n");
        assert_eq!(
            command(line.as_bytes()),
            search(vec![SearchKey::ModSeq(620_162_338)], false, expected),
            "{line}"
        );
    }
    // Without RETURN, RFC 9051's examples are imap-codec's to read.
    agree(b"A284 SEARCH TEXT \"string not in mailbox\"\r\n");
    agree("A285 SEARCH CHARSET UTF-8 TEXT {12}\r\nотпуск\r\n".as_bytes());
    assert_eq!(
        command("A285 SEARCH CHARSET UTF-8 TEXT {12}\r\nотпуск\r\n".as_bytes()),
        Command::Search {
            charset: Some("UTF-8".into()),
            keys: vec![SearchKey::Text("отпуск".into())],
            uid: false,
            ret: None,
        }
    );
}

/// RFC 5182's examples, which are RFC 9051 6.4.4.4's.
#[test]
fn reads_the_saved_result_of_rfc_5182() {
    let save = || ret(|r| r.save = true);
    let smith = |day| vec![SearchKey::Since(day), not(SearchKey::From("Smith".into()))];
    assert_eq!(
        command(b"A282 SEARCH RETURN (SAVE) FLAGGED SINCE 1-Feb-1994 NOT FROM \"Smith\"\r\n"),
        search(
            [vec![SearchKey::Flagged], smith(FEB_1994)].concat(),
            false,
            save()
        )
    );
    assert_eq!(
        command(b"A300 SEARCH RETURN (SAVE) SINCE 1-Jan-2004 NOT FROM \"Smith\"\r\n"),
        search(smith(JAN_2004), false, save())
    );
    // `UID $` and `$` name the same messages.
    for line in [
        "A301 UID SEARCH UID $ SMALLER 4096\r\n",
        "A301 UID SEARCH $ SMALLER 4096\r\n",
    ] {
        assert_eq!(
            command(line.as_bytes()),
            search(vec![SearchKey::Saved, SearchKey::Smaller(4096)], true, None),
            "{line}"
        );
    }
    let either = || {
        SearchKey::And(vec![or(
            SearchKey::Saved,
            SearchKey::Seq(set(&[(1, 1), (3000, 3021)])),
        )])
    };
    for literal in ["{8}", "{8+}"] {
        let line =
            format!("P283 SEARCH CHARSET UTF-8 (OR $ 1,3000:3021) TEXT {literal}\r\nмать\r\n");
        assert_eq!(
            command(line.as_bytes()),
            Command::Search {
                charset: Some("UTF-8".into()),
                keys: vec![either(), SearchKey::Text("мать".into())],
                uid: false,
                ret: None,
            },
            "{line}"
        );
    }
    // The charset is the session's to refuse (with NO [BADCHARSET]).
    assert_eq!(
        command(
            b"B283 SEARCH RETURN (SAVE) CHARSET KOI8-R (OR $ 1,3000:3021) TEXT {4}\r\nXXXX\r\n"
        ),
        Command::Search {
            charset: Some("KOI8-R".into()),
            keys: vec![either(), SearchKey::Text("XXXX".into())],
            uid: false,
            ret: save(),
        }
    );
    assert_eq!(
        command(b"E282 SEARCH RETURN (SAVE) SINCE 28-Oct-2006 NOT FROM \"Eric\"\r\n"),
        search(
            vec![
                SearchKey::Since(OCT_2006),
                not(SearchKey::From("Eric".into()))
            ],
            false,
            save()
        )
    );
    assert_eq!(
        command(b"F282 SEARCH RETURN (SAVE) KEYWORD $Junk\r\n"),
        search(vec![SearchKey::Keyword("$junk".into())], false, save())
    );
    assert_eq!(
        command(b"G283 SEARCH RETURN (ALL) SINCE 28-Oct-2006 FROM \"Eric\"\r\n"),
        search(
            vec![SearchKey::Since(OCT_2006), SearchKey::From("Eric".into())],
            false,
            ret(|r| r.all = true)
        )
    );
    let since = || {
        vec![
            SearchKey::Since(FEB_2006),
            not(SearchKey::From("Smith".into())),
        ]
    };
    for (options, expected) in [
        ("(ALL)", ret(|r| r.all = true)),
        (
            "(ALL SAVE)",
            ret(|r| {
                r.all = true;
                r.save = true;
            }),
        ),
        (
            "(SAVE MIN)",
            ret(|r| {
                r.save = true;
                r.min = true;
            }),
        ),
        (
            "(MAX SAVE MIN)",
            ret(|r| {
                r.max = true;
                r.save = true;
                r.min = true;
            }),
        ),
        (
            "(MAX SAVE MIN COUNT)",
            ret(|r| {
                r.max = true;
                r.save = true;
                r.min = true;
                r.count = true;
            }),
        ),
        (
            "(all save min)",
            ret(|r| {
                r.all = true;
                r.save = true;
                r.min = true;
            }),
        ),
    ] {
        let line = format!("C286 SEARCH RETURN {options} SINCE 12-Feb-2006 NOT FROM \"Smith\"\r\n");
        assert_eq!(
            command(line.as_bytes()),
            search(since(), false, expected),
            "{line}"
        );
    }
}

#[test]
fn reads_the_saved_result_as_the_set_of_other_commands() {
    let Command::Fetch {
        set: saved,
        items,
        uid,
        ..
    } = command(b"A283 FETCH $ (UID INTERNALDATE FLAGS RFC822.HEADER)\r\n")
    else {
        panic!()
    };
    assert_eq!((saved, items.len(), uid), (SeqSet::Saved, 4, false));
    assert!(matches!(
        command(b"a UID FETCH $ (FLAGS) (CHANGEDSINCE 12345 VANISHED)\r\n"),
        Command::Fetch {
            set: SeqSet::Saved,
            uid: true,
            changed_since: Some(12_345),
            vanished: true,
            ..
        }
    ));
    assert_eq!(
        command(b"E283 COPY $ \"Other Messages\"\r\n"),
        Command::Copy {
            set: SeqSet::Saved,
            mailbox: "Other Messages".into(),
            uid: false,
        }
    );
    assert_eq!(
        command(b"F283 copy $ {4}\r\nJunk\r\n"),
        Command::Copy {
            set: SeqSet::Saved,
            mailbox: "Junk".into(),
            uid: false,
        }
    );
    assert!(matches!(
        command(b"F284 STORE $ +FLAGS.Silent (\\Deleted)\r\n"),
        Command::Store {
            set: SeqSet::Saved,
            silent: true,
            uid: false,
            ..
        }
    ));
    assert!(matches!(
        command(b"a UID STORE $ (UNCHANGEDSINCE 7) FLAGS ()\r\n"),
        Command::Store {
            set: SeqSet::Saved,
            uid: true,
            unchanged_since: Some(7),
            ..
        }
    ));
    assert_eq!(
        command(b"a UID MOVE $ Trash\r\n"),
        Command::Move {
            set: SeqSet::Saved,
            mailbox: "Trash".into(),
            uid: true,
        }
    );
    assert_eq!(
        command(b"a UID EXPUNGE $\r\n"),
        Command::Expunge {
            uids: Some(SeqSet::Saved),
        }
    );
    // Numbers stay numbers.
    assert_eq!(
        command(b"a UID EXPUNGE 1\r\n"),
        Command::Expunge {
            uids: Some(SeqSet::Set(set(&[(1, 1)]))),
        }
    );
}

#[test]
fn reads_sizes_past_32_bits() {
    // RFC 9051's number64.
    assert_eq!(
        command(b"a SEARCH LARGER 5000000000\r\n"),
        search(vec![SearchKey::Larger(5_000_000_000)], false, None)
    );
    assert_eq!(
        command(b"a UID SEARCH UNSEEN SMALLER 9223372036854775807\r\n"),
        search(
            vec![SearchKey::Unseen, SearchKey::Smaller(i64::MAX as u64)],
            true,
            None
        )
    );
    assert_eq!(
        command(b"a SEARCH OR LARGER 4294967296 SMALLER 4294967295\r\n"),
        search(
            vec![or(
                SearchKey::Larger(1 << 32),
                SearchKey::Smaller(u64::from(u32::MAX))
            )],
            false,
            None
        )
    );
    // Within 32 bits, imap-codec reads them.
    agree(b"a SEARCH LARGER 4294967295\r\n");
    agree(b"a SEARCH SMALLER 0\r\n");
    // Past 63 bits, nobody does.
    assert!(is_bad(b"a SEARCH LARGER 9223372036854775808\r\n"));
    assert!(is_bad(b"a SEARCH SMALLER 18446744073709551616\r\n"));
}

#[test]
fn reads_literals_inside_search() {
    assert_eq!(
        command("a SEARCH RETURN (COUNT) CHARSET UTF-8 SUBJECT {8}\r\nCanción\r\n".as_bytes()),
        Command::Search {
            charset: Some("UTF-8".into()),
            keys: vec![SearchKey::Subject("Canción".into())],
            uid: false,
            ret: ret(|r| r.count = true),
        }
    );
    // Several, of both kinds, in a header name and value, with CRLF and
    // `$` inside, which are data there.
    assert_eq!(
        command(b"a UID SEARCH RETURN (MIN) HEADER {4+}\r\nX-Id {8}\r\n$\r\n) ALL OR $ BODY {0}\r\n\r\n"),
        search(
            vec![
                SearchKey::Header("X-Id".into(), "$\r\n) ALL".into()),
                or(SearchKey::Saved, SearchKey::Body(String::new())),
            ],
            true,
            ret(|r| r.min = true)
        )
    );
    // NUL is not in a literal (CHAR8), and a search string is UTF-8.
    assert!(is_bad(b"a SEARCH RETURN (MIN) BODY {3}\r\na\0b\r\n"));
    assert!(is_bad(b"a SEARCH RETURN (MIN) BODY {2}\r\n\xff\xfe\r\n"));
    assert!(is_bad(b"a SEARCH $ BODY {2+}\r\n\xc3(\r\n"));
    // A quoted string may carry UTF-8 (RFC 9051 4.3.1), as in imap-codec
    // with `ext_utf8`, but only whole characters of it.
    assert!(!is_bad(
        "a SEARCH RETURN (MIN) SUBJECT \"Canción\"\r\n".as_bytes()
    ));
    assert!(is_bad(b"a SEARCH RETURN (MIN) SUBJECT \"Canci\xf3n\"\r\n"));
}

#[test]
fn refuses_what_the_rfcs_refuse() {
    for input in [
        // Result options this server does not know (RFC 9051 6.4.4: BAD).
        "a SEARCH RETURN (PARTIAL 1:10) ALL\r\n",
        "a SEARCH RETURN (X-FOO) ALL\r\n",
        "a SEARCH RETURN (MIN X-FOO) ALL\r\n",
        "a SEARCH RETURN (MODSEQ) ALL\r\n",
        "a SEARCH RETURN (MINIMUMMINIMUMMINIMUMMINIMUMMINIMUM) ALL\r\n",
        "a SEARCH $ SENTBEFORESENTBEFORESENTBEFORESENTBEFORE\r\n",
        // Broken syntax around them.
        "a SEARCH RETURN MIN ALL\r\n",
        "a SEARCH RETURN (MIN ALL\r\n",
        "a SEARCH RETURN (MIN  MAX) ALL\r\n",
        "a SEARCH RETURN ( MIN) ALL\r\n",
        "a SEARCH RETURN (MIN )ALL\r\n",
        "a SEARCH RETURN (MIN)ALL\r\n",
        "a SEARCH RETURN (MIN)\r\n",
        "a SEARCH RETURN (MIN) \r\n",
        "a SEARCH RETURN\r\n",
        "a SEARCH  RETURN (MIN) ALL\r\n",
        "a SEARCH RETURN (MIN) ALL \r\n",
        "a SEARCH RETURN (\"MIN\") ALL\r\n",
        // RETURN comes before CHARSET, once.
        "a SEARCH CHARSET UTF-8 RETURN (MIN) ALL\r\n",
        "a SEARCH RETURN (MIN) RETURN (MAX) ALL\r\n",
        "a SEARCH RETURN (MIN) CHARSET ALL\r\n",
        "a SEARCH RETURN (MIN) CHARSET {5}\r\nUTF-8 ALL\r\n",
        // `$` is a whole set.
        "a SEARCH $,1\r\n",
        "a SEARCH 1,$\r\n",
        "a SEARCH $:3\r\n",
        "a SEARCH UID $1\r\n",
        "a SEARCH UID 1:$\r\n",
        "a SEARCH $$\r\n",
        "a SEARCH $Junk\r\n",
        "a FETCH $,1 FLAGS\r\n",
        "a FETCH 1,$ FLAGS\r\n",
        "a FETCH $:* FLAGS\r\n",
        "a FETCH $FLAGS\r\n",
        "a COPY $\r\n",
        // EXPUNGE takes no set without UID; UID EXPUNGE ends after it.
        "a EXPUNGE $\r\n",
        "a UID EXPUNGE $ \r\n",
        "a UID EXPUNGE $ 1\r\n",
        // What follows `$` is still imap-codec's to read.
        "a FETCH $ (NOTANITEM)\r\n",
        "a STORE $ FLAGS\r\n",
        "a UID COPY $ \"Entw\u{fc}rfe\r\n",
        "a UID SEARCH $ (\r\n",
        // A key, a date or a number that is not one, next to `$`.
        "a SEARCH $ NOTAKEY\r\n",
        "a SEARCH $ SINCE 30-Feb-2006\r\n",
        "a SEARCH $ SINCE 1-February-2006\r\n",
        "a SEARCH $ SINCE 1-Feb-06\r\n",
        "a SEARCH $ SINCE 100-Feb-2006\r\n",
        "a SEARCH $ 0\r\n",
        "a SEARCH $ UID 4294967296\r\n",
        "a SEARCH $ MODSEQ \"/flags/\\\\draft\" any 1\r\n",
        "a SEARCH $ MODSEQ \"/flags/\\draft\" all 1\r\n",
        "a SEARCH $ MODSEQ 18446744073709551616\r\n",
        "a SEARCH $ KEYWORD \"x\"\r\n",
        // Search keys of RFC 9051 that this server's grammar has not.
        "a SEARCH RETURN (MIN) OLDER 5\r\n",
        "a SEARCH RETURN (MIN) FUZZY TEXT x\r\n",
        "a SEARCH RETURN (MIN) X-GM-RAW x\r\n",
    ] {
        assert!(
            is_bad(input.as_bytes()),
            "{input}: {:?}",
            events(input.as_bytes())
        );
    }
}

/// A key `depth` levels down, counting the outermost.
fn nested(depth: usize, innermost: &str) -> String {
    let mut key = innermost.to_owned();
    for level in 1..depth {
        key = match level % 3 {
            0 => format!("NOT {key}"),
            1 => format!("({key})"),
            _ => format!("OR ALL {key}"),
        };
    }
    key
}

#[test]
fn limits_what_a_search_may_hold() {
    // Depth: the same as imap-codec's.
    for innermost in ["SEEN", "$"] {
        let deepest = format!("a SEARCH {}\r\n", nested(MAX_SEARCH_DEPTH, innermost));
        let deeper = format!("a SEARCH {}\r\n", nested(MAX_SEARCH_DEPTH + 1, innermost));
        assert!(!is_bad(deepest.as_bytes()), "{deepest}");
        assert!(is_bad(deeper.as_bytes()), "{deeper}");
    }
    assert!(
        codec(format!("a SEARCH {}\r\n", nested(MAX_SEARCH_DEPTH, "SEEN")).as_bytes()).is_some()
    );
    assert!(
        codec(format!("a SEARCH {}\r\n", nested(MAX_SEARCH_DEPTH + 1, "SEEN")).as_bytes())
            .is_none()
    );

    // Result options, repeats counted.
    let options = |n: usize| {
        let list = ["MIN", "max", "SAVE", "ALL"]
            .iter()
            .cycle()
            .take(n)
            .copied()
            .collect::<Vec<_>>()
            .join(" ");
        format!("a SEARCH RETURN ({list}) ALL\r\n")
    };
    assert!(!is_bad(options(MAX_RETURN_OPTIONS).as_bytes()));
    assert!(is_bad(options(MAX_RETURN_OPTIONS + 1).as_bytes()));

    // Keys, counted at every depth.
    let keys = |n: usize| format!("a SEARCH RETURN (MIN) {}\r\n", vec!["SEEN"; n].join(" "));
    assert!(!is_bad(keys(MAX_SEARCH_KEYS).as_bytes()));
    assert!(is_bad(keys(MAX_SEARCH_KEYS + 1).as_bytes()));
    let inner = format!(
        "a SEARCH $ ({})\r\n",
        vec!["SEEN"; MAX_SEARCH_KEYS - 2].join(" ")
    );
    assert!(!is_bad(inner.as_bytes()));
    let inner = format!(
        "a SEARCH $ ({})\r\n",
        vec!["SEEN"; MAX_SEARCH_KEYS - 1].join(" ")
    );
    assert!(is_bad(inner.as_bytes()));

    // Ranges, over every set.
    let ranges = |n: usize| {
        let half: Vec<String> = (1..=n / 2).map(|i| i.to_string()).collect();
        let rest: Vec<String> = (1..=n - n / 2).map(|i| format!("{i}:*")).collect();
        format!(
            "a SEARCH RETURN (ALL) {} UID {}\r\n",
            half.join(","),
            rest.join(",")
        )
    };
    let decoder = |input: &str| {
        let mut decoder = Decoder::new(4 * 1024 * 1024);
        decoder.push(input.as_bytes());
        // Past any continuation a synchronizing literal asks for.
        std::iter::from_fn(|| decoder.next_event()).find(|e| *e != Event::SendContinuation)
    };
    assert!(matches!(
        decoder(&ranges(MAX_SEARCH_RANGES)),
        Some(Event::Command(_))
    ));
    assert!(matches!(
        decoder(&ranges(MAX_SEARCH_RANGES + 1)),
        Some(Event::Bad { .. })
    ));

    // String bytes, together, in every kind of string.
    let strings = |n: usize| {
        let third = n / 3;
        format!(
            "a SEARCH $ SUBJECT {} HEADER {{{third}}}\r\n{} \"{}\"\r\n",
            "s".repeat(third),
            "h".repeat(third),
            "v".repeat(n - 2 * third),
        )
    };
    assert!(matches!(
        decoder(&strings(MAX_SEARCH_STRING_BYTES)),
        Some(Event::Command(_))
    ));
    assert!(matches!(
        decoder(&strings(MAX_SEARCH_STRING_BYTES + 1)),
        Some(Event::Bad { .. })
    ));
    let charset = |n: usize| {
        format!(
            "a SEARCH RETURN () CHARSET \"{}\" SUBJECT {}\r\n",
            "c".repeat(n / 2),
            "s".repeat(n - n / 2)
        )
    };
    assert!(matches!(
        decoder(&charset(MAX_SEARCH_STRING_BYTES)),
        Some(Event::Command(_))
    ));
    assert!(matches!(
        decoder(&charset(MAX_SEARCH_STRING_BYTES + 1)),
        Some(Event::Bad { .. })
    ));
    let keyword = format!(
        "a SEARCH $ KEYWORD {}\r\n",
        "k".repeat(MAX_SEARCH_STRING_BYTES + 1)
    );
    assert!(matches!(decoder(&keyword), Some(Event::Bad { .. })));
}

#[test]
fn a_search_without_extensions_is_left_to_imap_codec() {
    // Valid, and read alike, but imap-codec decides about it.
    for line in [
        "a SEARCH ALL\r\n",
        "a UID SEARCH CHARSET UTF-8 OR SEEN 1:*\r\n",
        "a SEARCH LARGER 4294967295\r\n",
    ] {
        assert_eq!(parse(line.as_bytes()), None, "{line}");
        assert!(read(line.as_bytes()).is_some(), "{line}");
    }
    // What uses an extension is taken.
    for line in [
        "a SEARCH RETURN () ALL\r\n",
        "a SEARCH $\r\n",
        "a SEARCH NOT UID $\r\n",
        "a SEARCH LARGER 4294967296\r\n",
    ] {
        assert!(parse(line.as_bytes()).is_some(), "{line}");
    }
}

/// A small deterministic generator: every run is the same.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) % n as u64) as usize
    }

    fn pick<'a, T: ?Sized>(&mut self, from: &[&'a T]) -> &'a T {
        from[self.below(from.len())]
    }

    /// `word` in a random mix of cases.
    fn case(&mut self, word: &str) -> String {
        word.chars()
            .map(|c| {
                if self.below(3) == 0 {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect()
    }
}

/// Random search programs in the grammar imap-codec reads, with no
/// extension: every kind of key, string and number, at every depth up to
/// one past the limit, and now and then a date that does not exist or a
/// number too large, which both must refuse.
struct Program {
    rng: Lcg,
    /// How deep keys may go in this program.
    depth: usize,
    out: Vec<u8>,
}

impl Program {
    fn push(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    fn word(&mut self, word: &str) {
        let word = self.rng.case(word);
        self.push(&word);
    }

    fn astring(&mut self) {
        let text = self.rng.pick(&[
            "",
            "ana",
            "eva@example.net",
            "Canción",
            "отпуск",
            "a b",
            "x]y",
            "say \"hi\"",
            "back\\slash",
            "line\r\nbreak",
            "(paren)",
            "$",
            "{3}",
            "1:*",
        ]);
        let atom_like = !text.is_empty()
            && text
                .bytes()
                .all(|b| crate::cursor::astring_char(b) && b != b'"');
        // Quoted strings carry UTF-8 too (RFC 9051 4.3.1).
        let quotable = !text.bytes().any(|b| b == b'\r' || b == b'\n');
        match self.rng.below(3) {
            0 if atom_like => self.push(text),
            1 if quotable => {
                let escaped = text.replace('\\', "\\\\").replace('"', "\\\"");
                self.push(&format!("\"{escaped}\""));
            }
            _ => {
                let plus = if self.rng.below(2) == 0 { "+" } else { "" };
                self.push(&format!("{{{}{plus}}}\r\n{text}", text.len()));
            }
        }
    }

    /// Leading zeros, now and then: imap-codec takes them.
    fn zeros(&mut self) -> String {
        "0".repeat(self.rng.below(12).saturating_sub(9))
    }

    /// A `number`, within 32 bits: past them is an extension.
    fn size(&mut self) -> String {
        let n = match self.rng.below(6) {
            0 => 0,
            1 => u64::from(u32::MAX),
            2 => 1,
            _ => self.rng.below(100_000) as u64,
        };
        format!("{}{n}", self.zeros())
    }

    /// A `seq-number`; one in ten is none (0, or past 32 bits).
    fn seq_number(&mut self) -> String {
        let n = match self.rng.below(20) {
            0..=3 => return "*".into(),
            4 => 0,
            5 => u64::from(u32::MAX) + 1,
            6 => u64::from(u32::MAX),
            _ => 1 + self.rng.below(100_000) as u64,
        };
        format!("{}{n}", self.zeros())
    }

    /// A `mod-sequence-valzer`: any 64-bit number, now and then one more.
    fn modseq(&mut self) -> String {
        match self.rng.below(6) {
            0 => "0".into(),
            1 => u64::MAX.to_string(),
            2 => "18446744073709551616".into(),
            _ => format!("{}{}", self.zeros(), self.rng.below(1_000_000)),
        }
    }

    fn set(&mut self) {
        for i in 0..=self.rng.below(4) {
            if i > 0 {
                self.push(",");
            }
            let first = self.seq_number();
            self.push(&first);
            if self.rng.below(2) == 0 {
                let last = self.seq_number();
                self.push(&format!(":{last}"));
            }
        }
    }

    fn date(&mut self) {
        let day = self
            .rng
            .pick(&["1", "01", "9", "28", "29", "30", "31", "0", "00"]);
        let month = self
            .rng
            .pick(&["Jan", "feb", "MAR", "Apr", "Jun", "Sep", "Dec"]);
        let year = self
            .rng
            .pick(&["1970", "1994", "2000", "1900", "2024", "0000", "9999"]);
        let date = format!("{day}-{}-{year}", self.rng.case(month));
        if self.rng.below(4) == 0 {
            self.push(&format!("\"{date}\""));
        } else {
            self.push(&date);
        }
    }

    fn key(&mut self, level: usize) {
        if level < self.depth && self.rng.below(4) == 0 {
            match self.rng.below(3) {
                0 => {
                    self.word("NOT ");
                    self.key(level + 1);
                }
                1 => {
                    self.word("OR ");
                    self.key(level + 1);
                    self.push(" ");
                    self.key(level + 1);
                }
                _ => {
                    self.push("(");
                    for i in 0..=self.rng.below(3) {
                        if i > 0 {
                            self.push(" ");
                        }
                        self.key(level + 1);
                    }
                    self.push(")");
                }
            }
            return;
        }
        match self.rng.below(10) {
            0 => {
                let flag = self.rng.pick(&[
                    "ALL",
                    "ANSWERED",
                    "DELETED",
                    "DRAFT",
                    "FLAGGED",
                    "SEEN",
                    "UNANSWERED",
                    "UNDELETED",
                    "UNDRAFT",
                    "UNFLAGGED",
                    "UNSEEN",
                    "NEW",
                    "OLD",
                    "RECENT",
                ]);
                self.word(flag);
            }
            1 => {
                let name = self
                    .rng
                    .pick(&["BCC", "BODY", "CC", "FROM", "SUBJECT", "TEXT", "TO"]);
                self.word(name);
                self.push(" ");
                self.astring();
            }
            2 => {
                self.word("HEADER ");
                self.astring();
                self.push(" ");
                self.astring();
            }
            3 => {
                let name = self.rng.pick(&["KEYWORD ", "UNKEYWORD "]);
                self.word(name);
                let flag = self.rng.pick(&["$Junk", "Work", "x-1", "$MDNSent", "a.b"]);
                self.push(flag);
            }
            4 => {
                let name = self.rng.pick(&[
                    "BEFORE ",
                    "ON ",
                    "SINCE ",
                    "SENTBEFORE ",
                    "SENTON ",
                    "SENTSINCE ",
                ]);
                self.word(name);
                self.date();
            }
            5 => {
                let name = self.rng.pick(&["LARGER ", "SMALLER "]);
                self.word(name);
                let n = self.size();
                self.push(&n);
            }
            6 => {
                self.word("UID ");
                self.set();
            }
            7 => self.set(),
            8 => {
                self.word("MODSEQ ");
                if self.rng.below(2) == 0 {
                    let flag = self
                        .rng
                        .pick(&["\\\\draft", "\\\\Seen", "$mdnsent", "work"]);
                    let kind = self.rng.pick(&["priv", "shared", "all"]);
                    let prefix = self.rng.case("/flags/");
                    self.push(&format!("\"{prefix}{flag}\" "));
                    self.word(kind);
                    self.push(" ");
                }
                let n = self.modseq();
                self.push(&n);
            }
            _ => self.key(level),
        }
    }

    fn generate(seed: u64) -> Vec<u8> {
        let mut rng = Lcg(seed);
        let depth = match rng.below(10) {
            0 => MAX_SEARCH_DEPTH + 1,
            1 => MAX_SEARCH_DEPTH,
            _ => 1 + rng.below(4),
        };
        let mut program = Program {
            rng,
            depth,
            out: Vec::new(),
        };
        let tag = program.rng.pick(&["a", "A282", "x.1", "t]"]);
        program.push(tag);
        program.push(" ");
        if program.rng.below(2) == 0 {
            program.word("UID ");
        }
        program.word("SEARCH ");
        match program.rng.below(4) {
            0 => program.word("CHARSET UTF-8 "),
            1 => program.push("CHARSET \"US-ASCII\" "),
            _ => {}
        }
        for i in 0..=program.rng.below(4) {
            if i > 0 {
                program.push(" ");
            }
            program.key(1);
        }
        program.push("\r\n");
        program.out
    }
}

/// The safety net for reading SEARCH ourselves: on random programs without
/// extensions, imap-codec and this module agree, command for command.
#[test]
fn random_programs_read_as_imap_codec_reads_them() {
    let mut read_by_both = 0;
    for seed in 0..20_000 {
        let message = Program::generate(seed);
        let expected = codec(&message);
        assert_eq!(ours(&message), expected, "seed {seed}: {}", shown(&message));
        assert_eq!(parse(&message), None, "seed {seed}: {}", shown(&message));
        read_by_both += usize::from(expected.is_some());
    }
    // Most are valid: the comparison is not between two refusals.
    assert!(read_by_both > 10_000, "{read_by_both}");
}

/// The same programs with a few octets changed: whatever imap-codec makes
/// of one, this module makes the same, refusals included, unless the
/// change made it use an extension, which imap-codec cannot read.
#[test]
fn damaged_programs_read_as_imap_codec_reads_them() {
    const OCTETS: &[u8] = b" ()\"\\{}+*:,$0123456789ALNORSTUaz-\r\n\x00\x80\xc3";
    let mut rng = Lcg(7);
    let (mut refused, mut extended) = (0, 0);
    for seed in 0..20_000 {
        let mut message = Program::generate(seed);
        for _ in 0..=rng.below(3) {
            let at = rng.below(message.len() + 1);
            let octet = OCTETS[rng.below(OCTETS.len())];
            match rng.below(3) {
                0 if at < message.len() => message[at] = octet,
                1 if at < message.len() => {
                    message.remove(at);
                }
                _ => message.insert(at, octet),
            }
        }
        let expected = codec(&message);
        match read(&message) {
            Some((_, true)) => {
                assert_eq!(expected, None, "seed {seed}: {}", shown(&message));
                extended += 1;
            }
            got => assert_eq!(
                got.map(|(command, _)| command),
                expected,
                "seed {seed}: {}",
                shown(&message)
            ),
        }
        refused += usize::from(expected.is_none());
    }
    // Both kinds of answer are exercised.
    assert!(refused > 5_000 && refused < 19_000, "{refused}");
    assert!(extended > 0, "{extended}");
}
