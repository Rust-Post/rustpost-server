//! A message over a map and helpers to run scripts in tests.
#![allow(dead_code)]

use rp_sieve::*;

/// Message A of RFC 5228 §1.2.
pub const MESSAGE_A: &str = "Date: Tue, 1 Apr 1997 09:06:31 -0800 (PST)\r\n\
From: coyote@desert.example.org\r\n\
To: roadrunner@acme.example.com\r\n\
Subject: I have a present for you\r\n\
\r\n\
Look, I'm sorry about the whole anvil thing, and I really\r\n\
didn't mean to try and drop it on you from the top of the\r\n\
cliff.  I want to try to make it up to you.  I've got some\r\n\
great birdseed over here at my place--top of the line\r\n\
stuff--and if you come by, I'll have it all wrapped up\r\n\
for you.  I'm really sorry for all the problems I've caused\r\n\
for you over the years, but I know we can work this out.\r\n\
--\r\n\
Wile E. Coyote   \"Super Genius\"   coyote@desert.example.org\r\n";

/// Message B of RFC 5228 §1.2.
pub const MESSAGE_B: &str = "From: youcouldberich!@reply-by-postal-mail.invalid\r\n\
Sender: b1ff@de.res.example.com\r\n\
To: rube@landru.example.com\r\n\
Date:  Mon, 31 Mar 1997 18:26:10 -0800\r\n\
Subject: $$$ YOU, TOO, CAN BE A MILLIONAIRE! $$$\r\n\
\r\n\
YOU MAY HAVE ALREADY WON TEN MILLION DOLLARS, BUT I DOUBT\r\n\
IT!  SO JUST POST THIS TO SIX HUNDRED NEWSGROUPS!  IT WILL\r\n\
GUARANTEE THAT YOU GET AT LEAST FIVE RESPONSES WITH MONEY!\r\n\
MONEY! MONEY! COLD HARD CASH!  YOU WILL RECEIVE OVER\r\n\
$20,000 IN LESS THAN TWO MONTHS!  AND IT'S LEGAL!!!!!!!!!\r\n\
!!!!!!!!!!!!!!!!!!111111111!!!!!!!11111111111!!1  JUST\r\n\
SEND $5 IN SMALL, UNMARKED BILLS TO THE ADDRESSES BELOW!\r\n";

/// A message read from RFC 5322 text: top-level header fields (unfolded)
/// and a single-part body. `parts` stand in for MIME parts by type, for
/// `body :content`.
pub struct TestMessage {
    pub raw: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub parts: Vec<(String, String)>,
    pub attachment: bool,
    pub size: Option<u64>,
}

impl TestMessage {
    pub fn parse(raw: &str) -> TestMessage {
        let raw = raw.replace("\r\n", "\n").replace('\n', "\r\n");
        let (head, body) = match raw.find("\r\n\r\n") {
            Some(i) => (&raw[..i + 2], Some(raw[i + 4..].to_owned())),
            None => (raw.as_str(), None),
        };
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in head.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                if let Some(last) = headers.last_mut() {
                    last.1.push_str(line);
                }
                continue;
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim_end().to_owned(), value.to_owned()));
            }
        }
        TestMessage {
            raw: raw.clone(),
            headers,
            body,
            parts: Vec::new(),
            attachment: false,
            size: None,
        }
    }
}

impl Message for TestMessage {
    fn header(&self, name: &str) -> Vec<String> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn addresses(&self, name: &str) -> Vec<Address> {
        self.header(name)
            .iter()
            .flat_map(|v| parse_addresses(v))
            .collect()
    }

    fn size(&self) -> u64 {
        self.size.unwrap_or(self.raw.len() as u64)
    }

    fn body(&self, transform: BodyTransform, types: &[String], _cap: usize) -> Vec<String> {
        let Some(body) = &self.body else {
            return Vec::new();
        };
        match transform {
            BodyTransform::Raw | BodyTransform::Text if self.parts.is_empty() => vec![body.clone()],
            BodyTransform::Raw => vec![body.clone()],
            BodyTransform::Text => self
                .parts
                .iter()
                .filter(|(t, _)| t.starts_with("text/"))
                .map(|(_, b)| b.clone())
                .collect(),
            BodyTransform::Content => self
                .parts
                .iter()
                .filter(|(t, _)| {
                    types.iter().any(|want| {
                        want.is_empty()
                            || t.eq_ignore_ascii_case(want)
                            || (!want.contains('/')
                                && t.split('/')
                                    .next()
                                    .is_some_and(|top| top.eq_ignore_ascii_case(want)))
                    })
                })
                .map(|(_, b)| b.clone())
                .collect(),
        }
    }

    fn has_attachment(&self) -> bool {
        self.attachment
    }
}

#[derive(Default)]
pub struct TestMailboxes {
    pub names: Vec<String>,
    pub ids: Vec<String>,
    /// (mailbox name, attributes)
    pub special: Vec<(String, Vec<String>)>,
}

impl TestMailboxes {
    pub fn standard() -> TestMailboxes {
        TestMailboxes {
            names: ["INBOX", "Work", "Archive", "Junk", "Trash", "Partners"]
                .map(String::from)
                .to_vec(),
            ids: vec!["M1".into(), "M12".into()],
            special: vec![
                ("Junk".into(), vec!["\\Junk".into()]),
                ("Trash".into(), vec!["\\Trash".into()]),
                ("Archive".into(), vec!["\\Archive".into()]),
            ],
        }
    }
}

impl Mailboxes for TestMailboxes {
    fn exists(&self, path: &str) -> bool {
        self.names
            .iter()
            .any(|n| n == path || (n == "INBOX" && path.eq_ignore_ascii_case("inbox")))
    }

    fn id_exists(&self, id: &str) -> bool {
        self.ids.iter().any(|i| i == id)
    }

    fn special_use_exists(&self, mailbox: Option<&str>, attributes: &[String]) -> bool {
        match mailbox {
            Some(name) => self.special.iter().any(|(n, attrs)| {
                n == name
                    && attributes
                        .iter()
                        .all(|a| attrs.iter().any(|x| x.eq_ignore_ascii_case(a)))
            }),
            None => attributes.iter().all(|a| {
                self.special
                    .iter()
                    .any(|(_, attrs)| attrs.iter().any(|x| x.eq_ignore_ascii_case(a)))
            }),
        }
    }
}

/// Everything a run needs, with defaults a test can change.
pub struct Run {
    pub extensions: Extensions,
    pub message: TestMessage,
    pub mailboxes: TestMailboxes,
    pub from: String,
    pub to: String,
    pub envelope: bool,
    pub spam: Option<Spam>,
    pub now: jiff::Timestamp,
    pub zone: jiff::tz::TimeZone,
    pub max_steps: u64,
    pub max_actions: u32,
}

impl Run {
    pub fn new(message: &str) -> Run {
        Run {
            extensions: Extensions::ALL,
            message: TestMessage::parse(message),
            mailboxes: TestMailboxes::standard(),
            from: "coyote@desert.example.org".into(),
            to: "roadrunner@acme.example.com".into(),
            envelope: true,
            spam: None,
            // 2026-11-28T09:00:00Z, a Saturday.
            now: jiff::Timestamp::from_second(1_795_856_400).unwrap(),
            zone: jiff::tz::TimeZone::UTC,
            max_steps: DEFAULT_MAX_STEPS,
            max_actions: DEFAULT_MAX_ACTIONS,
        }
    }

    pub fn compile(&self, script: &str) -> Compiled {
        match compile(script, self.extensions, &CompileLimits::DEFAULT) {
            Ok(c) => c.script,
            Err(errors) => panic!("script does not compile: {errors:?}\n{script}"),
        }
    }

    pub fn run(&self, script: &str) -> Outcome {
        let compiled = self.compile(script);
        self.run_compiled(&compiled)
    }

    pub fn run_compiled(&self, compiled: &Compiled) -> Outcome {
        let ctx = Context {
            message: &self.message,
            mailboxes: &self.mailboxes,
            envelope: self.envelope.then(|| Envelope {
                from: &self.from,
                to: &self.to,
            }),
            spam: self.spam.clone(),
            now: self.now,
            zone: self.zone.clone(),
            max_steps: self.max_steps,
            max_actions: self.max_actions,
        };
        let outcome = run(compiled, &ctx);
        // Runs are deterministic.
        assert_eq!(run(compiled, &ctx), outcome);
        outcome
    }
}

pub fn run_on(message: &str, script: &str) -> Outcome {
    Run::new(message).run(script)
}

/// The compile errors of a script that must not compile.
pub fn errors(script: &str) -> Vec<Diagnostic> {
    match compile(script, Extensions::ALL, &CompileLimits::DEFAULT) {
        Ok(_) => panic!("script compiles but must not:\n{script}"),
        Err(e) => e,
    }
}

/// (code, line, column) of the first error.
pub fn first_error(script: &str) -> (Code, u32, u32) {
    let e = &errors(script)[0];
    (e.code, e.line, e.column)
}

pub fn warnings(script: &str) -> Vec<Diagnostic> {
    match compile(script, Extensions::ALL, &CompileLimits::DEFAULT) {
        Ok(c) => c.warnings,
        Err(e) => panic!("script does not compile: {e:?}\n{script}"),
    }
}

pub fn flags(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

pub fn keep() -> Action {
    Action::Keep { flags: Vec::new() }
}

pub fn fileinto(mailbox: &str) -> Action {
    Action::FileInto {
        mailbox: mailbox.into(),
        mailbox_id: None,
        special_use: None,
        create: false,
        copy: false,
        flags: Vec::new(),
    }
}

pub fn fileinto_flags(mailbox: &str, f: &[&str]) -> Action {
    Action::FileInto {
        mailbox: mailbox.into(),
        mailbox_id: None,
        special_use: None,
        create: false,
        copy: false,
        flags: flags(f),
    }
}

pub fn redirect(address: &str) -> Action {
    Action::Redirect {
        address: address.into(),
        copy: false,
    }
}

/// An outcome without error: the actions and whether the implicit keep
/// stays (with no flags).
pub fn ok(actions: Vec<Action>, implicit_keep: bool) -> (Vec<Action>, Option<Vec<String>>) {
    (actions, implicit_keep.then(Vec::new))
}

pub fn summary(o: &Outcome) -> (Vec<Action>, Option<Vec<String>>) {
    assert!(o.error.is_none(), "unexpected runtime error: {:?}", o.error);
    (o.actions.clone(), o.implicit_keep.clone())
}
