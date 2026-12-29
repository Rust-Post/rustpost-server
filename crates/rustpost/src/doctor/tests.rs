use super::*;
use rp_store_postgres::testing;
use std::collections::HashMap;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

fn args() -> DoctorArgs {
    DoctorArgs {
        domain: None,
        offline: true,
        json: false,
        smtp_hosts: Vec::new(),
    }
}

/// Greets every connection with `line`, or closes it when empty.
async fn greeter(line: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(line.as_bytes()).await;
        }
    });
    address
}

/// A port nothing listens on.
async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

fn statuses(findings: &[Finding], check: &str) -> Vec<Status> {
    findings
        .iter()
        .filter(|f| f.check == check)
        .map(|f| f.status)
        .collect()
}

fn write_config(dir: &Path, url: &str, smtp: SocketAddr, imap: SocketAddr) -> PathBuf {
    let path = dir.join("rustpost.toml");
    let blobs = dir.join("blobs");
    let text = format!(
        "hostname = \"mail.example.org\"\n\
         [store]\nurl = \"{url}\"\n\
         [blobs]\nbackend = \"fs\"\n[blobs.fs]\npath = \"{}\"\n\
         [smtp]\nlisten = \"{smtp}\"\n\
         [imap]\nlisten = \"{imap}\"\n\
         [tls]\nmanaged = true\n",
        blobs.display()
    );
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

const BASE: &str = "hostname = \"mail.example.org\"\n\
     [store]\nurl = \"postgres://h/x\"\n\
     [blobs]\nbackend = \"fs\"\n[blobs.fs]\npath = \"/x\"\n\
     [smtp]\nlisten = \"127.0.0.1:0\"\n";

fn config(more: &str) -> Arc<Config> {
    Arc::new(Config::parse(&format!("{BASE}{more}")).unwrap())
}

/// DNS that knows the records given, and that nothing else exists.
#[derive(Default)]
struct FakeDns(HashMap<(String, &'static str), Vec<String>>);

impl FakeDns {
    fn with(mut self, name: &str, kind: RecordKind, value: &str) -> Self {
        self.0
            .entry((name.to_owned(), kind.as_str()))
            .or_default()
            .push(value.to_owned());
        self
    }
}

#[async_trait::async_trait]
impl DnsResolver for FakeDns {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let key = (name.to_owned(), kind.as_str());
        Ok(self.0.get(&key).cloned().unwrap_or_default())
    }
}

#[tokio::test]
async fn a_running_server_is_examined_and_nothing_changes() {
    let (store, url) = testing::store_and_url().await;
    let dir = tempfile::tempdir().unwrap();
    let smtp = greeter("220 mail.example.org ESMTP RustPost\r\n").await;
    let imap = greeter("* OK [CAPABILITY IMAP4rev1] RustPost ready\r\n").await;
    let path = write_config(dir.path(), &url, smtp, imap);
    let report = examine(&path, &args()).await;
    assert_eq!(statuses(&report.checks, "configuration"), [Status::Ok]);
    assert_eq!(statuses(&report.checks, "database"), [Status::Ok]);
    assert_eq!(statuses(&report.checks, "blob store"), [Status::Ok]);
    assert_eq!(statuses(&report.checks, "listeners"), [Status::Ok]);
    // Managed, and the server has not started yet.
    assert_eq!(statuses(&report.checks, "certificate"), [Status::Warn]);
    // The disk and memory are the test machine's.
    assert!(
        report
            .checks
            .iter()
            .all(|f| f.status != Status::Fail || f.check == "disk"),
        "{}",
        report.text()
    );
    assert!(report.checks.iter().all(|f| !f.check.starts_with("dns")));
    // Rule 1: looking left no directories and no placeholder certificate.
    let left = std::fs::read_dir(dir.path().join("blobs")).unwrap().count();
    assert_eq!(left, 0);
    let tls: &dyn rp_store::TlsStore = &store;
    assert!(tls.current_certificate().await.unwrap().is_none());
}

#[tokio::test]
async fn an_unreachable_database_does_not_hide_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let database = closed_port().await;
    let url = format!("postgres://rustpost:hunter22@{database}/x?password=hunter33");
    assert!(!badly_escaped(&url));
    let smtp = greeter("220 other.example ESMTP Postfix\r\n").await;
    let path = write_config(dir.path(), &url, smtp, closed_port().await);
    let mut online = args();
    online.offline = false;
    online.smtp_hosts = vec!["127.0.0.1".into()];
    let report = examine(&path, &online).await;
    assert_eq!(statuses(&report.checks, "database"), [Status::Fail]);
    assert_eq!(statuses(&report.checks, "certificate"), [Status::Unknown]);
    assert_eq!(statuses(&report.checks, "dns"), [Status::Unknown]);
    assert_eq!(statuses(&report.checks, "blob store"), [Status::Ok]);
    // Postfix on the SMTP port, and nothing on the IMAP one.
    assert_eq!(
        statuses(&report.checks, "listeners"),
        [Status::Fail, Status::Fail]
    );
    assert_eq!(
        report
            .checks
            .iter()
            .filter(|f| f.check == "port 25 out")
            .count(),
        1
    );
    assert!(!report.healthy());
    let text = report.text() + &serde_json::to_string(&report).unwrap();
    assert!(!text.contains("hunter"), "{text}");
}

#[tokio::test]
async fn a_database_to_be_migrated_is_not_read_further() {
    let (store, url) = testing::store_and_url().await;
    store.forget_newest_migration().await;
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(dir.path(), &url, closed_port().await, closed_port().await);
    let mut online = args();
    online.offline = false;
    online.smtp_hosts = vec!["127.0.0.1".into()];
    let report = examine(&path, &online).await;
    assert_eq!(statuses(&report.checks, "database"), [Status::Warn]);
    assert_eq!(statuses(&report.checks, "certificate"), [Status::Unknown]);
    assert_eq!(statuses(&report.checks, "dns"), [Status::Unknown]);
}

#[tokio::test]
async fn pending_migrations_are_told_and_not_applied() {
    // The connection of `inspect` is covered in rp-store-postgres; this is
    // what is said about it.
    let inspection = |schema| Inspection {
        server_version: "17.2".into(),
        clock_ahead: 0,
        schema,
    };
    let status = |schema| judge_database(&inspection(schema))[0].status;
    let state = SchemaState::default;
    assert_eq!(status(state()), Status::Ok);
    assert_eq!(
        status(SchemaState {
            pending: vec![3],
            ..state()
        }),
        Status::Warn
    );
    assert_eq!(
        status(SchemaState {
            newer: vec![99],
            ..state()
        }),
        Status::Fail
    );
    assert_eq!(
        status(SchemaState {
            damaged: vec![1],
            ..state()
        }),
        Status::Fail
    );
    for (clock_ahead, findings) in [(5, 1), (6, 2), (-6, 2)] {
        let inspection = Inspection {
            clock_ahead,
            ..inspection(state())
        };
        assert_eq!(judge_database(&inspection).len(), findings, "{clock_ahead}");
    }
}

#[tokio::test]
async fn a_missing_unfinished_or_broken_file_is_a_finding() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    let report = examine(&path, &args()).await;
    assert_eq!(statuses(&report.checks, "configuration"), [Status::Fail]);
    for text in [
        "[setup]\ndone = false\n",
        "[store]\nurl = \"postgres://a:hunter22@h/x\" oops\n",
        "hostname = 1\n",
        &format!("{BASE}[antispam]\nmetrics_token = 48151623\n"),
        &format!(
            "{BASE}[[outbound.smarthost]]\nhost = \"h\"\nport = \"hunter22, expected x\"\n\
             tls = \"implicit\"\npassword = 48151623\n"
        ),
    ] {
        std::fs::write(&path, text).unwrap();
        let report = examine(&path, &args()).await;
        assert_eq!(report.checks.len(), 1);
        assert_eq!(report.checks[0].status, Status::Fail);
        let text = report.text();
        assert!(!text.contains("hunter22"), "{text}");
        assert!(!text.contains("48151623"), "{text}");
        assert!(!report.healthy());
    }
}

#[test]
fn certificates() {
    let good = || CertificateFacts {
        covers: true,
        not_before: 0,
        not_after: 90 * DAY,
        self_signed: false,
        chain: 2,
    };
    let status = |facts: CertificateFacts, now| {
        let findings = judge_certificate(&facts, "mail.example.org", true, now);
        findings.last().unwrap().status
    };
    assert_eq!(status(good(), DAY), Status::Ok);
    assert_eq!(status(good(), 76 * DAY), Status::Ok);
    assert_eq!(status(good(), 76 * DAY + 1), Status::Warn);
    assert_eq!(status(good(), 90 * DAY), Status::Fail);
    assert_eq!(status(good(), -1), Status::Fail);
    // A six-day certificate is not about to expire on its first day.
    let short = || CertificateFacts {
        not_after: 6 * DAY,
        ..good()
    };
    assert_eq!(status(short(), DAY), Status::Ok);
    assert_eq!(status(short(), 5 * DAY), Status::Warn);
    let not_ours = CertificateFacts {
        covers: false,
        ..good()
    };
    assert_eq!(status(not_ours, DAY), Status::Fail);
    let self_signed = CertificateFacts {
        self_signed: true,
        chain: 1,
        ..good()
    };
    assert_eq!(status(self_signed, DAY), Status::Warn);
    let leaf_only = || CertificateFacts { chain: 1, ..good() };
    assert_eq!(status(leaf_only(), DAY), Status::Warn);
    // Neither warning hides the other.
    let both = judge_certificate(&leaf_only(), "mail.example.org", true, 89 * DAY);
    assert_eq!(both.len(), 2);
}

#[test]
fn dns_records_by_what_they_break() {
    let checked = |status, required, purpose, found: &[&str]| DnsRecordCheck {
        record: DnsRecord {
            kind: "TXT",
            name: "example.org.".into(),
            value: "v=spf1 mx -all".into(),
            purpose,
            required,
        },
        status,
        found: found.iter().map(|f| (*f).to_owned()).collect(),
        detail: None,
    };
    let findings = judge_dns(
        "dns example.org",
        &[
            checked("ok", true, "mx", &[]),
            checked("missing", true, "spf", &[]),
            checked("mismatch", true, "spf", &["v=spf1 \u{1b}[2J -all"]),
            checked("missing", false, "autoconfig", &[]),
            checked("warning", true, "dmarc", &[]),
            checked("error", true, "mx", &[]),
        ],
        &Sending::default(),
    );
    let statuses: Vec<Status> = findings.iter().map(|f| f.status).collect();
    assert_eq!(
        statuses,
        [
            Status::Ok,
            Status::Fail,
            Status::Fail,
            Status::Warn,
            Status::Warn,
            Status::Unknown
        ]
    );
    // Rule 4, and rule 5 for what DNS answered.
    assert_eq!(
        findings[1].fix.as_deref(),
        Some("publish: example.org. TXT \"v=spf1 mx -all\"")
    );
    assert!(!findings[2].summary.contains('\u{1b}'));
    assert!(
        findings
            .iter()
            .all(|f| f.fix.is_some() == matches!(f.status, Status::Warn | Status::Fail))
    );
}

fn check(
    purpose: &'static str,
    status: &'static str,
    detail: Option<&'static str>,
    found: &str,
) -> DnsRecordCheck {
    DnsRecordCheck {
        record: DnsRecord {
            kind: "TXT",
            name: "name.example.org.".into(),
            value: "ours".into(),
            purpose,
            required: true,
        },
        status,
        found: vec![found.to_owned()],
        detail,
    }
}

/// Rule 4: following the advice must not break a record that works.
#[test]
fn a_record_that_may_be_right_is_not_to_be_replaced() {
    for (purpose, detail) in [
        ("spf", "spf.unverified_include"),
        ("spf", "spf.not_authorized"),
        ("spf", "spf.multiple"),
        ("spf", "spf.soft_fail"),
        ("dmarc", "dmarc.policy_none"),
        ("dmarc", "dmarc.no_reports"),
        ("dmarc", "dmarc.multiple"),
        ("wkd", "wkd.no_certificate"),
        ("dane", "dane.insecure"),
        ("mx", "mx.other_host"),
        ("wkd", "wkd.other_host"),
    ] {
        let checked = check(purpose, "warning", Some(detail), "x");
        let fix = dns_fix(&checked, &Sending::default());
        assert!(!fix.starts_with("publish: "), "{detail}: {fix}");
    }
    // Exchange still answers, or HTTPS is on another port.
    for purpose in ["autoconfig", "srv"] {
        let other = check(purpose, "mismatch", None, "0 1 8443 mail.example.org.");
        let fix = dns_fix(&other, &Sending::default());
        assert!(fix.starts_with("nothing, if"), "{fix}");
    }
    let mut dmarc = check("dmarc", "missing", None, "");
    dmarc.record.value = "v=DMARC1; p=quarantine; rua=mailto:x@example.org".into();
    let fix = dns_fix(&dmarc, &Sending::default());
    assert!(fix.contains("\"v=DMARC1; p=none; rua"), "{fix}");
    // An include may be all that is needed.
    let include = check("spf", "warning", Some("spf.unverified_include"), "x");
    let fix = dns_fix(&include, &Sending::default());
    assert!(fix.starts_with("nothing, if"), "{fix}");
}

#[test]
fn spf_and_ptr_are_about_the_host_that_sends() {
    let status = |checked: DnsRecordCheck, sending: &Sending| {
        judge_dns("dns x", &[checked], sending)[0].status
    };
    let spf = || check("spf", "mismatch", Some("spf.not_authorized"), "v=spf1 -all");
    let ptr = || {
        check(
            "ptr",
            "mismatch",
            Some("ptr.other_name"),
            "OUT.example.org.",
        )
    };
    let of = |more: &str, domain| Sending::of(&config(more), domain);
    let direct = of("", None);
    assert_eq!(status(spf(), &direct), Status::Fail);
    assert_eq!(status(ptr(), &direct), Status::Fail);
    // Mail may leave from the address of another name.
    let named = of("[outbound]\nhostname = \"out.example.org\"\n", None);
    assert_eq!(status(spf(), &named), Status::Warn);
    assert!(dns_fix(&ptr(), &named).ends_with(" out.example.org"));
    assert!(dns_fix(&spf(), &named).contains("add a:out.example.org"));
    let same = of("[outbound]\nhostname = \"Mail.Example.org.\"\n", None);
    assert_eq!(status(spf(), &same), Status::Fail);
    // Terms the check does not look up.
    for term in [
        "a",
        "a:x.example",
        "+a/24",
        "mx:x.example",
        "exists:x.example",
    ] {
        let found = format!("v=spf1 {term} -all");
        let spf = check("spf", "mismatch", Some("spf.not_authorized"), &found);
        assert_eq!(status(spf, &direct), Status::Warn, "{term}");
    }
    let relay = |domains: &str| {
        format!(
            "[[outbound.smarthost]]\nhost = \"r\"\nport = 465\ntls = \"implicit\"\n\
             sender_domains = [{domains}]\n"
        )
    };
    assert_eq!(status(spf(), &of(&relay(""), None)), Status::Warn);
    assert_eq!(status(ptr(), &of(&relay(""), None)), Status::Warn);
    assert!(dns_fix(&spf(), &of(&relay(""), None)).contains("authorize that relay"));
    // Two records are wrong whoever sends.
    let two = || check("spf", "mismatch", Some("spf.multiple"), "v=spf1 -all");
    assert_eq!(status(two(), &of(&relay(""), None)), Status::Fail);
    assert!(dns_fix(&two(), &of(&relay(""), None)).starts_with("merge the records"));
    let one = relay("\"Example.org\"");
    assert!(of(&one, Some("example.org")).relayed);
    assert!(!of(&one, Some("example.net")).relayed);
    assert!(!of(&one, None).relayed);
}

/// Domains that cannot be listed are not "no domain", and stop nothing else.
#[tokio::test]
async fn the_server_is_looked_up_when_the_domains_cannot_be_listed() {
    let (_store, url) = testing::store_and_url().await;
    let (inspected, _) = PostgresStore::inspect(&url).await.unwrap();
    inspected.disconnect().await;
    // `configuration` tells what is wrong with this, not a second finding.
    let config = config("[crypto]\nnameservers = [\"x\"]\n");
    assert!(config.crypto.enabled);
    let resolver = Arc::new(FakeDns::default());
    let found = dns(&config, Arc::new(inspected), None, None, resolver).await;
    assert_eq!(statuses(&found, "dns"), [Status::Unknown]);
    assert_eq!(statuses(&found, "crypto"), []);
    assert!(statuses(&found, "dns mail.example.org").contains(&Status::Fail));
}

/// DNS that does not answer about the addresses of one name.
struct Silent(FakeDns, &'static str, &'static [RecordKind]);

#[async_trait::async_trait]
impl DnsResolver for Silent {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        if name == self.1 && self.2.iter().any(|k| k.as_str() == kind.as_str()) {
            return Err(DnsError::Timeout);
        }
        self.0.lookup(name, kind).await
    }
}

/// A record cannot be told wrong by comparing it with an unknown address.
#[tokio::test]
async fn records_with_addresses_are_unknown_without_the_servers_own() {
    let (store, url) = testing::store_and_url().await;
    let store = Arc::new(store);
    let mail = rp_mail::Mail::new(store.clone(), Arc::new(setup::NoBlobs));
    store.create_domain("good.example").await.unwrap();
    mail.dkim_dns_records("good.example").await.unwrap();
    let config = config("[crypto]\nenabled = false\n");
    let both: &[RecordKind] = &[RecordKind::A, RecordKind::Aaaa];
    for (record, silent, expected) in [
        ("v=spf1 ip4:192.0.2.1 -all", both, Status::Unknown),
        ("v=spf1 ip6:2001:db8::1 -all", &both[1..], Status::Unknown),
        // The family that is missing cannot be the one in the record.
        ("v=spf1 ip4:192.0.2.9 -all", &both[1..], Status::Fail),
        ("v=spf1 ip4:192.0.2.1 -all", &both[..1], Status::Unknown),
        ("v=spf1 ip6:2001:db8::1 -all", &both[..1], Status::Fail),
        // Nothing after `all` counts.
        ("v=spf1 -all ip4:192.0.2.1 a", both, Status::Fail),
        ("v=spf1 ~all ip4:192.0.2.1 a", both, Status::Fail),
        ("v=spf1 ?ALL ip4:192.0.2.1 a", both, Status::Fail),
        ("v=spf1 IP4:192.0.2.1 -all", both, Status::Unknown),
        ("v=spf1 -all", both, Status::Fail),
        ("v=spf1 ip4:192.0.2.9 -all", &[], Status::Fail),
    ] {
        let known = FakeDns::default()
            .with("good.example.", RecordKind::Txt, record)
            .with("mail.example.org.", RecordKind::A, "192.0.2.1");
        let resolver = Arc::new(Silent(known, "mail.example.org.", silent));
        let (inspected, _) = PostgresStore::inspect(&url).await.unwrap();
        let found = dns(&config, Arc::new(inspected), None, None, resolver).await;
        let spf = found.iter().find(|f| f.summary.contains("(spf)")).unwrap();
        assert_eq!(spf.status, expected, "{record}: {spf:?}");
    }
    let wkd = |found: &[&str], unread: (bool, bool)| {
        let mut wkd = check("wkd", "mismatch", Some("wkd.other_host"), "");
        wkd.found = found.iter().map(|found| (*found).to_owned()).collect();
        // What was read before one of the families failed.
        let mut server = vec![check("host", "ok", None, "192.0.2.1")];
        for (kind, failed) in [("A", unread.0), ("AAAA", unread.1)] {
            let mut host = check("host", "error", None, "");
            host.record.kind = kind;
            server.extend(failed.then_some(host));
        }
        let sending = Sending::default().compared_with(&server);
        judge_dns("dns x", &[wkd], &sending)[0].status == Status::Unknown
    };
    assert!(wkd(&["192.0.2.9"], (true, false)));
    assert!(!wkd(&["192.0.2.9"], (false, true)));
    assert!(wkd(&["2001:db8::1"], (false, true)));
    assert!(!wkd(&["2001:db8::1"], (true, false)));
    assert!(wkd(&["192.0.2.1", "2001:db8::1"], (false, true)));
    assert!(!wkd(&["192.0.2.9", "2001:db8::1"], (false, true)));
    assert!(!wkd(&["other.example."], (true, true)));
}

#[tokio::test]
async fn the_ehlo_name_is_judged_by_who_reads_it() {
    let more = "[outbound]\nhostname = \"out.example.org\"\n";
    let relay = "[[outbound.smarthost]]\nhost = \"r\"\nport = 465\ntls = \"implicit\"\n";
    let nothing = ehlo_records(Arc::new(FakeDns::default()), "out.example.org".into()).await;
    let judged = |more: &str| {
        let sending = Sending::of(&config(more), None);
        judge_dns("dns out.example.org", &nothing, &sending).remove(0)
    };
    assert_eq!(judged(more).status, Status::Fail);
    let relayed = judged(&format!("{more}{relay}"));
    assert_eq!(relayed.status, Status::Warn);
    assert!(relayed.fix.unwrap().starts_with("nothing while"));
    // The hostname's own address is where mail arrives, relay or not.
    let sending = Sending::of(&config(&format!("{more}{relay}")), None);
    let mut own = check("host", "missing", None, "");
    own.record.name = "mail.example.org.".into();
    assert_eq!(judge_dns("dns x", &[own], &sending)[0].status, Status::Fail);
    // An address family that cannot be looked up is not left out.
    let known = || {
        FakeDns::default()
            .with("out.example.org.", RecordKind::A, "192.0.2.1")
            .with(
                "1.2.0.192.in-addr.arpa.",
                RecordKind::Ptr,
                "out.example.org.",
            )
    };
    let silent = Silent(known(), "out.example.org.", &[RecordKind::Aaaa]);
    let records = ehlo_records(Arc::new(silent), "out.example.org".into()).await;
    let statuses: Vec<_> = records.iter().map(|r| (r.record.kind, r.status)).collect();
    assert_eq!(statuses, [("AAAA", "error"), ("PTR", "ok")]);
    // Nor hidden by the other's empty answer.
    let silent = Silent(FakeDns::default(), "out.example.org.", &[RecordKind::A]);
    let records = ehlo_records(Arc::new(silent), "out.example.org".into()).await;
    assert_eq!(records[0].status, "error");
}

#[test]
fn advice_that_breaks_nothing() {
    let mut dmarc = check(
        "dmarc",
        "mismatch",
        Some("dmarc.invalid"),
        "v=DMARC1; p=nonee",
    );
    dmarc.record.value = "v=DMARC1; p=quarantine; rua=mailto:x@example.org".into();
    let fix = dns_fix(&dmarc, &Sending::default());
    assert!(
        fix.contains("p=none") && !fix.contains("p=quarantine"),
        "{fix}"
    );
    let bogus = check("dnssec", "mismatch", Some("dnssec.bogus"), "");
    assert!(dns_fix(&bogus, &Sending::default()).contains("do not verify"));
    let second = check("mx", "warning", Some("mx.not_first"), "5 other.example.");
    assert!(dns_fix(&second, &Sending::default()).starts_with("nothing, if"));
}

/// Rule 3: a check that stops or hangs is in the report.
#[tokio::test]
async fn a_check_that_gives_no_result_is_reported() {
    let short = Duration::from_millis(50);
    let checks = vec![
        start("panics", CHECK_LIMIT, async { panic!("on purpose") }),
        start("hangs", short, async {
            // Not for ever: the test's runtime waits for the thread.
            tokio::time::sleep(Duration::from_secs(1)).await;
            Vec::new()
        }),
        (
            "stops".to_owned(),
            tokio::spawn(async { panic!("on purpose") }),
        ),
    ];
    let found = collect(checks).await;
    let told: Vec<_> = found.iter().map(|f| (f.check.as_str(), f.status)).collect();
    let unknown = Status::Unknown;
    assert_eq!(
        told,
        [("panics", unknown), ("hangs", unknown), ("stops", unknown)]
    );
}

#[tokio::test]
async fn every_domain_and_the_server_are_looked_up() {
    let (store, url) = testing::store_and_url().await;
    let config = config("[crypto]\nenabled = false\n");
    let look = |only: Option<&str>, resolver: FakeDns| {
        let (config, url, only) = (config.clone(), url.clone(), only.map(String::from));
        async move {
            let (inspected, _) = PostgresStore::inspect(&url).await.unwrap();
            dns(&config, Arc::new(inspected), None, only, Arc::new(resolver)).await
        }
    };
    let none = look(None, FakeDns::default()).await;
    assert_eq!(statuses(&none, "dns"), [Status::Warn]);
    // The server's own name is looked up without any domain, and with one
    // that has no keys yet.
    assert!(statuses(&none, "dns mail.example.org").contains(&Status::Fail));
    store.create_domain("early.example").await.unwrap();
    let early = look(None, FakeDns::default()).await;
    assert_eq!(statuses(&early, "dns early.example"), [Status::Warn]);
    assert!(statuses(&early, "dns mail.example.org").contains(&Status::Fail));

    let store = Arc::new(store);
    let mail = rp_mail::Mail::new(store.clone(), Arc::new(setup::NoBlobs));
    for domain in ["good.example", "bad.example"] {
        store.create_domain(domain).await.unwrap();
        mail.dkim_dns_records(domain).await.unwrap();
    }
    store.create_domain("new.example").await.unwrap();
    let known = FakeDns::default()
        .with("good.example.", RecordKind::Mx, "10 mail.example.org.")
        .with("mail.example.org.", RecordKind::A, "192.0.2.1");
    let all = look(None, known).await;
    for (domain, has_mx) in [("good.example", true), ("bad.example", false)] {
        let found = statuses(&all, &format!("dns {domain}"));
        assert!(found.contains(&Status::Fail), "{domain}: {found:?}");
        assert_eq!(found.contains(&Status::Ok), has_mx, "{domain}: {found:?}");
    }
    // Rule 1: looking makes no keys.
    assert_eq!(statuses(&all, "dns new.example"), [Status::Warn]);
    assert!(store.dkim_keys("new.example").await.unwrap().is_empty());
    // The address is there and its PTR is not, told once.
    let server = statuses(&all, "dns mail.example.org");
    assert_eq!(server.iter().filter(|s| **s == Status::Ok).count(), 1);
    assert_eq!(server.iter().filter(|s| **s == Status::Fail).count(), 1);

    // With another name in EHLO, that one's address has to have the PTR.
    let named = Arc::new(
        Config::parse(&format!(
            "{BASE}[crypto]\nenabled = false\n[outbound]\nhostname = \"out.example\"\n"
        ))
        .unwrap(),
    );
    let known = FakeDns::default()
        .with("mail.example.org.", RecordKind::A, "192.0.2.1")
        .with("out.example.", RecordKind::A, "192.0.2.2");
    let (inspected, _) = PostgresStore::inspect(&url).await.unwrap();
    let only = Some("bad.example".to_owned());
    let found = dns(&named, Arc::new(inspected), None, only, Arc::new(known)).await;
    let ptr = |check: &str| {
        let about = |f: &&Finding| f.check == check && f.summary.contains("(ptr)");
        found.iter().filter(about).count()
    };
    assert_eq!(ptr("dns mail.example.org"), 0);
    assert_eq!(ptr("dns out.example"), 1);

    let one = look(Some("bad.example"), FakeDns::default()).await;
    assert!(!statuses(&one, "dns bad.example").is_empty());
    assert!(statuses(&one, "dns good.example").is_empty());
    let other = look(Some("other.example"), FakeDns::default()).await;
    assert_eq!(statuses(&other, "dns other.example"), [Status::Fail]);
}

#[tokio::test]
async fn every_page_of_domains_is_read() {
    let store = testing::store().await;
    for n in 0..=DOMAIN_PAGE {
        store.create_domain(&format!("d{n}.example")).await.unwrap();
    }
    assert_eq!(
        domains(&store).await.unwrap().len(),
        DOMAIN_PAGE as usize + 1
    );
}

#[tokio::test]
async fn a_managed_certificate_that_cannot_be_read_is_unknown() {
    let store = testing::store().await;
    store.disconnect().await;
    let managed = config("[tls]\nmanaged = true\n");
    let (_, findings) = certificate(&managed, Some(&Arc::new(store))).await;
    assert_eq!(statuses(&findings, "certificate"), [Status::Unknown]);
}

#[tokio::test]
async fn certificate_files() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = setup::self_signed("mail.example.org", 30).unwrap();
    let (_, other_key) = setup::self_signed("mail.example.org", 30).unwrap();
    let paths = [dir.path().join("c.pem"), dir.path().join("k.pem")];
    std::fs::write(&paths[0], cert).unwrap();
    std::fs::write(&paths[1], key).unwrap();
    let files = config(&format!(
        "[tls]\ncert = \"{}\"\nkey = \"{}\"\n",
        paths[0].display(),
        paths[1].display()
    ));
    let (loaded, findings) = certificate(&files, None).await;
    assert!(loaded.is_some());
    assert_eq!(statuses(&findings, "certificate"), [Status::Warn]);
    std::fs::write(&paths[1], other_key).unwrap();
    let (_, findings) = certificate(&files, None).await;
    assert_eq!(statuses(&findings, "certificate"), [Status::Fail]);
    let (_, findings) = certificate(&config(""), None).await;
    assert_eq!(statuses(&findings, "certificate"), [Status::Fail]);
}

#[tokio::test]
async fn blob_store_trouble() {
    let dir = tempfile::tempdir().unwrap();
    let at = |path: &Path| {
        let text = BASE.replace("path = \"/x\"", &format!("path = \"{}\"", path.display()));
        Config::parse(&text).unwrap()
    };
    // Not made: it may be a volume that is not mounted.
    let missing = dir.path().join("not-mounted");
    assert_eq!(blobs(&at(&missing)).await[0].status, Status::Warn);
    assert!(!missing.exists());
    // There, and out of reach: not the same as missing.
    use std::os::unix::fs::PermissionsExt;
    let closed = dir.path().join("closed");
    std::fs::create_dir_all(closed.join("blobs")).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let found = blobs(&at(&closed.join("blobs"))).await[0].status;
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(found, Status::Fail);
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    assert_eq!(blobs(&at(&file)).await[0].status, Status::Fail);
}

/// Base64 in the lines of 64 characters that PEM wants.
fn wrapped(text: &str) -> String {
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    lines.join("\n")
}

/// What a file names is used, not only read (each of these stopped `serve`
/// while doctor found nothing wrong).
#[test]
fn files_that_cannot_be_used_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    // The PEM of something that is no certificate.
    std::fs::write(
        &file,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let path = file.display();
    let error = |more: &str| match config(more).check_serve() {
        Ok(()) => panic!("accepted: {more}"),
        Err(error) => format!("{error:#}"),
    };
    let missing = "[tls]\nmanaged = true\nacme_roots = \"/nowhere.pem\"\n";
    assert!(error(missing).contains("acme_roots"));
    let roots = format!("[tls]\nmanaged = true\nacme_roots = \"{path}\"\n");
    assert!(error(&roots).contains("roots"));
    let anchor = format!("[outbound]\ndnssec_trust_anchor = \"{path}\"\n");
    assert!(error(&anchor).contains("[outbound] DNS settings"));
    let fetch = format!("[crypto]\nfetch_roots = [\"{path}\"]\n");
    assert!(error(&fetch).contains("fetch_roots"));
    // An X.509 version 2 certificate: well formed, but no root for rustls.
    let made = rcgen::generate_simple_self_signed(vec!["ca.example".into()]).unwrap();
    let mut der = made.cert.der().to_vec();
    let version = [0xa0, 3, 2, 1, 2];
    let at = der.windows(5).position(|bytes| bytes == version).unwrap();
    der[at + 4] = 1;
    let text = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der);
    let text = wrapped(&text);
    let pem = format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n");
    std::fs::write(&file, pem).unwrap();
    assert!(rp_crypto::x509::pem_chain(&std::fs::read(&file).unwrap()).is_ok());
    assert!(error(&fetch).contains("fetch_roots"));
    // Not used, so no reason to stop.
    let idle = anchor + "queue_worker = false\n";
    assert!(config(&idle).check_serve().is_ok());
    let off = "[crypto]\nenabled = false\nnameservers = [\"x\"]\n";
    assert!(config(off).check_serve().is_ok());
    // The ACME controller asks them on a node that does not deliver, too.
    let managed = "[outbound]\nqueue_worker = false\nnameservers = [\"x\"]\n\
                   [tls]\nmanaged = true\n";
    assert!(error(managed).contains("nameservers"));
}

#[test]
fn every_crypto_setting_arrives() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("root.pem");
    let made = rcgen::generate_simple_self_signed(vec!["ca.example".into()]).unwrap();
    std::fs::write(&file, made.cert.pem()).unwrap();
    let config = config(&format!(
        "[crypto]\nkeyserver = \"https://keys.example\"\nallow_private_fetch = true\n\
         fetch_port = 4443\nnameservers = [\"192.0.2.1:53\"]\nfetch_roots = [\"{}\"]\n",
        file.display()
    ));
    let made = config.crypto.settings("mail.example.org").unwrap();
    assert_eq!(made.authserv_id, "mail.example.org");
    assert_eq!(made.keyserver, "https://keys.example");
    assert!(made.allow_private_fetch);
    assert_eq!(made.fetch_port, Some(4443));
    assert_eq!(
        made.nameservers,
        Some(vec!["192.0.2.1:53".parse().unwrap()])
    );
    assert_eq!(made.fetch_roots.len(), 1);
}

#[test]
fn what_serve_refuses() {
    let relay = |user: &str| {
        format!("[[outbound.smarthost]]\nhost = \"h\"\nport = 1\ntls = \"implicit\"\n{user}")
    };
    let half = relay("username = \"u\"\n");
    let refused = |more: &str| config(more).check_serve().is_err();
    assert!(!refused(""));
    assert!(!refused(&relay("")));
    for more in [
        "[submission]\nlisten = \"127.0.0.1:0\"\n",
        "[imap]\ntls_listen = \"127.0.0.1:0\"\n",
        "[http]\nlisten = \"127.0.0.1:0\"\n",
        "[tracking]\nretention_days = 0\n",
        "[outbound]\nnameservers = [\"x\"]\n",
        "[antispam]\nnameservers = [\"x\"]\n",
        "[crypto]\nnameservers = [\"x\"]\n",
        "[crypto]\nfetch_roots = [\"/nowhere.pem\"]\n",
        "[calendar]\ndefault_time_zone = \"Mars/X\"\n",
        "[mcp]\nenabled = true\npublic_url = \"ftp://x\"\n",
        "[antispam]\ncontent_filter = false\n[classify]\nlisten = \"127.0.0.1:1\"\n",
        &half,
    ] {
        assert!(refused(more), "{more}");
    }
    // What this node does not use does not stop it.
    let idle = format!("[outbound]\nqueue_worker = false\nnameservers = [\"x\"]\n{half}");
    assert!(!refused(&idle));
    assert!(!refused(
        "[calendar]\nenabled = false\ndefault_time_zone = \"Mars/X\"\n"
    ));
}

#[tokio::test]
async fn credentials_in_urls_are_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    let s3 = |endpoint: &str| {
        BASE.replace(
            "backend = \"fs\"\n[blobs.fs]\npath = \"/x\"",
            &format!("backend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nendpoint = \"{endpoint}\""),
        )
    };
    for text in [
        s3("AKIA:hunter22@s3.example"),
        s3("s3://AKIA:hunt er22 hunter22@s3.example"),
        format!("{BASE}[classify]\nai_nodes = [\"https://u:hunter22@ai\"]\n"),
        format!("{BASE}[mcp]\nenabled = true\npublic_url = \"https://u:hunter22@h\"\n"),
    ] {
        std::fs::write(&path, text).unwrap();
        let report = examine(&path, &args()).await;
        let text = report.text();
        assert!(!report.healthy(), "{text}");
        assert!(!text.contains("er22"), "{text}");
    }
}

/// Whatever says it: the name of a check, its text or its advice.
#[tokio::test]
async fn no_finding_shows_credentials() {
    let finding = Finding::fail(
        "smarthost smtp://u:hunter22@relay.example",
        "u:hunter22@relay.example: failed",
        "see u:hunter22@relay.example",
    );
    let text = serde_json::to_string(&finding).unwrap();
    assert!(!text.contains("hunter22"), "{text}");
    let dmarc = "v=DMARC1; p=none; rua=mailto:a@example.org,mailto:b@example.org";
    assert_eq!(shown(dmarc), dmarc);
    let nobody = closed_port().await;
    let relay = config(&format!(
        "[outbound]\nnameservers = [\"{nobody}\"]\n[[outbound.smarthost]]\n\
         host = \"smtp://u:hunter22@relay.example\"\nport = 1\ntls = \"implicit\"\n"
    ));
    let found = collect(outbound(&relay, &[])).await;
    assert_eq!(found.len(), 1);
    let text = serde_json::to_string(&found).unwrap();
    assert!(!text.contains("hunter22"), "{text}");
}

/// Spaces and colons in the password included, in the text and in JSON.
#[tokio::test]
async fn hosts_with_credentials_are_refused_and_not_shown() {
    let secret = "smtp://u:hun ter:22 x@relay.example";
    let nobody = closed_port().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    let args = DoctorArgs {
        offline: false,
        smtp_hosts: vec![secret.into()],
        ..args()
    };
    // The user without a password is refused too, with the host's name.
    let relay = format!(
        "{BASE}[[outbound.smarthost]]\nhost = \"{secret}\"\nport = 1\n\
         tls = \"implicit\"\nusername = \"u\"\n"
    );
    let direct = format!("{BASE}[outbound]\nnameservers = [\"{nobody}\"]\n");
    for (text, told) in [
        (BASE.replace("mail.example.org", secret), "hostname is not"),
        (
            format!("{BASE}[outbound]\nhostname = \"{secret}\"\n"),
            "[outbound] hostname is not",
        ),
        (relay, "[[outbound.smarthost]] host is not"),
        // Only the option has it.
        (direct, "cannot find the address of <left out>"),
    ] {
        std::fs::write(&path, text).unwrap();
        let report = examine(&path, &args).await;
        assert!(!report.healthy());
        let text = report.text();
        assert!(text.contains(told), "{told}: {text}");
        for text in [text, serde_json::to_string(&report).unwrap()] {
            for part in ["hun", "ter:22", "relay.example"] {
                assert!(!text.contains(part), "{part}: {text}");
            }
        }
    }
}

/// A closed output is an error to return, not a panic.
#[tokio::test]
async fn a_report_that_cannot_be_written_is_an_error() {
    struct Closed;
    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    for json in [false, true] {
        let args = DoctorArgs { json, ..args() };
        assert!(run(&path, &args, &mut Closed).await.is_err());
        assert!(!run(&path, &args, &mut Vec::new()).await.unwrap());
    }
}

#[test]
fn a_word_with_credentials_is_left_out() {
    let shown = without_credentials("smarthost u:hunter22@h needs both");
    assert_eq!(shown, "smarthost <left out> needs both");
}

#[test]
fn a_refusal_of_doctor_alone_is_unknown() {
    for why in [
        "unsupported startup parameter in options: default_transaction_read_only",
        "sorry, too many clients already",
        "remaining connection slots are reserved",
    ] {
        assert_eq!(judge_unopened(why).status, Status::Unknown, "{why}");
    }
    assert_eq!(judge_unopened("connection refused").status, Status::Fail);
}

#[test]
fn a_server_with_the_old_hostname_is_not_another_program() {
    let greeting = |line: &str| {
        let open = Reached::Open(line.into());
        let results = [("smtp", "a:25".to_owned(), Greeting::Smtp, open)];
        judge_listeners(&results, "mail.example.org").remove(0)
    };
    let old = greeting("220 old.example.org ESMTP RustPost");
    assert_eq!(old.status, Status::Fail);
    assert!(old.fix.unwrap().starts_with("restart the server"));
    let other = greeting("220 mail.example.org ESMTP Postfix");
    assert!(other.fix.unwrap().starts_with("stop that program"));
}

#[tokio::test]
async fn the_name_in_ehlo_is_checked_by_its_own_addresses() {
    let known = || FakeDns::default().with("out.example.", RecordKind::A, "192.0.2.2");
    let ptr = "2.2.0.192.in-addr.arpa.";
    let check = async |dns: FakeDns| {
        let records = ehlo_records(Arc::new(dns), "out.example".into()).await;
        judge_dns("dns out.example", &records, &Sending::default())
            .iter()
            .map(|f| f.status)
            .collect::<Vec<_>>()
    };
    assert_eq!(check(FakeDns::default()).await, [Status::Fail]);
    assert_eq!(check(known()).await, [Status::Fail]);
    let other = known().with(ptr, RecordKind::Ptr, "x.example.");
    assert_eq!(check(other).await, [Status::Fail]);
    let right = known().with(ptr, RecordKind::Ptr, "OUT.example.");
    assert_eq!(check(right).await, [Status::Ok]);
}

/// Rules 2 and 6 for the program itself.
#[test]
fn the_exit_status_of_the_program() {
    assert_eq!(exit_status(true), 0);
    assert_eq!(exit_status(false), 1);
}

#[tokio::test]
async fn a_file_serve_refuses_or_a_cut_url_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let nobody = closed_port().await;
    let url = "postgres://rustpost:hunt/er22@h/x";
    let path = write_config(dir.path(), url, nobody, nobody);
    let mut text = std::fs::read_to_string(&path).unwrap();
    text += "[tracking]\nretention_days = 0\n";
    std::fs::write(&path, text).unwrap();
    let report = examine(&path, &args()).await;
    assert_eq!(statuses(&report.checks, "configuration"), [Status::Fail]);
    let text = report.text();
    assert!(text.contains("write / as %2F"), "{text}");
    assert!(!text.contains("er22"), "{text}");
}

#[test]
fn a_password_that_cuts_the_url_short() {
    assert!(badly_escaped("postgres://u:hunt/er22@h/x"));
    assert!(badly_escaped("postgres://u:hunt?er22@h/x"));
    assert!(badly_escaped("postgres://u:hunt#er22@h/x"));
    assert!(!badly_escaped(
        "postgres://u:hunter22@h/x?application_name=a@b"
    ));
}

#[test]
fn dnssec_by_what_the_resolver_does() {
    assert_eq!(judge_dnssec(false, false, "").status, Status::Unknown);
    assert_eq!(judge_dnssec(false, true, "").status, Status::Unknown);
    assert_eq!(judge_dnssec(true, false, "").status, Status::Warn);
    assert_eq!(judge_dnssec(true, true, "").status, Status::Fail);
}

#[tokio::test]
async fn a_silent_resolver_says_nothing_about_dnssec() {
    let nobody = closed_port().await;
    let look = async |mode: &str| {
        dnssec(&config(&format!(
            "[outbound]\nnameservers = [\"{nobody}\"]\ndnssec = \"{mode}\"\n"
        )))
        .await
        .status
    };
    let (auto, validate) = tokio::join!(look("auto"), look("validate"));
    assert_eq!([auto, validate], [Status::Unknown; 2]);
}

#[tokio::test]
async fn a_relay_is_looked_up_as_deliveries_do() {
    let port = greeter("").await.port();
    let mut known = rp_queue::StaticResolver::default();
    known
        .hosts
        .insert("relay.internal".into(), vec![Ipv4Addr::LOCALHOST.into()]);
    let known: Arc<dyn rp_queue::Resolve> = Arc::new(known);
    let status = async |host: &str| smarthost(known.clone(), host.into(), port).await.status;
    assert_eq!(status("relay.internal").await, Status::Ok);
    let gone = smarthost(known.clone(), "gone.internal".into(), port).await;
    assert_eq!(gone.status, Status::Fail);
    assert!(gone.summary.contains("no address"), "{}", gone.summary);
    // `[outbound] nameservers` are asked, and nobody is there.
    let nobody = closed_port().await;
    let config = config(&format!("[outbound]\nnameservers = [\"{nobody}\"]\n"));
    let resolver = queue_resolver(&config).unwrap();
    let broken = smarthost(resolver, "localhost.example".into(), port).await;
    assert_eq!(broken.status, Status::Unknown);
}

#[tokio::test]
async fn a_node_that_does_not_deliver_needs_no_dnssec() {
    let nobody = closed_port().await;
    let idle = config(&format!(
        "[outbound]\nqueue_worker = false\ndnssec = \"validate\"\nnameservers = [\"{nobody}\"]\n"
    ));
    assert_eq!(dnssec(&idle).await.status, Status::Ok);
    // Nor one whose relay takes all mail; one for some domains is no help.
    let relayed = |senders: &str| {
        config(&format!(
            "[outbound]\ndnssec = \"validate\"\nnameservers = [\"{nobody}\"]\n\
             [[outbound.smarthost]]\nhost = \"h\"\nport = 1\ntls = \"implicit\"\n\
             sender_domains = [{senders}]\n"
        ))
    };
    assert_eq!(dnssec(&relayed("")).await.status, Status::Ok);
    let some = dnssec(&relayed("\"example.org\"")).await;
    assert_eq!(some.status, Status::Unknown);
}

#[tokio::test]
async fn port_25_is_judged_by_the_greeting() {
    let hosts = ["mx.example".to_owned()];
    let judge = |results: Vec<Reached>| judge_port_25(&results, &hosts).status;
    let open = greeter("220 mx.example ESMTP\r\n").await;
    let refused = greeter("554 5.7.1 blocked\r\n").await;
    let silent = greeter("").await;
    let closed = closed_port().await;
    // One family without a route does not matter.
    assert_eq!(judge(reach_all(vec![closed, open]).await), Status::Ok);
    assert_eq!(judge(reach_all(vec![closed, refused]).await), Status::Warn);
    assert_eq!(judge(reach_all(vec![closed, silent]).await), Status::Fail);
    assert_eq!(judge(Vec::new()), Status::Unknown);
}

#[tokio::test(start_paused = true)]
async fn a_silent_port_ends() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    assert!(matches!(reach(address, true).await, Reached::Closed(_)));
}

/// Rule 2, for what cannot be cancelled: a thread asleep in the system.
#[test]
fn a_blocked_thread_is_left_behind() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = std::time::Instant::now();
    let limit = Duration::from_millis(50);
    let (blocked, waiting, panicked) = runtime.block_on(async {
        (
            limited(limit, async {
                std::thread::sleep(Duration::from_secs(20));
            })
            .await,
            limited(limit, std::future::pending::<()>()).await,
            limited::<()>(limit, async { panic!("on purpose") }).await,
        )
    });
    runtime.shutdown_background();
    assert!(blocked.unwrap_err().starts_with("no result"));
    assert!(waiting.unwrap_err().starts_with("no result"));
    assert_eq!(panicked.unwrap_err(), STOPPED);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test]
async fn a_relay_for_everything_replaces_port_25() {
    let relay = greeter("").await.port();
    let hosts = ["127.0.0.1".to_owned()];
    let run = async |port: u16, top: &str, senders: &str| {
        let config = config(&format!(
            "[outbound]\nsmtp_port = {relay}\n{top}\
             [[outbound.smarthost]]\nhost = \"127.0.0.1\"\nport = {port}\n\
             tls = \"implicit\"\nsender_domains = [{senders}]\n"
        ));
        collect(outbound(&config, &hosts)).await
    };
    let all = run(relay, "", "").await;
    assert_eq!(statuses(&all, "smarthost 127.0.0.1"), [Status::Ok]);
    assert!(statuses(&all, "port 25 out").is_empty());
    let some = run(relay, "", "\"example.org\"").await;
    assert_eq!(statuses(&some, "port 25 out"), [Status::Fail]);
    let closed = run(closed_port().await.port(), "", "").await;
    assert_eq!(statuses(&closed, "smarthost 127.0.0.1"), [Status::Fail]);
    let idle = run(relay, "queue_worker = false\n", "\"example.org\"").await;
    assert_eq!(statuses(&idle, "port 25 out"), [Status::Ok]);
    assert_eq!(idle.len(), 1);
}

#[tokio::test]
async fn a_listener_is_found_on_any_of_its_addresses() {
    // `[::]` where only IPv4 answers, as with IPv6 switched off.
    let port = greeter("").await.port();
    let reached = reach_listener(&format!("[::]:{port}"), Greeting::None).await;
    assert!(matches!(reached, Reached::Open(_)), "{reached:?}");
    let reached = reach_listener(&format!("localhost:{port}"), Greeting::None).await;
    assert!(matches!(reached, Reached::Open(_)), "{reached:?}");
}

#[test]
fn every_listener_is_checked() {
    let all = config(
        "[submission]\nlisten = \"a:1\"\ntls_listen = \"a:2\"\n\
         [imap]\nlisten = \"a:3\"\ntls_listen = \"a:4\"\n\
         [managesieve]\nlisten = \"a:5\"\n\
         [http]\nlisten = \"a:6\"\nacme_listen = \"a:7\"\n\
         [classify]\nlisten = \"127.0.0.1:8\"\n",
    );
    let ports: Vec<_> = configured_listeners(&all)
        .into_iter()
        .map(|(_, listen, _)| listen.rsplit(':').next().unwrap().to_owned())
        .collect();
    assert_eq!(ports, ["0", "1", "2", "3", "4", "5", "8", "6", "7"]);
}

#[test]
fn a_full_server_is_still_ours() {
    let ours = |greeting, line| is_ours(greeting, line, "mail.example.org");
    assert!(ours(Greeting::Smtp, "421 4.3.2 too many connections"));
    assert!(ours(Greeting::Imap, "* BYE too many connections"));
    assert!(!ours(Greeting::Smtp, "421 other.example busy"));
    assert!(!ours(Greeting::Imap, "* OK Dovecot ready."));
}

#[test]
fn listeners_all_closed_is_one_finding() {
    let closed = || Reached::Closed("refused".into());
    let results = [
        ("smtp", "0.0.0.0:25".to_owned(), Greeting::Smtp, closed()),
        ("imaps", "0.0.0.0:993".to_owned(), Greeting::None, closed()),
    ];
    let findings = judge_listeners(&results, "mail.example.org");
    assert_eq!(findings.len(), 1);
    assert!(findings[0].summary.contains("not running"));
}

#[test]
fn disk_and_memory() {
    const GIB: u64 = 1024 * MIB;
    assert_eq!(judge_disk(255 * MIB, GIB).status, Status::Fail);
    assert_eq!(judge_disk(1023 * MIB, 10 * GIB).status, Status::Warn);
    assert_eq!(judge_disk(40 * GIB, 1000 * GIB).status, Status::Warn);
    assert_eq!(judge_disk(60 * GIB, 1000 * GIB).status, Status::Ok);
    let machine = || Ok("MemTotal:        1964000 kB\nMemFree: 1 kB\n".to_owned());
    let limit = |text: &str| Some(text.to_owned());
    assert_eq!(
        memory_limit(machine(), limit("max\n")),
        Ok(1_964_000 * 1024)
    );
    assert_eq!(memory_limit(machine(), None), Ok(1_964_000 * 1024));
    assert_eq!(memory_limit(machine(), limit("268435456\n")), Ok(256 * MIB));
    let unread = || Err("denied".to_owned());
    assert_eq!(memory_limit(unread(), limit("268435456\n")), Ok(256 * MIB));
    assert_eq!(
        memory_limit(unread(), limit("max\n")),
        Err("denied".to_owned())
    );
    assert!(memory_limit(Ok("nothing".into()), None).is_err());
    assert_eq!(memory().len(), usize::from(cfg!(target_os = "linux")));
    assert_eq!(judge_memory(256 * MIB).status, Status::Warn);
    assert_eq!(judge_memory(490 * MIB).status, Status::Ok);
}

#[test]
fn only_a_failure_makes_the_exit_status_1() {
    let report = |status| Report {
        version: "0",
        time_zones: "x".into(),
        hostname: None,
        checks: vec![Finding::new("a", status, "b", None)],
    };
    assert!(report(Status::Ok).healthy());
    assert!(report(Status::Warn).healthy());
    assert!(report(Status::Unknown).healthy());
    assert!(!report(Status::Fail).healthy());
}
