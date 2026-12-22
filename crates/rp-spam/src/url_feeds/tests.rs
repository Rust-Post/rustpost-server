use super::*;
use crate::decide::{Disposition, URL_FEED_REASON, policy};
use crate::settings::{AnalyzerSettings, Settings};
use crate::test_support::{LOCAL, input_with, rules};
use std::cell::RefCell;
use std::fmt::Write as _;

// --- parse --------------------------------------------------------------

fn hosts(list: &FeedList) -> Vec<String> {
    let mut out: Vec<String> = list.hosts.iter().map(|h| h.to_string()).collect();
    out.sort();
    out
}

#[test]
fn parses_plain_hosts_files_and_urls() {
    let body = b"# CERT style\n\
        allegrolokalnie.87lf0f5rezerwacja4vb.shop\n\
        Evil.Com.\n\
        \n\
        0.0.0.0 tracker.bad.com\n\
        127.0.0.1\tmalware.bad.com  # inline comment\n\
        https://phish.example.net/login?x=1\n\
        ! adblock comment\n\
        b\xc3\xbccher-login.com\n";
    let list = parse(body).unwrap();
    assert_eq!(
        hosts(&list),
        [
            "allegrolokalnie.87lf0f5rezerwacja4vb.shop",
            "evil.com",
            "malware.bad.com",
            "phish.example.net",
            "tracker.bad.com",
            "xn--bcher-login-thb.com",
        ]
    );
}

#[test]
fn public_suffixes_addresses_and_single_labels_are_never_entries() {
    // Rule 11: none of these may catch a whole top-level domain.
    let body = b"a.com\nb.com\nc.com\nd.com\nf.com\n\
        com\ngithub.io\n203.0.113.9\nlocalhost\nco.uk\n";
    let list = parse(body).unwrap();
    assert_eq!(hosts(&list), ["a.com", "b.com", "c.com", "d.com", "f.com"]);
}

#[test]
fn an_error_page_or_an_empty_download_is_not_a_list() {
    // Rule 12: a captive portal or an HTML error page.
    let html = b"<html>\n<head><title>502 Bad Gateway</title></head>\n<body>\n\
        <a href=\"https://www.google.com/\">Google</a>\n\
        see www.google.com\n</body>\n</html>\n";
    assert!(parse(html).is_err());
    assert!(parse(b"").is_err());
    assert!(parse(b"# only comments\n\n").is_err());
    // Text in front of a host is not a hosts-file line.
    let list = parse(b"a.com\nb.com\nc.com\nsee www.google.com\n").unwrap();
    assert!(!list.contains("www.google.com"));
    // A long header of comments is not garbage.
    let list = parse(b"# one\n# two three\n! four five\n# six\n# seven\nevil.com\n").unwrap();
    assert_eq!(hosts(&list), ["evil.com"]);
    // An unknown top-level domain is no entry: a page saying "index.html".
    assert!(parse(b"index.html\n").is_err());
    assert!(parse(b"evil.com\nindex.html\n").unwrap().len() == 1);
    // Half good is still a list.
    assert!(parse(b"a.com\nnot a host\n").is_ok());
    assert!(parse(b"a.com\nnot a host\nnor this\n").is_err());
}

#[test]
fn a_list_has_at_most_its_limit_of_entries() {
    let body = b"a.com\nb.com\nc.com\na.com\n";
    assert_eq!(parse_at_most(body, 3).unwrap().len(), 3);
    assert!(parse_at_most(body, 2).is_err());
}

#[test]
fn a_host_matches_itself_and_its_parents_never_the_suffix() {
    let list = FeedList::from_hosts(["evil.com", "deep.host.example.co.uk"]);
    assert_eq!(list.find("evil.com"), Some("evil.com"));
    assert_eq!(list.find("a.b.evil.com"), Some("evil.com"));
    assert_eq!(
        list.find("x.deep.host.example.co.uk"),
        Some("deep.host.example.co.uk")
    );
    assert_eq!(list.find("host.example.co.uk"), None);
    assert_eq!(list.find("notevil.com"), None);
    assert_eq!(list.find("example"), None);
}

// --- the analyzer -------------------------------------------------------

const CERT: &str = crate::settings::CERT_POLSKA_FEED;
const OTHER: &str = "https://lists.example.org/suspicious.txt";

fn feed(name: &str, url: &str, action: FeedAction) -> UrlFeed {
    UrlFeed {
        name: name.into(),
        url: url.into(),
        enabled: true,
        action,
        refresh_minutes: 60,
    }
}

fn shelf(lists: &[(&str, &[&str])]) -> Arc<Shelf> {
    let shelf = Arc::new(Shelf::default());
    shelf.set(
        lists
            .iter()
            .map(|(url, hosts)| ((*url).to_owned(), Arc::new(FeedList::from_hosts(*hosts))))
            .collect(),
    );
    shelf
}

fn message(body: &str) -> String {
    format!("From: a@sender.com\nTo: b@{LOCAL}\nSubject: test\n\n{body}\n")
}

/// The message the filter let through (one link, plain text).
const REPORTED: &str = "https://allegrolokalnie.87lf0f5rezerwacja4vb.shop/";

#[test]
fn a_listed_link_is_reported_with_its_host_and_feed() {
    let shelf = shelf(&[(CERT, &["allegrolokalnie.87lf0f5rezerwacja4vb.shop"])]);
    let analyzer = UrlFeeds::new(shelf);
    let input = input_with(&message(REPORTED), None, Settings::default());
    let output = analyzer.check(&input).unwrap();
    assert_eq!(rules(&output), ["URL_FEED_JUNK"]);
    // Rule 10: host and feed name, never the path.
    assert_eq!(
        output.hits[0].evidence,
        ["allegrolokalnie.87lf0f5rezerwacja4vb.shop (CERT Polska)"]
    );
}

#[test]
fn the_cut_domain_of_the_first_report_matches_nothing() {
    // The first message ended in ".sho": a different name.
    let shelf = shelf(&[(CERT, &["allegrolokalnie.87lf0f5rezerwacja4vb.shop"])]);
    let input = input_with(
        &message("https://allegrolokalnie.87lf0f5rezerwacja4vb.sho"),
        None,
        Settings::default(),
    );
    assert!(UrlFeeds::new(shelf).check(&input).unwrap().hits.is_empty());
}

#[test]
fn only_feeds_enabled_in_the_message_settings_count() {
    // Rule 8: the shelf still has the list; the settings say no more.
    let shelf = shelf(&[(CERT, &["evil.com"]), (OTHER, &["evil.com", "odd.com"])]);
    let analyzer = UrlFeeds::new(shelf);
    let mut settings = Settings::default();
    settings.urls.feeds = vec![
        UrlFeed {
            enabled: false,
            ..feed("CERT Polska", CERT, FeedAction::Junk)
        },
        feed("Other", OTHER, FeedAction::Score),
    ];
    let input = input_with(
        &message("https://www.evil.com/ https://odd.com/"),
        None,
        settings.clone(),
    );
    let output = analyzer.check(&input).unwrap();
    assert_eq!(rules(&output), ["URL_FEED"]);
    assert_eq!(
        output.hits[0].evidence,
        ["www.evil.com (Other)", "odd.com (Other)"]
    );
    // A feed the shelf does not have yet, or none enabled: skipped.
    settings.urls.feeds = vec![feed("New", "https://new.com/list", FeedAction::Junk)];
    let input = input_with(&message("https://www.evil.com/"), None, settings);
    assert!(matches!(analyzer.check(&input), Err(Failure::Skipped(_))));
}

#[test]
fn own_allowlisted_protected_and_address_links_never_match() {
    // Rule 9, even when a list names them.
    let shelf = shelf(&[(
        CERT,
        &[
            "mail.rustpost.com",
            "partner.com",
            "mybank.com",
            "paypal.com",
            "evil-tenant.sharepoint.com",
            "evil.com",
        ],
    )]);
    let mut settings = Settings::default();
    settings.urls.allowlist = vec!["partner.com".into()];
    settings.phishing.protected_domains = vec!["mybank.com".into()];
    let mut input = input_with(
        &message(
            "https://mail.rustpost.com/ https://www.partner.com/ https://login.mybank.com/ \
             https://www.paypal.com/ http://203.0.113.5/ https://evil.com/ https://evil.com/again \
             https://evil-tenant.sharepoint.com/sites/x https://sharepoint.com/",
        ),
        None,
        settings,
    );
    input.local_domains = Arc::new(vec!["rustpost.com".into()]);
    let output = UrlFeeds::new(shelf).check(&input).unwrap();
    // A protected or brand domain named itself never matches; a host a
    // phisher rents under a brand's domain does. One line per host.
    assert_eq!(
        output.hits[0].evidence,
        [
            "evil.com (CERT Polska)",
            "evil-tenant.sharepoint.com (CERT Polska)"
        ]
    );
}

#[test]
fn the_skip_reason_tells_disabled_from_not_yet_downloaded() {
    let analyzer = UrlFeeds::new(Arc::new(Shelf::default()));
    let input = input_with(&message(REPORTED), None, Settings::default());
    assert_eq!(
        analyzer.check(&input),
        Err(Failure::Skipped("no feed downloaded yet".into()))
    );
    let mut settings = Settings::default();
    settings.urls.feeds[0].enabled = false;
    let input = input_with(&message(REPORTED), None, settings);
    assert_eq!(
        analyzer.check(&input),
        Err(Failure::Skipped("no feed enabled".into()))
    );
}

// --- the decision -------------------------------------------------------

fn engine(shelf: Arc<Shelf>, settings: Settings) -> crate::Engine {
    let mut analyzers = crate::offline_analyzers();
    analyzers.push(url_feeds(shelf));
    crate::Engine::new(
        settings,
        1,
        analyzers,
        Arc::new(crate::metrics::Metrics::default()),
    )
}

fn request(raw: &str) -> crate::engine::Request {
    let input = input_with(raw, None, Settings::default());
    crate::engine::Request {
        raw: input.raw.clone(),
        envelope: input.envelope.clone(),
        auth: input.auth.clone(),
        authenticated_domain: Some("sender.com".into()),
        local_domains: input.local_domains.clone(),
        purpose: crate::engine::Purpose::Test,
    }
}

fn auth() -> rp_antispam::Verdict {
    rp_antispam::decide(
        &rp_antispam::Scoring::default(),
        rp_antispam::Facts {
            auth: rp_antispam::AuthResults::temp_error(),
            listings: Vec::new(),
            rule: None,
            helo: rp_antispam::Helo::Resolves,
            has_date: true,
            has_message_id: true,
            has_from: true,
        },
    )
}

async fn decide_for(shelf: Arc<Shelf>, settings: Settings, raw: &str) -> crate::Decision {
    let engine = engine(shelf, settings.clone());
    let analysis = engine.analyze(request(raw)).await;
    let policy = policy(5.0, 12.0, &settings, None, None);
    crate::evaluate(&analysis, &auth(), &[policy]).recipients[0]
        .decision
        .clone()
}

#[tokio::test]
async fn the_reported_message_goes_to_junk() {
    let shelf = shelf(&[(CERT, &["allegrolokalnie.87lf0f5rezerwacja4vb.shop"])]);
    let raw = format!(
        "From: Jorge <jorge@sender.com>\nTo: jorge@{LOCAL}\nSubject: test\n\
         Date: Mon, 21 Dec 2026 03:06:38 +0000\nMessage-ID: <a@sender.com>\n\n{REPORTED}\n"
    );
    let decision = decide_for(shelf.clone(), Settings::default(), &raw).await;
    assert_eq!(decision.disposition, Disposition::Junk);
    assert_eq!(decision.reason, URL_FEED_REASON);
    assert!(
        decision.total < 5.0,
        "the floor, not the score: {}",
        decision.total
    );

    // Without the list it is delivered: the floor is the feed's doing.
    let empty = Arc::new(Shelf::default());
    let decision = decide_for(empty, Settings::default(), &raw).await;
    assert_eq!(decision.disposition, Disposition::Inbox);

    // A feed whose action is "score" only adds its weight.
    let mut settings = Settings::default();
    settings.urls.feeds[0].action = FeedAction::Score;
    let decision = decide_for(shelf.clone(), settings, &raw).await;
    assert_eq!(decision.disposition, Disposition::Inbox);

    // Observing the analyzer records the signal and decides nothing.
    let mut settings = Settings::default();
    settings.analyzers.insert(
        catalog::URL_FEEDS.into(),
        AnalyzerSettings {
            observe: true,
            ..AnalyzerSettings::default()
        },
    );
    let decision = decide_for(shelf, settings, &raw).await;
    assert_eq!(decision.disposition, Disposition::Inbox);
}

#[tokio::test]
async fn the_floor_holds_when_another_url_rule_wins_the_group() {
    // URL_BLOCKLISTED and URL_FEED_JUNK share a correlation group.
    let shelf = shelf(&[(CERT, &["evil.com"])]);
    let mut settings = Settings::default();
    settings.urls.blocklist = vec!["evil.com".into()];
    settings.rules.insert(
        "URL_BLOCKLISTED".into(),
        crate::settings::RuleOverride {
            enabled: Some(true),
            weight: Some(4.9),
        },
    );
    let raw = message("https://evil.com/");
    let decision = decide_for(shelf, settings, &raw).await;
    assert_eq!(decision.disposition, Disposition::Junk);
}

// --- the driver ---------------------------------------------------------

/// A fetch that answers from a script, one answer per request, in order.
struct Scripted {
    answers: std::sync::Mutex<Vec<(Duration, Outcome)>>,
    asked: std::sync::Mutex<Vec<Request>>,
    dropped: Arc<std::sync::atomic::AtomicUsize>,
}

struct CountDrop(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for CountDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Fetch for Scripted {
    fn fetch(&self, request: Request) -> BoxFuture<'static, Outcome> {
        self.asked.lock().unwrap().push(request);
        let mut answers = self.answers.lock().unwrap();
        let (delay, outcome) = if answers.is_empty() {
            (Duration::from_secs(3600 * 24), Err("no answer".into()))
        } else {
            answers.remove(0)
        };
        let guard = CountDrop(self.dropped.clone());
        Box::pin(async move {
            let _guard = guard;
            tokio::time::sleep(delay).await;
            outcome
        })
    }
}

fn modified(hosts: &[&str], etag: &str) -> Outcome {
    Ok(Fetched::Modified {
        list: Arc::new(FeedList::from_hosts(hosts)),
        etag: Some(etag.into()),
        last_modified: None,
    })
}

#[tokio::test(start_paused = true)]
async fn the_loop_publishes_keeps_the_last_list_and_cancels_what_it_dropped() {
    let dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fetch = Arc::new(Scripted {
        answers: std::sync::Mutex::new(vec![
            (Duration::from_secs(1), modified(&["evil.com"], "v1")),
            (Duration::from_secs(1), Err("HTTP 500".into())),
            // Never answers before the feed is removed.
            (Duration::from_secs(3600), modified(&["late.com"], "v2")),
        ]),
        asked: std::sync::Mutex::new(Vec::new()),
        dropped: dropped.clone(),
    });
    let shelf = Arc::new(Shelf::default());
    let settings = Arc::new(std::sync::Mutex::new(Arc::new(Settings::default())));
    let book = Arc::new(std::sync::Mutex::new(FeedBook::new()));
    let task = tokio::spawn({
        let (fetch, shelf, settings, book) =
            (fetch.clone(), shelf.clone(), settings.clone(), book.clone());
        async move { run(book, fetch, shelf, move || settings.lock().unwrap().clone()).await }
    });
    let has = |shelf: &Shelf, host: &str| shelf.get().get(CERT).is_some_and(|l| l.contains(host));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(has(&shelf, "evil.com"));
    // The next download, an hour later, fails: the list stays (rule 2),
    // and the one after that carried the validators.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(has(&shelf, "evil.com"));
    // The retry, a minute after the failure, is in flight (sent at 3662 s).
    tokio::time::sleep(Duration::from_secs(60)).await;
    {
        let asked = fetch.asked.lock().unwrap();
        assert_eq!(asked.len(), 3, "{asked:?}");
        assert_eq!(asked[1].etag.as_deref(), Some("v1"));
        assert_eq!(asked[2].etag.as_deref(), Some("v1"));
    }
    // The feed is removed while its download hangs: the download is
    // cancelled and the list is gone (rule 7).
    let before = dropped.load(std::sync::atomic::Ordering::SeqCst);
    let mut next = Settings::default();
    next.urls.feeds.clear();
    *settings.lock().unwrap() = Arc::new(next);
    tokio::time::sleep(TICK + Duration::from_secs(1)).await;
    assert!(shelf.get().is_empty());
    assert_eq!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        before + 1
    );
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn a_restarted_loop_keeps_the_lists_and_recovers_lost_requests() {
    let fetch = Arc::new(Scripted {
        answers: std::sync::Mutex::new(vec![
            (Duration::from_secs(1), modified(&["evil.com"], "v1")),
            (Duration::from_secs(3600), modified(&["lost.com"], "v2")),
            (Duration::from_secs(1), modified(&["new.com"], "v3")),
        ]),
        asked: std::sync::Mutex::new(Vec::new()),
        dropped: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let shelf = Arc::new(Shelf::default());
    let book = Arc::new(std::sync::Mutex::new(FeedBook::new()));
    let start = |fetch: Arc<Scripted>, shelf: Arc<Shelf>, book| {
        tokio::spawn(async move {
            run(book, fetch, shelf, || Arc::new(Settings::default())).await;
        })
    };
    let first = start(fetch.clone(), shelf.clone(), book.clone());
    tokio::time::sleep(Duration::from_secs(3605)).await;
    // The second download is in flight when the loop dies.
    first.abort();
    let _ = first.await;
    let second = start(fetch.clone(), shelf.clone(), book.clone());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(shelf.get()[CERT].contains("evil.com"));
    // The lost request fails at its deadline and a new one is sent.
    tokio::time::sleep(DEADLINE + RETRY_FIRST + TICK).await;
    assert!(shelf.get()[CERT].contains("new.com"));
    assert_eq!(fetch.asked.lock().unwrap().len(), 3);
    second.abort();
}

#[tokio::test(start_paused = true)]
async fn a_download_that_hangs_fails_after_a_minute() {
    let fetch = Arc::new(Scripted {
        answers: std::sync::Mutex::new(vec![
            (Duration::from_secs(3600), modified(&["never.com"], "v1")),
            (Duration::from_secs(1), modified(&["evil.com"], "v2")),
        ]),
        asked: std::sync::Mutex::new(Vec::new()),
        dropped: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let shelf = Arc::new(Shelf::default());
    let book = Arc::new(std::sync::Mutex::new(FeedBook::new()));
    let task = tokio::spawn({
        let (fetch, shelf, book) = (fetch.clone(), shelf.clone(), book.clone());
        async move { run(book, fetch, shelf, || Arc::new(Settings::default())).await }
    });
    // DOWNLOAD_TIMEOUT, then RETRY_FIRST: well before the book's deadline
    // would have let it go.
    tokio::time::sleep(DOWNLOAD_TIMEOUT + RETRY_FIRST + Duration::from_secs(5)).await;
    assert_eq!(fetch.asked.lock().unwrap().len(), 2);
    assert!(shelf.get()[CERT].contains("evil.com"));
    task.abort();
}

#[test]
fn a_shorter_refresh_brings_a_failing_feed_forward() {
    // Rule 5: never later than the (new) refresh.
    let start = Instant::now();
    let mut book = FeedBook::new();
    let mut feeds = vec![feed("F", CERT, FeedAction::Junk)];
    feeds[0].refresh_minutes = 1440;
    book.configure(&feeds, start);
    let mut now = start;
    // Fail long enough for the wait to reach the refresh.
    for _ in 0..12 {
        let request = book.due(now).pop().expect("due");
        let _ = book.complete(request.id, Err("down".into()), now);
        now = book.next_wake().unwrap();
    }
    assert!(book.next_wake().unwrap() - start > Duration::from_secs(12 * 3600));
    feeds[0].refresh_minutes = 15;
    let changed = now - Duration::from_secs(3600 * 20) + Duration::from_secs(60);
    let changed = changed.max(start);
    book.configure(&feeds, changed);
    assert!(book.next_wake().unwrap() <= changed + Duration::from_secs(15 * 60));
}

// --- the book's model test ----------------------------------------------

/// A deterministic random source; the seed reproduces a run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n.max(1)
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

/// Prints the seed and the last steps when a run fails.
struct Trace {
    seed: u64,
    steps: RefCell<Vec<String>>,
}

impl Trace {
    fn step(&self, text: String) {
        let mut steps = self.steps.borrow_mut();
        if steps.len() >= 80 {
            steps.remove(0);
        }
        steps.push(text);
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let mut out = String::new();
            for step in self.steps.borrow().iter() {
                let _ = writeln!(out, "  {step}");
            }
            eprintln!(
                "url feeds model failed with seed {}: rerun with RUSTPOST_URL_FEEDS_SEED={}\n\
                 last steps:\n{out}",
                self.seed, self.seed
            );
        }
    }
}

const URLS: [&str; 3] = [
    "https://a.example/list",
    "https://b.example/list",
    "https://c.example/list",
];

/// What feed `u` serves at version `v`: distinct per feed and version,
/// of 1, 2 or 4 entries, so lists shrink by more than half and by exactly
/// half (rule 2).
fn content(u: usize, v: u32) -> FeedList {
    let size = match v % 4 {
        0 => 1,
        2 => 2,
        _ => 4,
    };
    FeedList::from_hosts((0..size).map(|i| format!("e{i}.v{v}.feed{u}.com")))
}

fn etag(u: usize, v: u32) -> String {
    format!("\"{u}-{v}\"")
}

fn date(u: usize, v: u32) -> String {
    format!("day {v} of feed {u}")
}

/// Which validators a server sends: an ETag, a Last-Modified date.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Validators {
    etag: bool,
    date: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Planned {
    Modified(u32, Validators),
    NotModified,
    Error,
}

/// A request the reference saw sent.
#[derive(Clone, Debug)]
struct Sent {
    id: u64,
    at: Instant,
    conditional: bool,
}

/// The rules, written plainly, for one enabled feed.
#[derive(Clone, Debug)]
struct Reference {
    refresh: u32,
    /// The version of the list it holds and the validators it came with.
    held: Option<(u32, Validators)>,
    open: Option<Sent>,
    next_at: Instant,
    failures: u32,
    last_success: Option<Instant>,
    /// The version refused for shrinking by half, waiting for a second
    /// download of it.
    refused: Option<u32>,
}

impl Reference {
    fn refresh(&self) -> Duration {
        Duration::from_secs(u64::from(self.refresh) * 60)
    }

    /// Rule 5, plainly: one minute, doubling, at most the refresh.
    fn fail(&mut self, now: Instant) {
        self.failures += 1;
        let mut wait = RETRY_FIRST;
        for _ in 1..self.failures {
            wait *= 2;
            if wait >= self.refresh() {
                break;
            }
        }
        self.next_at = now + wait.min(self.refresh());
    }

    /// What a request sent now carries (rule 6).
    fn validators(&self, u: usize) -> (Option<String>, Option<String>) {
        match self.held {
            Some((v, has)) => (has.etag.then(|| etag(u, v)), has.date.then(|| date(u, v))),
            None => (None, None),
        }
    }
}

/// How often each case happened in one run.
#[derive(Debug, Default)]
struct Seen {
    loaded: u32,
    unchanged: u32,
    stale: u32,
    late: u32,
    expired: u32,
    bad_304: u32,
    errors: u32,
    sooner_after_failures: u32,
    shrinks_refused: u32,
    shrinks_taken: u32,
    date_only: u32,
}

fn book_run(seed: u64, steps: usize) -> Seen {
    let trace = Trace {
        seed,
        steps: RefCell::new(Vec::new()),
    };
    let mut rng = Rng(seed | 1);
    let start = Instant::now();
    let mut now = start;
    let mut book = FeedBook::new();
    // Settings: per URL, absent, disabled or enabled, and its refresh.
    let mut config: [Option<(bool, u32)>; 3] = [None; 3];
    let mut reference: [Option<Reference>; 3] = [None, None, None];
    // The server: each feed's current version, the validators it sends,
    // and whether it is down (every answer an error).
    let mut version = [1u32; 3];
    let mut sends = [Validators {
        etag: true,
        date: false,
    }; 3];
    let mut down = [false; 3];
    // Answers on the way: id, feed, what the server did.
    let mut network: Vec<(u64, usize, Planned)> = Vec::new();
    let mut delivered: Vec<(u64, usize, Planned)> = Vec::new();
    let mut last_id = 0;
    let mut seen = Seen::default();

    let settings = |config: &[Option<(bool, u32)>; 3]| -> Vec<UrlFeed> {
        config
            .iter()
            .enumerate()
            .filter_map(|(u, c)| {
                c.map(|(enabled, refresh)| UrlFeed {
                    name: format!("f{u}"),
                    url: URLS[u].into(),
                    enabled,
                    action: FeedAction::Junk,
                    refresh_minutes: refresh,
                })
            })
            .collect()
    };

    for step in 0..steps {
        match rng.below(13) {
            // Time passes, around the deadlines and the refreshes.
            0..=2 | 11 => {
                let secs = [1, 30, 59, 61, 89, 91, 300, 960, 1800, 3700][rng.below(10) as usize];
                now += Duration::from_secs(secs);
                trace.step(format!("{step}: +{secs}s"));
            }
            // The administrator changes a feed.
            3 => {
                let u = rng.below(3) as usize;
                let refresh = [15, 30, 60, 1440][rng.below(4) as usize];
                let next = match (config[u], rng.below(4)) {
                    // Most often only the refresh of a feed in use changes.
                    (Some((true, _)), 0..=2) => Some((true, refresh)),
                    (_, 0) => None,
                    (_, 1) => Some((false, 60)),
                    _ => Some((true, refresh)),
                };
                config[u] = next;
                trace.step(format!("{step}: settings feed{u} = {next:?}"));
                let mut feeds = settings(&config);
                // Shuffle the order the settings list them in.
                if rng.chance(2) {
                    feeds.reverse();
                }
                book.configure(&feeds, now);
                match next {
                    Some((true, refresh)) => match &mut reference[u] {
                        Some(r) => {
                            if r.refresh != refresh {
                                r.refresh = refresh;
                                if r.failures == 0 {
                                    if let Some(at) = r.last_success {
                                        r.next_at = at + r.refresh();
                                    }
                                } else {
                                    if now + r.refresh() < r.next_at {
                                        seen.sooner_after_failures += 1;
                                    }
                                    r.next_at = r.next_at.min(now + r.refresh());
                                }
                            }
                        }
                        slot @ None => {
                            *slot = Some(Reference {
                                refresh,
                                held: None,
                                open: None,
                                next_at: now,
                                failures: 0,
                                last_success: None,
                                refused: None,
                            });
                        }
                    },
                    _ => reference[u] = None,
                }
            }
            // The driver asks what is due.
            4..=5 => {
                let requests = book.due(now);
                let mut expected = BTreeMap::new();
                for (u, r) in reference.iter_mut().enumerate() {
                    let Some(r) = r else { continue };
                    if r.open.as_ref().is_some_and(|s| now >= s.at + DEADLINE) {
                        r.open = None;
                        r.fail(now);
                        seen.expired += 1;
                    }
                    if r.open.is_none() && now >= r.next_at {
                        expected.insert(URLS[u], r.validators(u));
                    }
                }
                let got: BTreeMap<&str, (Option<String>, Option<String>)> = requests
                    .iter()
                    .map(|q| {
                        let u = URLS.iter().position(|x| *x == q.url).unwrap();
                        (URLS[u], (q.etag.clone(), q.last_modified.clone()))
                    })
                    .collect();
                trace.step(format!("{step}: due -> {got:?}"));
                assert_eq!(
                    got, expected,
                    "rules 4, 5, 6: what is due and its validators"
                );
                assert_eq!(requests.len(), got.len(), "one request per feed");
                for q in requests {
                    assert!(q.id > last_id, "request ids are never reused");
                    last_id = q.id;
                    let u = URLS.iter().position(|x| *x == q.url).unwrap();
                    let r = reference[u].as_mut().unwrap();
                    let conditional = q.etag.is_some() || q.last_modified.is_some();
                    if q.etag.is_none() && q.last_modified.is_some() {
                        seen.date_only += 1;
                    }
                    r.open = Some(Sent {
                        id: q.id,
                        at: now,
                        conditional,
                    });
                    // The server acts on the state of the moment.
                    let current = q.etag.as_deref() == Some(etag(u, version[u]).as_str())
                        || q.last_modified.as_deref() == Some(date(u, version[u]).as_str());
                    let planned = match rng.below(6) {
                        _ if down[u] => Planned::Error,
                        0 => Planned::Error,
                        1 => Planned::NotModified, // even without validators: a bug
                        _ if current => Planned::NotModified,
                        _ => Planned::Modified(version[u], sends[u]),
                    };
                    network.push((q.id, u, planned));
                }
            }
            // An answer arrives, in any order.
            6..=8 if !network.is_empty() || !delivered.is_empty() => {
                let (id, u, planned) =
                    if !delivered.is_empty() && (network.is_empty() || rng.chance(8)) {
                        // A duplicate of an answer already taken.
                        delivered[rng.below(delivered.len() as u64) as usize]
                    } else {
                        let at = rng.below(network.len() as u64) as usize;
                        network.remove(at)
                    };
                let outcome: Outcome = match planned {
                    Planned::Modified(v, has) => Ok(Fetched::Modified {
                        list: Arc::new(content(u, v)),
                        etag: has.etag.then(|| etag(u, v)),
                        last_modified: has.date.then(|| date(u, v)),
                    }),
                    Planned::NotModified => Ok(Fetched::NotModified),
                    Planned::Error => Err("HTTP 500".into()),
                };
                let completed = book.complete(id, outcome, now);
                trace.step(format!(
                    "{step}: answer {id} feed{u} {planned:?} -> {completed:?}"
                ));
                delivered.push((id, u, planned));
                let current = reference[u]
                    .as_mut()
                    .filter(|r| r.open.as_ref().is_some_and(|s| s.id == id));
                let Some(r) = current else {
                    assert_eq!(completed, Completed::Stale, "rule 3");
                    seen.stale += 1;
                    continue;
                };
                let sent = r.open.take().unwrap();
                if now >= sent.at + DEADLINE {
                    r.fail(now);
                    seen.late += 1;
                    assert!(matches!(completed, Completed::Failed { .. }), "rule 4");
                    continue;
                }
                match planned {
                    Planned::Modified(v, has) => {
                        let shrank = r.held.is_some_and(|(held, _)| {
                            content(u, v).len() * 2 < content(u, held).len()
                        });
                        if shrank && r.refused != Some(v) {
                            r.refused = Some(v);
                            r.fail(now);
                            seen.shrinks_refused += 1;
                            assert!(matches!(completed, Completed::Failed { .. }), "rule 2");
                        } else {
                            if shrank {
                                seen.shrinks_taken += 1;
                            }
                            r.refused = None;
                            r.held = Some((v, has));
                            r.failures = 0;
                            r.last_success = Some(now);
                            r.next_at = now + r.refresh();
                            seen.loaded += 1;
                            assert!(matches!(completed, Completed::Loaded { .. }), "rule 1");
                        }
                    }
                    Planned::NotModified if sent.conditional => {
                        r.refused = None;
                        r.failures = 0;
                        r.last_success = Some(now);
                        r.next_at = now + r.refresh();
                        seen.unchanged += 1;
                        assert!(matches!(completed, Completed::Unchanged { .. }), "rule 6");
                    }
                    Planned::NotModified => {
                        r.fail(now);
                        seen.bad_304 += 1;
                        assert!(matches!(completed, Completed::Failed { .. }), "rule 6");
                    }
                    Planned::Error => {
                        r.fail(now);
                        seen.errors += 1;
                        assert!(matches!(completed, Completed::Failed { .. }), "rule 2");
                    }
                }
            }
            // A request is lost: no answer ever.
            9 if !network.is_empty() => {
                let at = rng.below(network.len() as u64) as usize;
                let (id, u, _) = network.remove(at);
                trace.step(format!("{step}: lost {id} feed{u}"));
            }
            // The server goes down or comes back, or changes its validators.
            10 => {
                let u = rng.below(3) as usize;
                if rng.chance(3) {
                    sends[u] = Validators {
                        etag: rng.chance(2),
                        date: rng.chance(2),
                    };
                    trace.step(format!("{step}: feed{u} sends {:?}", sends[u]));
                } else {
                    down[u] = !down[u];
                    trace.step(format!("{step}: feed{u} down {}", down[u]));
                }
            }
            // The server rolls its list back to the one before.
            _ if rng.chance(12) => {
                let u = rng.below(3) as usize;
                version[u] = version[u].saturating_sub(1).max(1);
                trace.step(format!("{step}: feed{u} back to v{}", version[u]));
            }
            // The server's list changes, now and then.
            _ if rng.chance(3) => {
                let u = rng.below(3) as usize;
                version[u] += 1;
                trace.step(format!("{step}: feed{u} now v{}", version[u]));
            }
            _ => {}
        }

        // After every step: the lists are exactly what the rules say.
        let lists = book.lists();
        let expected: BTreeMap<String, FeedList> = reference
            .iter()
            .enumerate()
            .filter_map(|(u, r)| {
                r.as_ref()
                    .and_then(|r| r.held)
                    .map(|(v, _)| (URLS[u].to_owned(), content(u, v)))
            })
            .collect();
        let got: BTreeMap<String, FeedList> = lists
            .iter()
            .map(|(url, list)| (url.clone(), (**list).clone()))
            .collect();
        assert_eq!(got, expected, "rules 1, 2, 7: each feed's list");
        let open: HashSet<u64> = reference
            .iter()
            .flatten()
            .filter_map(|r| r.open.as_ref().map(|s| s.id))
            .collect();
        assert_eq!(book.in_flight(), open, "rule 4: requests in flight");
        let wake = reference
            .iter()
            .flatten()
            .map(|r| r.open.as_ref().map_or(r.next_at, |s| s.at + DEADLINE))
            .min();
        assert_eq!(book.next_wake(), wake, "the driver wakes for what is next");
    }
    seen
}

#[test]
fn the_book_keeps_its_rules_under_random_operations() {
    if let Some(seed) = std::env::var("RUSTPOST_URL_FEEDS_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        book_run(seed, 4_000);
        return;
    }
    // A fresh seed looks for new interleavings; only the fixed ones are
    // held to covering every case, so the test never fails by chance.
    let fresh = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(7, |d| d.as_nanos() as u64);
    book_run(fresh, 4_000);
    let mut total = Seen::default();
    for seed in [0x9e37_79b9_7f4a_7c15, 1, 27, 51, 4242, 77_777] {
        let seen = book_run(seed, 4_000);
        total.loaded += seen.loaded;
        total.unchanged += seen.unchanged;
        total.stale += seen.stale;
        total.late += seen.late;
        total.expired += seen.expired;
        total.bad_304 += seen.bad_304;
        total.errors += seen.errors;
        total.sooner_after_failures += seen.sooner_after_failures;
        total.shrinks_refused += seen.shrinks_refused;
        total.shrinks_taken += seen.shrinks_taken;
        total.date_only += seen.date_only;
    }
    let t = &total;
    assert!(
        [
            t.loaded,
            t.unchanged,
            t.stale,
            t.late,
            t.expired,
            t.bad_304,
            t.errors,
            t.sooner_after_failures,
            t.shrinks_refused,
            t.shrinks_taken,
            t.date_only,
        ]
        .iter()
        .all(|n| *n > 0),
        "the fixed seeds tested too little: {total:?}"
    );
}

// --- settings -----------------------------------------------------------

#[test]
fn cert_polska_is_on_by_default_and_feeds_are_validated() {
    let defaults = Settings::default();
    assert_eq!(defaults.urls.feeds.len(), 1);
    assert_eq!(defaults.urls.feeds[0].url, CERT);
    assert!(defaults.urls.feeds[0].enabled);
    assert_eq!(defaults.urls.feeds[0].action, FeedAction::Junk);
    assert!(defaults.validate().is_empty());
    // A document saved before feeds existed reads with the default.
    let old: Settings = serde_json::from_str(r#"{"urls": {"dnsbl": []}}"#).unwrap();
    assert_eq!(old.urls.feeds, defaults.urls.feeds);

    let mut settings = Settings::default();
    settings.urls.feeds = vec![
        feed("Plain", "http://lists.example/x.txt", FeedAction::Junk),
        feed("", "https://user:pw@lists.example/x.txt", FeedAction::Junk),
        feed("Twice", CERT, FeedAction::Junk),
        feed("Twice again", CERT, FeedAction::Score),
        UrlFeed {
            refresh_minutes: 5,
            ..feed("Fast", "https://fast.example/x", FeedAction::Junk)
        },
    ];
    let mut fields: Vec<String> = settings.validate().into_iter().map(|e| e.field).collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "urls.feeds[0].url",
            "urls.feeds[1].name",
            "urls.feeds[1].url",
            "urls.feeds[3].url",
            "urls.feeds[4].refreshMinutes",
        ]
    );
    settings.urls.feeds = (0..11)
        .map(|i| feed("F", &format!("https://f{i}.example/x"), FeedAction::Junk))
        .collect();
    let fields: Vec<String> = settings.validate().into_iter().map(|e| e.field).collect();
    assert_eq!(fields, ["urls.feeds"]);
}

// --- the HTTP fetch -----------------------------------------------------

/// A local HTTP server that answers each connection with the next canned
/// response and records the request heads it got.
struct Canned {
    url: String,
    heads: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn canned(responses: Vec<Vec<u8>>) -> Canned {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    canned_on(listener, responses)
}

fn canned_on(listener: tokio::net::TcpListener, responses: Vec<Vec<u8>>) -> Canned {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let url = format!("http://{}", listener.local_addr().unwrap());
    let heads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = heads.clone();
    tokio::spawn(async move {
        for response in responses {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && socket.read(&mut byte).await.unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            recorded
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).to_ascii_lowercase());
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        }
    });
    Canned { url, heads }
}

fn response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nconnection: close\r\n");
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    out.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

fn get(url: &str, etag: Option<&str>, date: Option<&str>) -> Request {
    Request {
        id: 1,
        url: url.into(),
        etag: etag.map(str::to_owned),
        last_modified: date.map(str::to_owned),
    }
}

#[tokio::test]
async fn the_fetch_reads_a_list_with_its_validators_and_sends_them_back() {
    let server = canned(vec![
        response(
            "200 OK",
            &[
                "etag: \"v1\"",
                "last-modified: Mon, 21 Dec 2026 03:00:00 GMT",
            ],
            b"evil.com\nbad.net\n",
        ),
        response("304 Not Modified", &[], b""),
    ])
    .await;
    let fetch = HttpFetch::plain().unwrap();
    let first = fetch.fetch(get(&server.url, None, None)).await.unwrap();
    let Fetched::Modified {
        list,
        etag,
        last_modified,
    } = first
    else {
        panic!("{first:?}");
    };
    assert_eq!(hosts(&list), ["bad.net", "evil.com"]);
    assert_eq!(etag.as_deref(), Some("\"v1\""));
    assert_eq!(
        last_modified.as_deref(),
        Some("Mon, 21 Dec 2026 03:00:00 GMT")
    );
    let second = fetch
        .fetch(get(
            &server.url,
            Some("\"v1\""),
            Some("Mon, 21 Dec 2026 03:00:00 GMT"),
        ))
        .await;
    assert_eq!(second, Ok(Fetched::NotModified));
    let heads = server.heads.lock().unwrap();
    assert!(!heads[0].contains("if-none-match"), "{}", heads[0]);
    assert!(heads[1].contains("if-none-match: \"v1\""), "{}", heads[1]);
    assert!(
        heads[1].contains("if-modified-since: mon, 21 dec 2026 03:00:00 gmt"),
        "{}",
        heads[1]
    );
}

#[tokio::test]
async fn the_fetch_refuses_errors_large_bodies_redirects_away_and_other_schemes() {
    let big = format!("content-length: {}", MAX_BYTES + 1);
    let server = canned(vec![
        // An error page is never read as a list, whatever it says.
        response("500 Internal Server Error", &[], b"evil.com\n"),
        // Too large, announced.
        format!("HTTP/1.1 200 OK\r\nconnection: close\r\n{big}\r\n\r\n").into_bytes(),
        // Too large, streamed without a length.
        {
            let mut body = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_vec();
            body.extend(std::iter::repeat_n(b'a', MAX_BYTES + 10));
            body
        },
        // A redirect to another scheme.
        response("302 Found", &["location: https://127.0.0.1:1/list"], b""),
    ])
    .await;
    let fetch = HttpFetch::plain().unwrap();
    let error = |outcome: Outcome| outcome.expect_err("must fail");
    assert_eq!(
        error(fetch.fetch(get(&server.url, None, None)).await),
        "HTTP 500 Internal Server Error"
    );
    assert!(error(fetch.fetch(get(&server.url, None, None)).await).contains("larger than"));
    assert!(error(fetch.fetch(get(&server.url, None, None)).await).contains("larger than"));
    assert!(
        error(fetch.fetch(get(&server.url, None, None)).await).contains("redirect away from http"),
        "the redirect policy, not the connection, must refuse it"
    );
    // The real fetch takes https:// only, in any spelling of the scheme.
    let https = HttpFetch::new().unwrap();
    assert!(error(https.fetch(get(&server.url, None, None)).await).contains("not an https"));
}

#[test]
fn feed_urls_are_compared_as_the_fetch_reads_them() {
    let mut settings = Settings::default();
    settings.urls.feeds.push(feed(
        "Upper",
        "HTTPS://hole.cert.pl/domains/v2/domains.txt",
        FeedAction::Junk,
    ));
    let fields: Vec<String> = settings.validate().into_iter().map(|e| e.field).collect();
    assert_eq!(fields, ["urls.feeds[1].url"]);
}

// --- round two of review ------------------------------------------------

#[test]
fn hosts_file_lines_give_every_name_and_end_at_a_comment() {
    let list = parse(b"0.0.0.0 a.evil.com b.evil.com\nc.evil.com\t# added\n\xef\xbb\xbfd.evil.com\nhttps://e.evil.com/#top\n")
        .unwrap();
    assert_eq!(
        hosts(&list),
        [
            "a.evil.com",
            "b.evil.com",
            "c.evil.com",
            "d.evil.com",
            "e.evil.com"
        ]
    );
    // One bad name makes the whole line bad.
    assert!(parse(b"0.0.0.0 a.evil.com index.html\n").is_err());
}

#[test]
fn the_driver_never_loops_without_waiting() {
    let now = Instant::now();
    assert_eq!(turn_wait(None, now), TICK);
    assert_eq!(turn_wait(Some(now - Duration::from_secs(5)), now), MIN_WAIT);
    assert_eq!(
        turn_wait(Some(now + Duration::from_secs(5)), now),
        Duration::from_secs(5)
    );
    assert_eq!(turn_wait(Some(now + Duration::from_secs(500)), now), TICK);
}

#[tokio::test]
async fn the_fetch_stops_after_five_redirects() {
    // The server learns its own address before it answers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let looping = response("302 Found", &[&format!("location: {url}/again")], b"");
    let server = canned_on(listener, vec![looping; 7]);
    let outcome = HttpFetch::plain()
        .unwrap()
        .fetch(get(&server.url, None, None))
        .await;
    assert!(
        outcome
            .as_ref()
            .is_err_and(|e| e.contains("too many redirects")),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn the_authentication_reason_wins_over_the_feed() {
    // Both say Junk: the auth policy's reason is the one recorded.
    let shelf = shelf(&[(CERT, &["allegrolokalnie.87lf0f5rezerwacja4vb.shop"])]);
    let settings = Settings::default();
    let engine = engine(shelf, settings.clone());
    let raw = message(REPORTED);
    let analysis = engine.analyze(request(&raw)).await;
    let mut quarantine = auth();
    quarantine.action = rp_antispam::Action::Junk;
    quarantine.reason = Some(rp_antispam::Reason::DmarcQuarantine);
    let policy = policy(5.0, 12.0, &settings, None, None);
    let decision = crate::evaluate(&analysis, &quarantine, &[policy]).recipients[0]
        .decision
        .clone();
    assert_eq!(decision.disposition, Disposition::Junk);
    assert_eq!(decision.reason, "dmarc-quarantine");
}

#[test]
fn a_shrunk_list_needs_the_same_list_again() {
    let start = Instant::now();
    let mut book = FeedBook::new();
    book.configure(&[feed("F", CERT, FeedAction::Junk)], start);
    let big = FeedList::from_hosts((0..100).map(|i| format!("h{i}.evil.com")));
    let stub = FeedList::from_hosts(["hole.cert.pl"]);
    let other = FeedList::from_hosts(["other.cert.pl"]);
    let mut now = start;
    let mut answer = |book: &mut FeedBook, list: &FeedList| {
        let request = book.due(now).pop().expect("due");
        let completed = book.complete(
            request.id,
            Ok(Fetched::Modified {
                list: Arc::new(list.clone()),
                etag: None,
                last_modified: None,
            }),
            now,
        );
        now = book.next_wake().unwrap();
        completed
    };
    assert!(matches!(
        answer(&mut book, &big),
        Completed::Loaded { entries: 100, .. }
    ));
    assert!(matches!(answer(&mut book, &stub), Completed::Failed { .. }));
    // A different small list is no confirmation.
    assert!(matches!(
        answer(&mut book, &other),
        Completed::Failed { .. }
    ));
    assert_eq!(book.lists()[CERT].len(), 100);
    assert_eq!(
        answer(&mut book, &other),
        Completed::Loaded {
            name: "F".into(),
            entries: 1,
            shrank_from: Some(100)
        }
    );
    // A list that grows in between forgets a refused one: the same small
    // list later needs its own confirmation.
    assert!(matches!(
        answer(&mut book, &big),
        Completed::Loaded { entries: 100, .. }
    ));
    assert!(matches!(answer(&mut book, &stub), Completed::Failed { .. }));
    assert!(matches!(
        answer(&mut book, &big),
        Completed::Loaded { entries: 100, .. }
    ));
    assert!(matches!(answer(&mut book, &stub), Completed::Failed { .. }));
}

// --- CodeRabbit, PR #56 ---------------------------------------------------

#[test]
fn a_plain_entry_with_url_delimiters_is_not_a_host() {
    // A URL parser would read each of these as victim.com (rule 11).
    for line in [
        "victim.com?garbage",
        "victim.com\\garbage",
        "vict%69m.com",
        "0.0.0.0 victim.com?x",
    ] {
        assert_eq!(parse_line(line), Err(()), "{line}");
    }
    // Nor these, which IDNA maps or drops on the way to victim.com.
    for line in [
        "victim\u{3002}com",
        "victim\u{ff0e}com",
        "victim\u{ff61}com",
        "vic\u{ad}tim.com",
        "vic\u{200b}tim.com",
        "vic\u{fe0f}tim.com",
        "vic\u{2060}tim.com",
    ] {
        assert_eq!(parse_line(line), Err(()), "{line:?}");
    }
    // Names spelled in other scripts are still entries, marks and joiners
    // included, and so are their A-labels and IDN URLs.
    for line in [
        "\u{939}\u{93f}\u{928}\u{94d}\u{926}\u{940}.\u{92d}\u{93e}\u{930}\u{924}",
        "\u{67e}\u{627}\u{631}\u{633}\u{6cc}\u{200c}\u{647}\u{627}.com",
        "\u{3b5}\u{3bb}\u{3bb}\u{3b7}\u{3bd}\u{3b9}\u{3ba}\u{3ac}.gr",
        "stra\u{df}e.de",
        "B\u{dc}CHER.de",
    ] {
        assert!(parse_line(line).is_ok(), "{line:?}");
    }
    assert_eq!(
        parse_line("xn--bcher-kva.de"),
        Ok(vec!["xn--bcher-kva.de".to_owned()])
    );
    // Each label in either form.
    assert_eq!(
        parse_line("xn--bcher-kva.b\u{fc}cher.de"),
        Ok(vec!["xn--bcher-kva.xn--bcher-kva.de".to_owned()])
    );
    assert_eq!(
        parse_line("b\u{fc}cher.xn--bcher-kva.de"),
        Ok(vec!["xn--bcher-kva.xn--bcher-kva.de".to_owned()])
    );
    assert_eq!(
        parse_line("https://B\u{fc}cher.de/login?x"),
        Ok(vec!["xn--bcher-kva.de".to_owned()])
    );
    assert_eq!(
        parse_line("bücher.de"),
        Ok(vec!["xn--bcher-kva.de".to_owned()])
    );
    assert_eq!(parse_line("Evil.Com."), Ok(vec!["evil.com".to_owned()]));
}

#[tokio::test]
async fn a_failed_download_names_no_url() {
    // A port nothing listens on: the connection fails (rule 14).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://{address}/list.txt?token=s3cret");
    let error = HttpFetch::plain()
        .unwrap()
        .fetch(get(&url, None, None))
        .await
        .expect_err("nothing listens");
    assert!(
        !error.contains("s3cret") && !error.contains("list.txt"),
        "{error}"
    );
    assert!(!error.is_empty());
}

#[tokio::test]
async fn the_fetch_follows_redirects_on_its_own_host_only() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = canned_on(
        listener,
        vec![
            // The same host: followed.
            response(
                "302 Found",
                &[&format!("location: http://127.0.0.1:{port}/moved")],
                b"",
            ),
            response("200 OK", &[], b"evil.com\n"),
            // The same machine by another name: refused (rule 13).
            response(
                "302 Found",
                &[&format!(
                    "location: http://localhost:{port}/list?token=s3cret"
                )],
                b"",
            ),
        ],
    );
    let fetch = HttpFetch::plain().unwrap();
    let first = fetch.fetch(get(&server.url, None, None)).await;
    assert!(matches!(first, Ok(Fetched::Modified { .. })), "{first:?}");
    let second = fetch.fetch(get(&server.url, None, None)).await;
    let error = second.expect_err("another host");
    assert!(error.contains("redirect to another host"), "{error}");
    assert!(!error.contains("s3cret"), "{error}");
    assert_eq!(
        server.heads.lock().unwrap().len(),
        3,
        "localhost was never asked"
    );
}

#[tokio::test]
async fn a_redirect_to_another_port_of_the_host_is_refused() {
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = other.local_addr().unwrap().port();
    let elsewhere = canned_on(other, vec![response("200 OK", &[], b"evil.com\n")]);
    let server = canned(vec![response(
        "302 Found",
        &[&format!("location: http://127.0.0.1:{port}/list")],
        b"",
    )])
    .await;
    let error = HttpFetch::plain()
        .unwrap()
        .fetch(get(&server.url, None, None))
        .await
        .expect_err("another port");
    assert!(
        error.contains("redirect to another host (127.0.0.1)"),
        "{error}"
    );
    assert!(elsewhere.heads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_fetch_follows_five_redirects_and_not_six() {
    for (hops, follows) in [(5, true), (6, false)] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let mut answers =
            vec![response("302 Found", &[&format!("location: {url}/again")], b""); hops];
        answers.push(response("200 OK", &[], b"evil.com\n"));
        let server = canned_on(listener, answers);
        let outcome = HttpFetch::plain()
            .unwrap()
            .fetch(get(&server.url, None, None))
            .await;
        assert_eq!(outcome.is_ok(), follows, "{hops} redirects: {outcome:?}");
    }
}
