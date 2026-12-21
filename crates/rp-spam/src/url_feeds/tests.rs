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
        Evil.Example.\n\
        \n\
        0.0.0.0 tracker.bad.example\n\
        127.0.0.1\tmalware.bad.example  # inline comment\n\
        https://phish.example.net/login?x=1\n\
        ! adblock comment\n\
        b\xc3\xbccher-login.example\n";
    let list = parse(body).unwrap();
    assert_eq!(
        hosts(&list),
        [
            "allegrolokalnie.87lf0f5rezerwacja4vb.shop",
            "evil.example",
            "malware.bad.example",
            "phish.example.net",
            "tracker.bad.example",
            "xn--bcher-login-thb.example",
        ]
    );
}

#[test]
fn public_suffixes_addresses_and_single_labels_are_never_entries() {
    // Rule 11: none of these may catch a whole top-level domain.
    let body = b"a.example\nb.example\nc.example\nd.example\nf.example\n\
        com\ngithub.io\n203.0.113.9\nlocalhost\nco.uk\n";
    let list = parse(body).unwrap();
    assert_eq!(
        hosts(&list),
        [
            "a.example",
            "b.example",
            "c.example",
            "d.example",
            "f.example"
        ]
    );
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
    let list = parse(b"a.example\nb.example\nc.example\nsee www.google.com\n").unwrap();
    assert!(!list.contains("www.google.com"));
    // A long header of comments is not garbage.
    let list = parse(b"# one\n# two three\n! four five\n# six\n# seven\nevil.example\n").unwrap();
    assert_eq!(hosts(&list), ["evil.example"]);
    // Half good is still a list.
    assert!(parse(b"a.example\nnot a host\n").is_ok());
    assert!(parse(b"a.example\nnot a host\nnor this\n").is_err());
}

#[test]
fn a_host_matches_itself_and_its_parents_never_the_suffix() {
    let list = FeedList::from_hosts(["evil.example", "deep.host.example.co.uk"]);
    assert_eq!(list.find("evil.example"), Some("evil.example"));
    assert_eq!(list.find("a.b.evil.example"), Some("evil.example"));
    assert_eq!(
        list.find("x.deep.host.example.co.uk"),
        Some("deep.host.example.co.uk")
    );
    assert_eq!(list.find("host.example.co.uk"), None);
    assert_eq!(list.find("notevil.example"), None);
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
    format!("From: a@sender.example\nTo: b@{LOCAL}\nSubject: test\n\n{body}\n")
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
    let shelf = shelf(&[
        (CERT, &["evil.example"]),
        (OTHER, &["evil.example", "odd.example"]),
    ]);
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
        &message("https://www.evil.example/ https://odd.example/"),
        None,
        settings.clone(),
    );
    let output = analyzer.check(&input).unwrap();
    assert_eq!(rules(&output), ["URL_FEED"]);
    assert_eq!(
        output.hits[0].evidence,
        ["www.evil.example (Other)", "odd.example (Other)"]
    );
    // A feed the shelf does not have yet, or none enabled: skipped.
    settings.urls.feeds = vec![feed("New", "https://new.example/list", FeedAction::Junk)];
    let input = input_with(&message("https://www.evil.example/"), None, settings);
    assert!(matches!(analyzer.check(&input), Err(Failure::Skipped(_))));
}

#[test]
fn own_allowlisted_and_address_links_never_match() {
    // Rule 9, even when a list names them.
    let shelf = shelf(&[(
        CERT,
        &["mail.rustpost.test", "partner.example", "evil.example"],
    )]);
    let mut settings = Settings::default();
    settings.urls.allowlist = vec!["partner.example".into()];
    let input = input_with(
        &message(
            "https://mail.rustpost.test/ https://www.partner.example/ http://203.0.113.5/ \
             https://evil.example/",
        ),
        None,
        settings,
    );
    let output = UrlFeeds::new(shelf).check(&input).unwrap();
    assert_eq!(output.hits[0].evidence, ["evil.example (CERT Polska)"]);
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
        authenticated_domain: Some("sender.example".into()),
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
        "From: Jorge <jorge@sender.example>\nTo: jorge@{LOCAL}\nSubject: test\n\
         Date: Mon, 21 Dec 2026 03:06:38 +0000\nMessage-ID: <a@sender.example>\n\n{REPORTED}\n"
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
    let shelf = shelf(&[(CERT, &["evil.example"])]);
    let mut settings = Settings::default();
    settings.urls.blocklist = vec!["evil.example".into()];
    settings.rules.insert(
        "URL_BLOCKLISTED".into(),
        crate::settings::RuleOverride {
            enabled: Some(true),
            weight: Some(4.9),
        },
    );
    let raw = message("https://evil.example/");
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
            (Duration::from_secs(1), modified(&["evil.example"], "v1")),
            (Duration::from_secs(1), Err("HTTP 500".into())),
            // Never answers before the feed is removed.
            (Duration::from_secs(3600), modified(&["late.example"], "v2")),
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
    assert!(has(&shelf, "evil.example"));
    // The next download, an hour later, fails: the list stays (rule 2),
    // and the one after that carried the validators.
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(has(&shelf, "evil.example"));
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
            (Duration::from_secs(1), modified(&["evil.example"], "v1")),
            (Duration::from_secs(3600), modified(&["lost.example"], "v2")),
            (Duration::from_secs(1), modified(&["new.example"], "v3")),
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
    assert!(shelf.get()[CERT].contains("evil.example"));
    // The lost request fails at its deadline and a new one is sent.
    tokio::time::sleep(DEADLINE + RETRY_FIRST + TICK).await;
    assert!(shelf.get()[CERT].contains("new.example"));
    assert_eq!(fetch.asked.lock().unwrap().len(), 3);
    second.abort();
}

#[tokio::test(start_paused = true)]
async fn a_download_that_hangs_fails_after_a_minute() {
    let fetch = Arc::new(Scripted {
        answers: std::sync::Mutex::new(vec![
            (
                Duration::from_secs(3600),
                modified(&["never.example"], "v1"),
            ),
            (Duration::from_secs(1), modified(&["evil.example"], "v2")),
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
    assert!(shelf.get()[CERT].contains("evil.example"));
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

/// What feed `u` serves at version `v`: distinct per feed and version.
fn content(u: usize, v: u32) -> FeedList {
    FeedList::from_hosts([
        format!("v{v}.feed{u}.example"),
        format!("all.feed{u}.example"),
    ])
}

fn etag(u: usize, v: u32) -> String {
    format!("\"{u}-{v}\"")
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Planned {
    /// The version, and whether the answer carried a validator.
    Modified(u32, bool),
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
    /// The version of the list it holds, and whether it has a validator.
    held: Option<(u32, bool)>,
    open: Option<Sent>,
    next_at: Instant,
    failures: u32,
    last_success: Option<Instant>,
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
}

fn book_run(seed: u64, steps: usize) {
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
    // The server: each feed's current version, whether it sends ETags,
    // and whether it is down (every answer an error).
    let mut version = [1u32; 3];
    let mut validators = [true; 3];
    let mut down = [false; 3];
    // Answers on the way: id, feed, what the server did, sent when.
    let mut network: Vec<(u64, usize, Planned)> = Vec::new();
    let mut delivered: Vec<(u64, usize, Planned)> = Vec::new();
    let mut last_id = 0;
    let (mut loaded, mut unchanged, mut stale, mut late, mut expired, mut bad_304, mut errors) =
        (0, 0, 0, 0, 0, 0, 0);
    let mut sooner_after_failures = 0;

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
            0..=2 => {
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
                let feeds = settings(&config);
                // Shuffle the order the settings list them in.
                let mut feeds = feeds;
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
                                        sooner_after_failures += 1;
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
                        expired += 1;
                    }
                    if r.open.is_none() && now >= r.next_at {
                        let validator = r.held.filter(|(_, has)| *has).map(|(v, _)| etag(u, v));
                        expected.insert(URLS[u], validator);
                    }
                }
                let got: BTreeMap<&str, Option<String>> = requests
                    .iter()
                    .map(|q| {
                        let u = URLS.iter().position(|x| *x == q.url).unwrap();
                        (URLS[u], q.etag.clone())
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
                    r.open = Some(Sent {
                        id: q.id,
                        at: now,
                        conditional: q.etag.is_some(),
                    });
                    // The server acts on the state of the moment.
                    let planned = match rng.below(6) {
                        _ if down[u] => Planned::Error,
                        0 => Planned::Error,
                        1 => Planned::NotModified, // even without validators: a bug
                        _ if q.etag.as_deref() == Some(etag(u, version[u]).as_str()) => {
                            Planned::NotModified
                        }
                        _ => Planned::Modified(version[u], validators[u]),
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
                        etag: has.then(|| etag(u, v)),
                        last_modified: None,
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
                    stale += 1;
                    continue;
                };
                let sent = r.open.take().unwrap();
                if now >= sent.at + DEADLINE {
                    r.fail(now);
                    late += 1;
                    assert!(matches!(completed, Completed::Failed { .. }), "rule 4");
                    continue;
                }
                match planned {
                    Planned::Modified(v, has) => {
                        r.held = Some((v, has));
                        r.failures = 0;
                        r.last_success = Some(now);
                        r.next_at = now + r.refresh();
                        loaded += 1;
                        assert!(matches!(completed, Completed::Loaded { .. }), "rule 1");
                    }
                    Planned::NotModified if sent.conditional => {
                        r.failures = 0;
                        r.last_success = Some(now);
                        r.next_at = now + r.refresh();
                        unchanged += 1;
                        assert!(matches!(completed, Completed::Unchanged { .. }), "rule 6");
                    }
                    Planned::NotModified => {
                        r.fail(now);
                        bad_304 += 1;
                        assert!(matches!(completed, Completed::Failed { .. }), "rule 6");
                    }
                    Planned::Error => {
                        r.fail(now);
                        errors += 1;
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
            // The server goes down or comes back, or stops sending ETags.
            10 => {
                let u = rng.below(3) as usize;
                if rng.chance(3) {
                    validators[u] = !validators[u];
                    trace.step(format!("{step}: feed{u} validators {}", validators[u]));
                } else {
                    down[u] = !down[u];
                    trace.step(format!("{step}: feed{u} down {}", down[u]));
                }
            }
            // The server's list changes.
            _ => {
                let u = rng.below(3) as usize;
                version[u] += 1;
                trace.step(format!("{step}: feed{u} now v{}", version[u]));
            }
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
    }
    assert!(
        loaded > 0
            && unchanged > 0
            && stale > 0
            && late > 0
            && expired > 0
            && bad_304 > 0
            && errors > 0
            && sooner_after_failures > 0,
        "seed {seed} tested too little: {loaded} loaded, {unchanged} unchanged, {stale} stale, \
         {late} late, {expired} expired, {bad_304} bad 304, {errors} errors, \
         {sooner_after_failures} shorter refreshes while failing"
    );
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
    let fresh = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(7, |d| d.as_nanos() as u64);
    for seed in [0x9e37_79b9_7f4a_7c15, 1, 27, 51, 4242, 77_777, fresh] {
        book_run(seed, 4_000);
    }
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
