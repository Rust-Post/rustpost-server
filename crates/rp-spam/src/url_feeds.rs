//! Downloaded lists of dangerous host names (`urls.feeds`): lists such as
//! CERT Polska's, published as files rather than DNS zones. The server
//! downloads each one over HTTPS, keeps it in memory, and the `url-feeds`
//! analyzer matches the hosts of a message's links against it.
//!
//! The parts:
//!
//! - [`parse`] turns a download into a [`FeedList`].
//! - [`FeedBook`] decides what to download and when, and which list each
//!   feed has. It does no I/O and reads no clock: the driver ([`run`])
//!   hands it the time, the settings and the answers.
//! - [`Shelf`] is what the book last published, read by the analyzer.
//! - [`UrlFeeds`] is the analyzer; [`HttpFetch`] does the downloads.
//!
//! Rules the book keeps:
//!
//! 1. A feed's list comes only from the latest successful download of its
//!    current URL. Nothing else ever changes it, and a list is never
//!    merged with another feed's.
//! 2. A download that fails, times out, is too large or does not parse
//!    never removes or changes a list: the last good one stays.
//! 3. An answer to a request that is no longer its feed's current request
//!    (the feed was removed, disabled, its URL changed, or the request
//!    passed its deadline) changes nothing.
//! 4. A feed has at most one request in flight. Every request has a
//!    deadline; one not answered by then counts as failed, and the driver
//!    cancels it.
//! 5. After a success a feed is downloaded again `refreshMinutes` later;
//!    after a failure no sooner than [`RETRY_FIRST`], doubling with each
//!    failure in a row, and never later than the refresh. A new or
//!    re-enabled feed is downloaded at once.
//! 6. "Not modified" (304) is a success only for a request that carried
//!    the validators of the list the feed holds; it keeps that list.
//! 7. A disabled or removed feed holds no list and is not downloaded.
//!
//! Rules the analyzer keeps:
//!
//! 8. A link counts only against feeds that are enabled in the settings
//!    the message is analyzed with, whatever the book last published.
//! 9. A link matches an entry equal to its host or to a parent domain of
//!    its host. Links to IP addresses, to domains on `urls.allowlist` and
//!    to the server's own domains never match.
//! 10. Evidence is host names and feed names only (docs/spam-engine.md
//!     rule 13).
//!
//! Rules of [`parse`]:
//!
//! 11. An entry is a host name with a registrable domain: a public suffix
//!     (`com`, `github.io`), an IP address or a single label is never an
//!     entry, so no list can catch a whole top-level domain.
//! 12. A line is one host name, a hosts-file line (`0.0.0.0 host`) or an
//!     `http(s)://` URL; `#` and `!` start comments. A download where
//!     fewer than half of the other lines are entries, or with no entry,
//!     is not a list (an error page, a captive portal) and fails.

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::settings::{FeedAction, UrlFeed};
use crate::url::{normalize_domain, registrable_domain};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// The longest a download may take before the driver gives up on it.
pub const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// The book's own deadline for a request: past it, the request has failed
/// even if the driver never said so (rule 4).
pub const DEADLINE: Duration = Duration::from_secs(90);
/// The wait after a first failure (rule 5).
pub const RETRY_FIRST: Duration = Duration::from_secs(60);
/// The largest download read.
pub const MAX_BYTES: usize = 64 << 20;
/// The most entries one list may hold.
pub const MAX_ENTRIES: usize = 2_000_000;

/// The host names of one download.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FeedList {
    hosts: HashSet<Box<str>>,
}

impl FeedList {
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub fn contains(&self, host: &str) -> bool {
        self.hosts.contains(host)
    }

    /// The entry that `host` or one of its parent domains is (rule 9).
    /// No entry is a single label (rule 11), so the top-level domain never
    /// matches.
    pub fn find<'a>(&'a self, host: &str) -> Option<&'a str> {
        let mut host = host.trim_end_matches('.');
        loop {
            if let Some(entry) = self.hosts.get(host) {
                return Some(entry);
            }
            host = host.split_once('.')?.1;
        }
    }

    pub fn from_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(hosts: I) -> Self {
        Self {
            hosts: hosts
                .into_iter()
                .filter_map(|h| entry(h.as_ref()))
                .map(String::into_boxed_str)
                .collect(),
        }
    }
}

/// A host name as a list entry (rule 11): ASCII, lower case, with a
/// registrable domain.
fn entry(text: &str) -> Option<String> {
    let host = normalize_domain(text)?;
    registrable_domain(&host)?;
    Some(host)
}

/// One line of a list: `Ok(None)` for a comment or a blank line,
/// `Err(())` for a line that is not an entry (rule 12).
fn parse_line(line: &str) -> Result<Option<String>, ()> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
        return Ok(None);
    }
    let line = line.split(" #").next().unwrap_or(line).trim();
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let url = url::Url::parse(line).map_err(|_| ())?;
        return url.host_str().and_then(entry).map(Some).ok_or(());
    }
    let mut tokens = line.split_whitespace();
    let (first, second, rest) = (tokens.next(), tokens.next(), tokens.next());
    let host = match (first, second, rest) {
        (Some(host), None, None) => host,
        (Some(ip), Some(host), None) if ip.parse::<IpAddr>().is_ok() => host,
        _ => return Err(()),
    };
    entry(host).map(Some).ok_or(())
}

/// A download as a list (rules 11 and 12).
pub fn parse(body: &[u8]) -> Result<FeedList, String> {
    let mut hosts = HashSet::new();
    let (mut good, mut bad) = (0usize, 0usize);
    for line in body.split(|b| *b == b'\n') {
        let parsed = std::str::from_utf8(line)
            .map_err(|_| ())
            .and_then(parse_line);
        match parsed {
            Ok(None) => {}
            Ok(Some(host)) => {
                good += 1;
                if hosts.len() < MAX_ENTRIES {
                    hosts.insert(host.into_boxed_str());
                } else {
                    return Err(format!("more than {MAX_ENTRIES} entries"));
                }
            }
            Err(()) => bad += 1,
        }
    }
    if hosts.is_empty() {
        return Err("no host name in the download".into());
    }
    if good < bad {
        return Err(format!(
            "not a list of host names: {bad} of {} lines are not",
            good + bad
        ));
    }
    Ok(FeedList { hosts })
}

/// What the driver asks [`Fetch`] to download.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub url: String,
    /// The validators of the list the feed holds, for a conditional GET.
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// A download's answer.
#[derive(Clone, Debug, PartialEq)]
pub enum Fetched {
    Modified {
        list: Arc<FeedList>,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
}

/// An answer, or why there is none.
pub type Outcome = Result<Fetched, String>;

/// What an answer did, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Completed {
    Loaded {
        name: String,
        entries: usize,
    },
    Unchanged {
        name: String,
    },
    Failed {
        name: String,
        error: String,
    },
    /// Not the feed's current request (rule 3).
    Stale,
}

#[derive(Clone, Debug)]
struct Held {
    list: Arc<FeedList>,
    etag: Option<String>,
    last_modified: Option<String>,
}

#[derive(Clone, Debug)]
struct InFlight {
    id: u64,
    deadline: Instant,
    /// Whether it carried the held list's validators (rule 6).
    conditional: bool,
}

#[derive(Clone, Debug)]
struct Feed {
    config: UrlFeed,
    held: Option<Held>,
    last_success: Option<Instant>,
    failures: u32,
    next_at: Instant,
    in_flight: Option<InFlight>,
}

impl Feed {
    fn refresh(&self) -> Duration {
        Duration::from_secs(u64::from(self.config.refresh_minutes.max(1)) * 60)
    }

    /// Rule 5.
    fn fail(&mut self, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        let doubled = RETRY_FIRST
            .checked_mul(1u32 << self.failures.saturating_sub(1).min(20))
            .unwrap_or(Duration::MAX);
        self.next_at = now + doubled.min(self.refresh()).max(RETRY_FIRST);
    }
}

/// The lists a [`FeedBook`] publishes: URL → list.
pub type Lists = BTreeMap<String, Arc<FeedList>>;

/// What to download and when, and which list each feed has.
#[derive(Debug, Default)]
pub struct FeedBook {
    /// Enabled feeds by URL (rule 7).
    feeds: BTreeMap<String, Feed>,
    next_id: u64,
}

impl FeedBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Brings the book in line with the settings' feeds.
    pub fn configure(&mut self, feeds: &[UrlFeed], now: Instant) {
        let wanted: HashMap<&str, &UrlFeed> = feeds
            .iter()
            .filter(|f| f.enabled)
            .map(|f| (f.url.as_str(), f))
            .collect();
        // Rule 7, and rule 3 for their requests.
        self.feeds
            .retain(|url, _| wanted.contains_key(url.as_str()));
        for (url, config) in wanted {
            match self.feeds.get_mut(url) {
                Some(feed) => {
                    if feed.config.refresh_minutes != config.refresh_minutes {
                        feed.config.refresh_minutes = config.refresh_minutes;
                        if feed.failures == 0
                            && let Some(at) = feed.last_success
                        {
                            feed.next_at = at + feed.refresh();
                        } else if feed.failures > 0 {
                            feed.next_at = feed.next_at.min(now + feed.refresh());
                        }
                    }
                    feed.config = config.clone();
                }
                None => {
                    self.feeds.insert(
                        url.to_owned(),
                        Feed {
                            config: config.clone(),
                            held: None,
                            last_success: None,
                            failures: 0,
                            next_at: now,
                            in_flight: None,
                        },
                    );
                }
            }
        }
    }

    /// The requests to send now. A request past its deadline fails first
    /// (rule 4).
    pub fn due(&mut self, now: Instant) -> Vec<Request> {
        let mut out = Vec::new();
        for (url, feed) in &mut self.feeds {
            if feed.in_flight.as_ref().is_some_and(|f| now >= f.deadline) {
                feed.in_flight = None;
                feed.fail(now);
            }
            if feed.in_flight.is_some() || now < feed.next_at {
                continue;
            }
            self.next_id += 1;
            let id = self.next_id;
            let (etag, last_modified) = feed
                .held
                .as_ref()
                .map_or((None, None), |h| (h.etag.clone(), h.last_modified.clone()));
            feed.in_flight = Some(InFlight {
                id,
                deadline: now + DEADLINE,
                conditional: etag.is_some() || last_modified.is_some(),
            });
            out.push(Request {
                id,
                url: url.clone(),
                etag,
                last_modified,
            });
        }
        out
    }

    /// Takes the answer to request `id`.
    pub fn complete(&mut self, id: u64, outcome: Outcome, now: Instant) -> Completed {
        let Some(feed) = self
            .feeds
            .values_mut()
            .find(|f| f.in_flight.as_ref().is_some_and(|i| i.id == id))
        else {
            return Completed::Stale;
        };
        let Some(sent) = feed.in_flight.take() else {
            return Completed::Stale;
        };
        let name = feed.config.name.clone();
        // Rule 4: an answer after the deadline is a failure, even if
        // `due` has not noticed the deadline yet.
        if now >= sent.deadline {
            feed.fail(now);
            return Completed::Failed {
                name,
                error: "answered after its deadline".into(),
            };
        }
        match outcome {
            Ok(Fetched::Modified {
                list,
                etag,
                last_modified,
            }) => {
                let entries = list.len();
                feed.held = Some(Held {
                    list,
                    etag,
                    last_modified,
                });
                feed.failures = 0;
                feed.last_success = Some(now);
                feed.next_at = now + feed.refresh();
                Completed::Loaded { name, entries }
            }
            // A request carries validators only while the feed holds a list.
            Ok(Fetched::NotModified) if sent.conditional => {
                feed.failures = 0;
                feed.last_success = Some(now);
                feed.next_at = now + feed.refresh();
                Completed::Unchanged { name }
            }
            Ok(Fetched::NotModified) => {
                feed.fail(now);
                Completed::Failed {
                    name,
                    error: "\"not modified\" to a request without validators".into(),
                }
            }
            Err(error) => {
                feed.fail(now);
                Completed::Failed { name, error }
            }
        }
    }

    /// The requests in flight, for the driver to cancel the others.
    pub fn in_flight(&self) -> HashSet<u64> {
        self.feeds
            .values()
            .filter_map(|f| f.in_flight.as_ref().map(|i| i.id))
            .collect()
    }

    /// The earliest moment something is due.
    pub fn next_wake(&self) -> Option<Instant> {
        self.feeds
            .values()
            .map(|f| f.in_flight.as_ref().map_or(f.next_at, |i| i.deadline))
            .min()
    }

    /// Every feed's list (rule 1).
    pub fn lists(&self) -> Lists {
        self.feeds
            .iter()
            .filter_map(|(url, f)| f.held.as_ref().map(|h| (url.clone(), h.list.clone())))
            .collect()
    }
}

/// The lists the analyzer reads: what the book last published.
#[derive(Debug, Default)]
pub struct Shelf {
    lists: RwLock<Arc<Lists>>,
}

impl Shelf {
    pub fn get(&self) -> Arc<Lists> {
        self.lists
            .read()
            .map(|l| l.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn set(&self, lists: Lists) {
        let lists = Arc::new(lists);
        match self.lists.write() {
            Ok(mut held) => *held = lists,
            Err(e) => *e.into_inner() = lists,
        }
    }
}

/// The `url-feeds` analyzer.
pub struct UrlFeeds {
    shelf: Arc<Shelf>,
}

/// The analyzer, reading `shelf`.
pub fn url_feeds(shelf: Arc<Shelf>) -> Arc<dyn SpamAnalyzer> {
    Arc::new(UrlFeeds { shelf })
}

impl UrlFeeds {
    pub fn new(shelf: Arc<Shelf>) -> Self {
        Self { shelf }
    }

    pub fn check(&self, input: &Input) -> Result<Output, Failure> {
        let lists = self.shelf.get();
        // Rule 8: the feeds of these settings, not of the book's.
        let feeds: Vec<(&UrlFeed, &FeedList)> = input
            .settings
            .urls
            .feeds
            .iter()
            .filter(|f| f.enabled)
            .filter_map(|f| lists.get(&f.url).map(|l| (f, &**l)))
            .collect();
        if feeds.is_empty() {
            return Err(Failure::Skipped("no feed downloaded".into()));
        }
        // Rule 9.
        let skip: HashSet<String> = input
            .settings
            .urls
            .allowlist
            .iter()
            .chain(input.local_domains.iter())
            .filter_map(|d| normalize_domain(d).and_then(|d| registrable_domain(&d)))
            .collect();
        let mut seen = HashSet::new();
        let (mut junk, mut score) = (Vec::new(), Vec::new());
        for link in &input.view.links {
            // An address is never an entry (rule 11): no need to skip it.
            if link.registrable.as_ref().is_some_and(|r| skip.contains(r))
                || !seen.insert(link.host.as_str())
            {
                continue;
            }
            for (feed, list) in &feeds {
                if list.find(&link.host).is_some() {
                    // Rule 10.
                    let shown = format!("{} ({})", link.host, feed.name.trim());
                    match feed.action {
                        FeedAction::Junk => junk.push(shown),
                        FeedAction::Score => score.push(shown),
                    }
                }
            }
        }
        let mut output = Output::default();
        if !junk.is_empty() {
            output.hits.push(
                Hit::new(
                    "URL_FEED_JUNK",
                    "a link goes to a host on a downloaded list of dangerous sites",
                )
                .evidence(junk),
            );
        }
        if !score.is_empty() {
            output.hits.push(
                Hit::new(
                    "URL_FEED",
                    "a link goes to a host on a downloaded list of suspicious sites",
                )
                .evidence(score),
            );
        }
        Ok(output)
    }
}

impl SpamAnalyzer for UrlFeeds {
    fn name(&self) -> &'static str {
        catalog::URL_FEEDS
    }

    fn kind(&self) -> Kind {
        Kind::Cpu
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(std::future::ready(self.check(input)))
    }
}

/// Downloads a feed.
pub trait Fetch: Send + Sync {
    fn fetch(&self, request: Request) -> BoxFuture<'static, Outcome>;
}

/// How often the driver looks at the settings when nothing is due.
pub const TICK: Duration = Duration::from_secs(15);

/// Runs `book` forever: reads the settings, sends what is due, takes the
/// answers, cancels what the book no longer waits for, and publishes the
/// lists to `shelf` after every change. The book outlives a restart of
/// this loop, so a restart keeps the lists; requests lost with the old
/// loop fail at their deadline (rule 4).
pub async fn run(
    book: Arc<std::sync::Mutex<FeedBook>>,
    fetch: Arc<dyn Fetch>,
    shelf: Arc<Shelf>,
    settings: impl Fn() -> Arc<crate::settings::Settings>,
) {
    let lock = |book: &std::sync::Mutex<FeedBook>| {
        book.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .lists()
    };
    let mut tasks: tokio::task::JoinSet<(u64, Outcome)> = tokio::task::JoinSet::new();
    let mut handles: HashMap<u64, tokio::task::AbortHandle> = HashMap::new();
    // Tokio's clock, so tests can move it.
    let clock = || tokio::time::Instant::now().into_std();
    loop {
        let now = clock();
        let feeds = settings().urls.feeds.clone();
        let (requests, waiting, wake) = {
            let mut book = book
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            book.configure(&feeds, now);
            let requests = book.due(now);
            (requests, book.in_flight(), book.next_wake())
        };
        for request in requests {
            let (id, fetch) = (request.id, fetch.clone());
            let handle = tasks.spawn(async move {
                let outcome = tokio::time::timeout(DOWNLOAD_TIMEOUT, fetch.fetch(request))
                    .await
                    .unwrap_or_else(|_| Err("timed out".into()));
                (id, outcome)
            });
            handles.insert(id, handle);
        }
        // Rule 4: what the book stopped waiting for is cancelled.
        handles.retain(|id, handle| {
            let keep = waiting.contains(id);
            if !keep {
                handle.abort();
            }
            keep
        });
        shelf.set(lock(&book));
        let wait = wake.map_or(TICK, |at| at.saturating_duration_since(now).min(TICK));
        tokio::select! {
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok((id, outcome)) = joined {
                    handles.remove(&id);
                    let completed = book
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .complete(id, outcome, clock());
                    match completed {
                        Completed::Loaded { name, entries } => {
                            tracing::info!(feed = %name, entries, "URL feed downloaded");
                        }
                        Completed::Unchanged { name } => {
                            tracing::debug!(feed = %name, "URL feed unchanged");
                        }
                        Completed::Failed { name, error } => {
                            tracing::warn!(feed = %name, %error, "URL feed download failed; keeping the last list");
                        }
                        Completed::Stale => {}
                    }
                    // The next turn of the loop publishes the change.
                }
            }
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// [`Fetch`] over HTTPS.
pub struct HttpFetch {
    client: reqwest::Client,
}

impl HttpFetch {
    pub fn new() -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .user_agent(concat!(
                "RustPost/",
                env!("CARGO_PKG_VERSION"),
                " url-feeds"
            ))
            .connect_timeout(Duration::from_secs(15))
            .timeout(DOWNLOAD_TIMEOUT)
            // An https:// feed never continues over plain HTTP.
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    attempt.error("too many redirects")
                } else if attempt.url().scheme() != "https" {
                    attempt.error("redirect away from https")
                } else {
                    attempt.follow()
                }
            }))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client })
    }

    async fn get(client: reqwest::Client, request: Request) -> Outcome {
        if !request.url.starts_with("https://") {
            return Err("not an https:// URL".into());
        }
        let mut builder = client.get(&request.url);
        if let Some(etag) = &request.etag {
            builder = builder.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(date) = &request.last_modified {
            builder = builder.header(reqwest::header::IF_MODIFIED_SINCE, date);
        }
        let mut response = builder.send().await.map_err(|e| e.to_string())?;
        let status = response.status();
        if status == reqwest::StatusCode::NOT_MODIFIED {
            return Ok(Fetched::NotModified);
        }
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|v: &reqwest::header::HeaderValue| v.to_str().ok())
                .map(str::to_owned)
        };
        let etag = header(reqwest::header::ETAG);
        let last_modified = header(reqwest::header::LAST_MODIFIED);
        if response
            .content_length()
            .is_some_and(|n| n > MAX_BYTES as u64)
        {
            return Err(format!("larger than {MAX_BYTES} bytes"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
            if body.len() + chunk.len() > MAX_BYTES {
                return Err(format!("larger than {MAX_BYTES} bytes"));
            }
            body.extend_from_slice(&chunk);
        }
        let list = tokio::task::spawn_blocking(move || parse(&body))
            .await
            .map_err(|e| e.to_string())??;
        Ok(Fetched::Modified {
            list: Arc::new(list),
            etag,
            last_modified,
        })
    }
}

impl Fetch for HttpFetch {
    fn fetch(&self, request: Request) -> BoxFuture<'static, Outcome> {
        Box::pin(Self::get(self.client.clone(), request))
    }
}

#[cfg(test)]
mod tests;
