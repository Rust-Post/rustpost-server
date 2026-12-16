use super::*;
use crate::settings::{Settings, UrlList};
use crate::test_support::{LOCAL, input_with};
use rp_antispam::StaticDns;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

// --- direct tests -----------------------------------------------------

fn bounds(max_late: Duration) -> Bounds {
    Bounds {
        capacity: 1,
        max_late,
    }
}

fn settings(zones: &[(&str, bool)]) -> Settings {
    let mut settings = Settings::default();
    settings.urls.dnsbl = zones
        .iter()
        .map(|(zone, ips)| UrlList {
            zone: (*zone).into(),
            enabled: true,
            ips: *ips,
        })
        .collect();
    settings
}

fn message(links: &str) -> String {
    format!("From: a@sender.example\nTo: b@{LOCAL}\nSubject: s\n\n{links}\n")
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn analyzer(dns: StaticDns) -> UrlLists {
    UrlLists::new(
        Arc::new(Resolver::fixed(dns).unwrap()),
        Arc::new(SystemClock),
        None,
    )
}

#[tokio::test]
async fn listed_domains_and_addresses_are_reported() {
    let dns = StaticDns::new()
        .address("evil.example.dbl.test", ip("127.0.1.2"))
        .address("7.113.0.203.ip.test", ip("127.0.0.2"));
    let lists = analyzer(dns);
    let input = input_with(
        &message(
            "https://www.evil.example/a/b?c=d https://good.example/ http://203.0.113.7/x \
             https://www.paypal.com/ https://mail.rustpost.test/ http://10.0.0.1/",
        ),
        None,
        settings(&[("dbl.test", false), ("ip.test", true)]),
    );
    let out = lists.run(&input).await.unwrap();
    assert_eq!(out.hits.len(), 1);
    assert_eq!(out.hits[0].rule, "URL_DNSBL");
    assert_eq!(
        out.hits[0].evidence,
        ["evil.example (dbl.test)", "203.0.113.7 (ip.test)"]
    );
    // Asked once, then answered from the cache.
    let before = lists.cache().stats();
    let again = lists.run(&input).await.unwrap();
    assert_eq!(again.hits, out.hits);
    assert!(lists.cache().stats().hits > before.hits);
}

#[tokio::test]
async fn refusals_are_not_listings_and_cool_the_zone() {
    for refusal in ["127.255.255.254", "127.0.0.1"] {
        let dns = StaticDns::new()
            .address("evil.example.dbl.test", ip(refusal))
            .address("other.example.dbl.test", ip("127.0.1.2"));
        let lists = analyzer(dns);
        let input = input_with(
            &message("https://evil.example/"),
            None,
            settings(&[("dbl.test", false)]),
        );
        let out = lists.run(&input).await.unwrap();
        assert!(out.hits.is_empty(), "{refusal}");
        assert!(lists.cache().is_empty(), "a refusal is never cached");
        // The zone is left alone: a listed domain is not even asked about.
        let input = input_with(
            &message("https://other.example/"),
            None,
            settings(&[("dbl.test", false)]),
        );
        assert!(lists.run(&input).await.unwrap().hits.is_empty());
        assert!(lists.cooling("dbl.test", Instant::now()));
    }
}

#[tokio::test]
async fn a_list_that_does_not_answer_cools_down() {
    let dns = StaticDns::new().failing("evil.example.dbl.test");
    let lists = analyzer(dns);
    let input = input_with(
        &message("https://evil.example/"),
        None,
        settings(&[("dbl.test", false)]),
    );
    assert!(lists.run(&input).await.unwrap().hits.is_empty());
    assert!(lists.cooling("dbl.test", Instant::now()));
}

#[tokio::test]
async fn questions_are_bounded_per_message() {
    let links: String = (0..30).map(|i| format!("https://d{i}.example/ ")).collect();
    let mut settings = settings(&[("dbl.test", false), ("two.test", false)]);
    settings.urls.max_lookups = 5;
    let lists = analyzer(StaticDns::new());
    let input = input_with(&message(&links), None, settings);
    lists.run(&input).await.unwrap();
    // Every answer ("not listed") is cached: five questions.
    assert_eq!(lists.cache().len(), 5);
}

#[tokio::test]
async fn without_lists_the_analyzer_skips() {
    let lists = analyzer(StaticDns::new());
    let input = input_with(&message("https://evil.example/"), None, Settings::default());
    assert!(matches!(lists.run(&input).await, Err(Failure::Skipped(_))));
    let mut disabled = settings(&[("dbl.test", false)]);
    disabled.urls.dnsbl[0].enabled = false;
    let input = input_with(&message("https://evil.example/"), None, disabled);
    assert!(matches!(lists.run(&input).await, Err(Failure::Skipped(_))));
}

#[tokio::test]
async fn cache_statistics_reach_the_metrics() {
    let metrics = Arc::new(Metrics::default());
    let resolver = Arc::new(Resolver::fixed(StaticDns::new()).unwrap());
    let lists = url_lists(resolver, Some(metrics.clone()));
    assert_eq!(lists.name(), catalog::URL_LISTS);
    assert_eq!(lists.kind(), Kind::Io);
    let input = input_with(
        &message("https://a.example/ https://b.example/"),
        None,
        settings(&[("dbl.test", false)]),
    );
    lists.analyze(&input).await.unwrap();
    let stats = metrics.snapshot().caches[CACHE_NAME];
    assert_eq!((stats.entries, stats.misses), (2, 2));
}

#[test]
fn lifetimes_follow_the_setting_and_the_record() {
    let hour = Duration::from_secs(3600);
    let listed_answer = [Ipv4Addr::new(127, 0, 1, 2)];
    assert_eq!(lifetime(&listed_answer, None, hour), hour);
    assert_eq!(
        lifetime(&listed_answer, Some(Duration::from_secs(60)), hour),
        Duration::from_secs(60)
    );
    assert_eq!(lifetime(&[], None, hour), NEGATIVE_TTL);
    assert_eq!(
        lifetime(&[], None, Duration::from_secs(10)),
        Duration::from_secs(10)
    );
    assert!(listed(&listed_answer));
    assert!(!listed(&[Ipv4Addr::new(127, 255, 255, 252)]));
    assert!(!listed(&[Ipv4Addr::new(127, 0, 0, 1)]));
    assert!(!listed(&[Ipv4Addr::new(192, 0, 2, 1)]));
}

#[test]
fn an_entry_is_gone_at_the_instant_it_expires() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let life = Duration::from_secs(10);
    let wait = Duration::from_secs(5);
    cache.put("n", &[], life, t0, t0, bounds(wait));
    assert_eq!(
        cache.get("n", t0 + life - Duration::from_nanos(1)),
        Some(vec![])
    );
    assert_eq!(cache.get("n", t0 + life), None);
}

#[test]
fn an_answer_to_an_older_question_never_overwrites_a_newer_one() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let later = t0 + Duration::from_secs(1);
    let listed = [Ipv4Addr::new(127, 0, 1, 2)];
    let wait = Duration::from_secs(5);
    cache.put(
        "n",
        &[],
        Duration::from_secs(60),
        later,
        later,
        bounds(wait),
    );
    // The slow answer to the question asked at t0 arrives after it.
    cache.put(
        "n",
        &listed,
        Duration::from_secs(60),
        t0,
        later,
        bounds(wait),
    );
    assert_eq!(cache.get("n", later), Some(vec![]));
    // Evicted by another name, it is still remembered.
    cache.put(
        "m",
        &[],
        Duration::from_secs(60),
        later,
        later,
        bounds(wait),
    );
    cache.put(
        "n",
        &listed,
        Duration::from_secs(60),
        t0,
        later,
        bounds(wait),
    );
    assert_eq!(cache.get("n", later), None);
    // A newer answer that is not stored still removes the older one.
    cache.put(
        "m",
        &listed,
        Duration::ZERO,
        later + Duration::from_secs(1),
        later,
        bounds(wait),
    );
    assert_eq!(cache.get("m", later), None);
    // Too late to be an answer to anything still waiting.
    cache.put(
        "x",
        &listed,
        Duration::from_secs(60),
        t0,
        t0 + wait * 2,
        bounds(wait),
    );
    assert_eq!(cache.get("x", t0 + wait * 2), None);
}

/// DNS with fixed answers that records every question; names it does not
/// know answer "not listed", names marked `hang` never answer.
#[derive(Default)]
struct Script {
    answers: HashMap<String, Vec<Ipv4Addr>>,
    hang: HashSet<String>,
    failing: HashSet<String>,
    asked: Mutex<Vec<String>>,
}

impl Script {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

impl Dns for Script {
    fn ipv4<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Answer> {
        self.asked.lock().unwrap().push(name.to_owned());
        Box::pin(async move {
            if self.hang.contains(name) {
                std::future::pending::<()>().await;
            }
            if self.failing.contains(name) {
                return Err(());
            }
            Ok((self.answers.get(name).cloned().unwrap_or_default(), None))
        })
    }
}

fn scripted(script: Arc<Script>) -> UrlLists {
    UrlLists::new(script, Arc::new(TokioClock), None)
}

#[tokio::test(start_paused = true)]
async fn list_entries_match_links_whatever_their_spelling() {
    let script = Arc::new(Script::default());
    let lists = scripted(script.clone());
    let mut settings = settings(&[("dbl.test", false)]);
    settings.urls.allowlist = vec!["Evil.Example.".into(), "Bücher.example".into()];
    settings.phishing.protected_domains = vec!["mybank.example".into()];
    let input = input_with(
        &message(
            "https://www.evil.example/ https://xn--bcher-kva.example/ https://mybank.example/ \
             https://other.example/",
        ),
        None,
        settings,
    );
    lists.run(&input).await.unwrap();
    assert_eq!(script.asked(), ["other.example.dbl.test"]);
}

#[tokio::test(start_paused = true)]
async fn no_question_goes_out_after_a_refusal_arrived() {
    let mut script = Script::default();
    script.answers.insert(
        "a.example.dbl.test".into(),
        vec![Ipv4Addr::new(127, 255, 255, 254)],
    );
    let script = Arc::new(script);
    let lists = scripted(script.clone());
    let input = input_with(
        &message("https://a.example/ https://b.example/"),
        None,
        settings(&[("dbl.test", false)]),
    );
    lists.run(&input).await.unwrap();
    assert_eq!(script.asked(), ["a.example.dbl.test"]);
}

#[tokio::test(start_paused = true)]
async fn cooldowns_last_as_long_as_their_cause_says() {
    for (failing, cooldown) in [(true, TIMEOUT_COOLDOWN), (false, REFUSED_COOLDOWN)] {
        let mut script = Script::default();
        if failing {
            script.failing.insert("a.example.dbl.test".into());
        } else {
            script.answers.insert(
                "a.example.dbl.test".into(),
                vec![Ipv4Addr::new(127, 0, 0, 1)],
            );
        }
        let script = Arc::new(script);
        let lists = scripted(script.clone());
        let input = input_with(
            &message("https://a.example/"),
            None,
            settings(&[("dbl.test", false)]),
        );
        lists.run(&input).await.unwrap();
        tokio::time::advance(cooldown - Duration::from_secs(1)).await;
        lists.run(&input).await.unwrap();
        assert_eq!(script.asked().len(), 1, "asked again within {cooldown:?}");
        tokio::time::advance(Duration::from_secs(1)).await;
        lists.run(&input).await.unwrap();
        assert_eq!(
            script.asked().len(),
            2,
            "not asked again after {cooldown:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_cut_short_by_the_engine_counts_as_a_timeout() {
    let mut script = Script::default();
    script.hang.insert("a.example.dbl.test".into());
    let script = Arc::new(script);
    let lists = scripted(script.clone());
    let input = input_with(
        &message("https://a.example/"),
        None,
        settings(&[("dbl.test", false)]),
    );
    // The engine gives up before the question's own limit.
    let cut = tokio::time::timeout(Duration::from_millis(1_500), lists.run(&input)).await;
    assert!(cut.is_err());
    for _ in 0..3 {
        let next = tokio::time::timeout(Duration::from_millis(1_500), lists.run(&input)).await;
        assert!(next.is_ok(), "the zone cools down, nothing waits");
    }
    assert_eq!(script.asked().len(), 1);
    // A short analyzer limit shortens the question's own.
    let mut short = settings(&[("dbl.test", false)]);
    short.limits.analyzer_timeout_ms = 400;
    let lists = scripted(script.clone());
    let started = tokio::time::Instant::now();
    let input = input_with(&message("https://a.example/"), None, short);
    lists.run(&input).await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_millis(300));
    assert!(lists.cooling("dbl.test", TokioClock.now()));
}

#[test]
fn only_public_addresses_are_asked_about() {
    for private in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fd00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:10.0.0.1",
    ] {
        assert!(!public_ip(ip(private)), "{private}");
    }
    for public in ["203.0.113.7", "8.8.8.8", "2001:db8::1", "::ffff:8.8.8.8"] {
        assert!(public_ip(ip(public)), "{public}");
    }
}

#[test]
fn expired_entries_go_before_live_ones_even_at_the_instant_they_expire() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let wait = Duration::from_secs(60);
    let two = Bounds {
        capacity: 2,
        max_late: wait,
    };
    cache.put("old", &[], Duration::from_secs(100), t0, t0, two);
    cache.put("short", &[], Duration::from_secs(10), t0, t0, two);
    // "old" is the least recently used, "short" expires exactly now.
    let now = t0 + Duration::from_secs(10);
    cache.put("new", &[], Duration::from_secs(100), now, now, two);
    assert_eq!(
        cache.live(now),
        BTreeSet::from(["new".into(), "old".into()])
    );
}

#[test]
fn the_newest_forgotten_answer_is_the_one_remembered() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let s = |n: u64| t0 + Duration::from_secs(n);
    let one = Bounds {
        capacity: 1,
        max_late: Duration::from_secs(60),
    };
    let listed = [Ipv4Addr::new(127, 0, 1, 2)];
    // n asked at 1 then at 3, each evicted by m.
    cache.put("n", &[], Duration::from_secs(100), s(1), s(1), one);
    cache.put("m", &[], Duration::from_secs(100), s(1), s(1), one);
    cache.put("n", &[], Duration::from_secs(100), s(3), s(3), one);
    cache.put("m", &[], Duration::from_secs(100), s(3), s(3), one);
    // An answer asked at 2 is older than what was forgotten last.
    cache.put("n", &listed, Duration::from_secs(100), s(2), s(4), one);
    assert_eq!(cache.get("n", s(4)), None);
}

#[test]
fn a_put_whose_clock_was_read_earlier_judges_by_the_latest_time() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let s = |n: u64| t0 + Duration::from_secs(n);
    let one = Bounds {
        capacity: 1,
        max_late: Duration::from_secs(4),
    };
    let listed = [Ipv4Addr::new(127, 0, 1, 2)];
    cache.put("n", &[], Duration::from_secs(100), s(1), s(1), one);
    cache.put("m", &[], Duration::from_secs(100), s(1), s(1), one);
    // A put at 6 forgets what is older than 2, the tombstone of n with it.
    cache.put("x", &[], Duration::from_secs(100), s(6), s(6), one);
    // An answer for n asked at 0, whose task read the clock at 3 before
    // the put at 6 took the lock: late by now, it changes nothing.
    cache.put("n", &listed, Duration::from_secs(100), s(0), s(3), one);
    assert_eq!(cache.get("n", s(6)), None);
}

#[tokio::test(start_paused = true)]
async fn a_cooling_zone_does_not_use_up_the_budget() {
    let mut script = Script::default();
    script.failing.insert("a.example.one.test".into());
    let script = Arc::new(script);
    let lists = scripted(script.clone());
    let mut settings = settings(&[("one.test", false), ("two.test", false)]);
    settings.urls.max_lookups = 1;
    let input = input_with(&message("https://a.example/"), None, settings);
    lists.run(&input).await.unwrap();
    assert_eq!(script.asked(), ["a.example.one.test"]);
    // one.test cools down: the one question left goes to two.test.
    lists.run(&input).await.unwrap();
    assert_eq!(script.asked(), ["a.example.one.test", "a.example.two.test"]);
}

#[test]
fn what_was_forgotten_is_kept_for_exactly_the_longest_wait() {
    let cache = Cache::default();
    let t0 = Instant::now();
    let ms = |n: u64| t0 + Duration::from_millis(n);
    let one = Bounds {
        capacity: 1,
        max_late: Duration::from_millis(4_000),
    };
    let listed = [Ipv4Addr::new(127, 0, 1, 2)];
    cache.put(
        "n",
        &[],
        Duration::from_secs(100),
        ms(1_000),
        ms(1_000),
        one,
    );
    cache.put(
        "m",
        &[],
        Duration::from_secs(100),
        ms(1_000),
        ms(1_000),
        one,
    );
    // At 4.8 s, answers asked from 0.8 s on still count: n's tombstone
    // (asked at 1 s) must stay.
    cache.put(
        "x",
        &[],
        Duration::from_secs(100),
        ms(4_800),
        ms(4_800),
        one,
    );
    cache.put(
        "n",
        &listed,
        Duration::from_secs(100),
        ms(900),
        ms(4_800),
        one,
    );
    assert_eq!(cache.get("n", ms(4_800)), None);
}

// --- the cache's model test -------------------------------------------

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
    name: &'static str,
    variable: &'static str,
    steps: RefCell<Vec<String>>,
}

impl Trace {
    fn new(name: &'static str, variable: &'static str, seed: u64) -> Self {
        Self {
            seed,
            name,
            variable,
            steps: RefCell::new(Vec::new()),
        }
    }

    fn step(&self, text: String) {
        let mut steps = self.steps.borrow_mut();
        if steps.len() >= 60 {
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
                "{} failed with seed {}: rerun with {}={}\nlast steps:\n{out}",
                self.name, self.seed, self.variable, self.seed
            );
        }
    }
}

/// The reference: the cache's rules, written plainly.
#[derive(Default)]
struct ModelCache {
    entries: BTreeMap<String, (Vec<Ipv4Addr>, Instant, Instant, u64)>,
    /// Newest asked of what was let go of.
    forgotten: BTreeMap<String, Instant>,
    tick: u64,
}

impl ModelCache {
    fn get(&mut self, name: &str, now: Instant) -> Option<Vec<Ipv4Addr>> {
        self.tick += 1;
        let tick = self.tick;
        let entry = self.entries.get_mut(name).filter(|e| now < e.1)?;
        entry.3 = tick;
        Some(entry.0.clone())
    }

    fn put(
        &mut self,
        name: &str,
        answers: &[Ipv4Addr],
        lifetime: Duration,
        asked: Instant,
        now: Instant,
        bounds: Bounds,
    ) {
        let Bounds { capacity, max_late } = bounds;
        let late = now.saturating_duration_since(asked) > max_late;
        let known = self
            .entries
            .get(name)
            .map(|e| e.2)
            .max(self.forgotten.get(name).copied());
        let older = late || known.is_some_and(|k| k > asked);
        let store = !older && capacity > 0 && !lifetime.is_zero();
        if !older {
            self.entries.remove(name);
            if !store {
                self.forget(name, asked);
            }
        }
        let limit = if store { capacity - 1 } else { capacity };
        while self.entries.len() > limit {
            let expired = self
                .entries
                .iter()
                .filter(|(_, e)| e.1 <= now)
                .min_by_key(|(_, e)| (e.1, e.3))
                .map(|(n, _)| n.clone());
            let victim = expired.unwrap_or_else(|| {
                self.entries
                    .iter()
                    .min_by_key(|(_, e)| e.3)
                    .map(|(n, _)| n.clone())
                    .unwrap()
            });
            let entry = self.entries.remove(&victim).unwrap();
            self.forget(&victim, entry.2);
        }
        if !store {
            return;
        }
        self.tick += 1;
        self.entries.insert(
            name.to_owned(),
            (answers.to_vec(), now + lifetime, asked, self.tick),
        );
    }

    fn forget(&mut self, name: &str, asked: Instant) {
        let at = self.forgotten.entry(name.to_owned()).or_insert(asked);
        *at = (*at).max(asked);
    }

    fn live(&self, now: Instant) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|(_, e)| now < e.1)
            .map(|(n, _)| n.clone())
            .collect()
    }
}

fn cache_run(seed: u64, steps: usize) {
    let trace = Trace::new("url cache model", "RUSTPOST_URL_CACHE_SEED", seed);
    let mut rng = Rng(seed | 1);
    let cache = Cache::default();
    let mut model = ModelCache::default();
    // What was answered last for each name, regardless of eviction: the
    // truth a hit must agree with.
    let mut truth: BTreeMap<String, (Vec<Ipv4Addr>, Instant, Instant)> = BTreeMap::new();
    let base = Instant::now();
    let mut now = base;
    let mut capacity = 1 + rng.below(6) as usize;
    // The longest wait for an answer: one value per run, as in the analyzer.
    let max_late = Duration::from_millis(500 + rng.below(3_000));
    let (mut hits, mut evictions, mut ignored, mut expired_misses) = (0, 0, 0, 0);
    for _ in 0..steps {
        let name = format!("n{}", rng.below(10));
        match rng.below(10) {
            0 | 1 => {
                let by = Duration::from_millis(rng.below(4_000));
                now += by;
                trace.step(format!("advance {by:?}"));
            }
            2 => {
                capacity = rng.below(7) as usize;
                trace.step(format!("capacity {capacity}"));
            }
            3..=5 => {
                let answers = if rng.chance(2) {
                    vec![Ipv4Addr::new(127, 0, 1, rng.below(4) as u8)]
                } else {
                    vec![]
                };
                let lifetime =
                    Duration::from_millis(if rng.chance(8) { 0 } else { rng.below(6_000) });
                // The question may have been asked a while ago: a late answer.
                let age = Duration::from_millis(rng.below(3_000));
                let asked = now.checked_sub(age).unwrap_or(base).max(base);
                trace.step(format!(
                    "put {name} {answers:?} lifetime {lifetime:?} asked -{age:?} cap {capacity} late {max_late:?}"
                ));
                let before = model.entries.len();
                cache.put(
                    &name,
                    &answers,
                    lifetime,
                    asked,
                    now,
                    Bounds { capacity, max_late },
                );
                model.put(
                    &name,
                    &answers,
                    lifetime,
                    asked,
                    now,
                    Bounds { capacity, max_late },
                );
                let late = now.saturating_duration_since(asked) > max_late;
                if before >= capacity && capacity > 0 {
                    evictions += 1;
                }
                if late || truth.get(&name).is_some_and(|t| t.2 > asked) {
                    ignored += 1;
                }
                if !late && truth.get(&name).is_none_or(|t| t.2 <= asked) {
                    truth.insert(name.clone(), (answers, now + lifetime, asked));
                }
                // Rule 2: never more than the capacity just given.
                assert!(cache.len() <= capacity, "{} > {capacity}", cache.len());
                // Rule 5's memory is bounded: nothing older than the
                // longest wait is kept.
                if let (Some(oldest), Some(horizon)) =
                    (cache.oldest_forgotten(), now.checked_sub(max_late))
                {
                    assert!(oldest > horizon, "a useless tombstone is kept");
                }
            }
            _ => {
                let got = cache.get(&name, now);
                let expected = model.get(&name, now);
                trace.step(format!("get {name} -> {got:?}"));
                assert_eq!(got, expected, "the cache and its rules disagree");
                if let Some(answers) = &got {
                    hits += 1;
                    // Rule 1 and 5: a hit is the newest answer, still fresh.
                    let (truth_answers, expires, _) = &truth[&name];
                    assert_eq!(answers, truth_answers, "a stale answer was returned");
                    assert!(now < *expires, "an expired answer was returned");
                } else if truth.get(&name).is_some_and(|t| now >= t.1) {
                    expired_misses += 1;
                }
            }
        }
        assert_eq!(
            cache.live(now),
            model.live(now),
            "different entries are live"
        );
    }
    assert!(
        hits > 0 && expired_misses > 0 && evictions > 0 && ignored > 0,
        "seed {seed} tested too little: {hits} hits, {expired_misses} expired, \
         {evictions} evictions, {ignored} late or older answers"
    );
}

#[test]
fn the_cache_keeps_its_rules_under_random_operations() {
    if let Some(seed) = std::env::var("RUSTPOST_URL_CACHE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        cache_run(seed, 3_000);
        return;
    }
    let fresh = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(7, |d| d.as_nanos() as u64);
    for seed in [0x9e37_79b9_7f4a_7c15, 1, 27, 51, 4242, fresh] {
        cache_run(seed, 3_000);
    }
}

// --- the analyzer's model test ----------------------------------------

/// Virtual time: the paused tokio clock.
struct TokioClock;

impl Clock for TokioClock {
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

tokio::task_local! {
    static ANALYSIS: usize;
}

#[derive(Clone, Debug)]
enum Outcome {
    Answer(Vec<Ipv4Addr>, Option<Duration>),
    Error,
    Hang,
}

/// One question the fake DNS got, and what became of it.
#[derive(Clone, Debug)]
struct Question {
    analysis: usize,
    name: String,
    asked: Instant,
    outcome: Outcome,
    /// When the answer (or the failure) reached the analyzer.
    arrived: Instant,
    /// The order of questions and answers at one instant: this question
    /// was the `seq`th event, its answer the `answer_seq`th (none for a
    /// question that never got one).
    seq: u64,
    answer_seq: Option<u64>,
    /// The cache TTL setting in force.
    setting: Duration,
}

/// DNS that answers whatever the seed says, late, wrong or never.
struct FakeDns {
    rng: Mutex<Rng>,
    events: std::sync::atomic::AtomicU64,
    questions: Mutex<Vec<Question>>,
    setting: Mutex<Duration>,
}

impl Dns for FakeDns {
    fn ipv4<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Answer> {
        let analysis = ANALYSIS.try_with(|a| *a).unwrap_or(usize::MAX);
        let asked = TokioClock.now();
        let (outcome, delay) = {
            let mut rng = self.rng.lock().unwrap();
            let ttl = match rng.below(3) {
                0 => None,
                1 => Some(Duration::from_secs(rng.below(30))),
                _ => Some(Duration::from_secs(rng.below(4_000))),
            };
            let outcome = match rng.below(12) {
                0..=3 => Outcome::Answer(vec![Ipv4Addr::new(127, 0, 1, 2)], ttl),
                4..=7 => Outcome::Answer(vec![], ttl),
                8 => Outcome::Answer(vec![Ipv4Addr::new(127, 255, 255, 254)], ttl),
                9 => Outcome::Answer(vec![Ipv4Addr::new(127, 0, 0, 1)], ttl),
                10 => Outcome::Error,
                _ => Outcome::Hang,
            };
            let delay = if rng.chance(4) { 0 } else { rng.below(1_900) };
            (outcome, Duration::from_millis(delay))
        };
        let (arrived, delay) = match outcome {
            Outcome::Hang => (asked + LOOKUP_TIMEOUT, Duration::from_secs(10)),
            _ => (asked + delay, delay),
        };
        let setting = *self.setting.lock().unwrap();
        let seq = self
            .events
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let at = {
            let mut questions = self.questions.lock().unwrap();
            questions.push(Question {
                analysis,
                name: name.to_owned(),
                asked,
                outcome: outcome.clone(),
                arrived,
                seq,
                answer_seq: None,
                setting,
            });
            questions.len() - 1
        };
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if !matches!(outcome, Outcome::Hang) {
                let seq = self
                    .events
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.questions.lock().unwrap()[at].answer_seq = Some(seq);
            }
            match outcome {
                Outcome::Answer(answers, ttl) => Ok((answers, ttl)),
                Outcome::Error | Outcome::Hang => Err(()),
            }
        })
    }
}

const DOMAINS: &[&str] = &[
    "evil.example",
    "bad.example",
    "spam.example",
    "ok.example",
    "shop.example",
    "paypal.com",
    LOCAL,
];
const IPS: &[&str] = &["203.0.113.9", "198.51.100.7", "10.0.0.1"];
const ZONES: [&str; 2] = ["dbl.test", "ip.test"];

/// The model's own reading of answers (docs/spam-engine.md, url-lists
/// rule 3), written apart from the analyzer's.
fn model_refused(answers: &[Ipv4Addr]) -> bool {
    answers.iter().any(|a| {
        let [x, y, z, _] = a.octets();
        (x, y, z) == (127, 255, 255) || *a == Ipv4Addr::new(127, 0, 0, 1)
    })
}

fn model_listed(answers: &[Ipv4Addr]) -> bool {
    !model_refused(answers) && answers.iter().any(|a| a.octets()[0] == 127)
}

/// Cache rule 4, written apart: the setting, shortened by the record's TTL,
/// and at most 15 minutes for "not listed".
fn model_lifetime(answers: &[Ipv4Addr], ttl: Option<Duration>, setting: Duration) -> Duration {
    let mut life = setting;
    if !model_listed(answers) {
        life = life.min(Duration::from_secs(900));
    }
    if let Some(ttl) = ttl {
        life = life.min(ttl);
    }
    life
}

fn failed(q: &Question) -> Option<Duration> {
    match &q.outcome {
        Outcome::Answer(answers, _) if model_refused(answers) => Some(REFUSED_COOLDOWN),
        Outcome::Answer(..) => None,
        Outcome::Error | Outcome::Hang => Some(TIMEOUT_COOLDOWN),
    }
}

fn listed_answer(q: &Question) -> bool {
    matches!(&q.outcome, Outcome::Answer(answers, _) if model_listed(answers))
}

/// What the cache may hold for `name` at `at`: the newest-asked answer
/// that arrived before, if it was stored and is still fresh. Eviction can
/// only remove it, so this is an upper bound. Answers asked and arrived at
/// the same instant may have been stored in either order: `(any, all)` of
/// them are fresh listings. Without `others_at_the_same_instant`, answers
/// to questions asked at `at` itself (by the other analyses of a step) are
/// left out.
fn cached_view(
    questions: &[Question],
    name: &str,
    at: Instant,
    capacity: usize,
    others_at_the_same_instant: bool,
) -> (bool, bool) {
    let stored: Vec<&Question> = questions
        .iter()
        .filter(|q| {
            q.name == name
                && q.arrived <= at
                && (others_at_the_same_instant || q.asked < at)
                && matches!(&q.outcome, Outcome::Answer(a, _) if !model_refused(a))
        })
        .collect();
    let Some(newest) = stored.iter().map(|q| (q.asked, q.arrived)).max() else {
        return (false, false);
    };
    let fresh_listing = |q: &&Question| {
        let Outcome::Answer(answers, ttl) = &q.outcome else {
            return false;
        };
        let life = model_lifetime(answers, *ttl, q.setting);
        capacity > 0 && !life.is_zero() && at < q.arrived + life && model_listed(answers)
    };
    let tied: Vec<&&Question> = stored
        .iter()
        .filter(|q| (q.asked, q.arrived) == newest)
        .collect();
    (
        tied.iter().any(|q| fresh_listing(q)),
        tied.iter().all(|q| fresh_listing(q)),
    )
}

async fn analyzer_run(seed: u64, steps: usize) {
    let trace = Trace::new("url lists model", "RUSTPOST_URL_LISTS_SEED", seed);
    let mut rng = Rng(seed | 1);
    let dns = Arc::new(FakeDns {
        rng: Mutex::new(Rng((seed ^ 0x5555) | 1)),
        events: std::sync::atomic::AtomicU64::new(0),
        questions: Mutex::new(Vec::new()),
        setting: Mutex::new(Duration::from_secs(60)),
    });
    let lists = Arc::new(UrlLists::new(dns.clone(), Arc::new(TokioClock), None));
    // Large: nothing is ever evicted, so the cache's contents are known
    // exactly and every listing it holds must be reported.
    let capacity = if rng.chance(2) {
        1_000
    } else {
        1 + rng.below(3) as usize
    };
    let mut next_id = 0usize;
    let mut reported = 0usize;
    let epoch = TokioClock.now();
    for _ in 0..steps {
        if rng.chance(3) {
            let by = Duration::from_millis(rng.below(400_000));
            tokio::time::advance(by).await;
            trace.step(format!("advance {by:?}"));
            continue;
        }
        let mut settings = Settings::default();
        settings.urls.dnsbl = vec![
            UrlList {
                zone: ZONES[0].into(),
                enabled: !rng.chance(6),
                ips: false,
            },
            UrlList {
                zone: ZONES[1].into(),
                enabled: !rng.chance(6),
                ips: true,
            },
        ];
        settings.urls.max_lookups = rng.below(7) as usize;
        settings.urls.cache_size = capacity;
        settings.urls.cache_ttl_seconds = 1 + rng.below(3_000);
        *dns.setting.lock().unwrap() = Duration::from_secs(settings.urls.cache_ttl_seconds);
        let concurrent = 1 + rng.below(3) as usize;
        let mut inputs = Vec::new();
        for _ in 0..concurrent {
            let mut links = String::new();
            for _ in 0..1 + rng.below(5) {
                if rng.chance(3) {
                    let _ = write!(
                        links,
                        "http://{}/login?u=x ",
                        IPS[rng.below(IPS.len() as u64) as usize]
                    );
                } else {
                    let domain = DOMAINS[rng.below(DOMAINS.len() as u64) as usize];
                    let _ = write!(links, "https://www.{domain}/path/x?q=secret ");
                }
            }
            trace.step(format!(
                "analysis {next_id}: {links}(lookups {})",
                settings.urls.max_lookups
            ));
            inputs.push((
                next_id,
                input_with(&message(&links), None, settings.clone()),
            ));
            next_id += 1;
        }
        let started = TokioClock.now();
        let results = join_all(
            inputs
                .iter()
                .map(|(id, input)| ANALYSIS.scope(*id, lists.run(input)))
                .collect(),
        )
        .await;
        let ended = TokioClock.now();
        let questions = dns.questions.lock().unwrap().clone();
        for ((id, input), result) in inputs.iter().zip(results) {
            let enabled: Vec<&UrlList> = input
                .settings
                .urls
                .dnsbl
                .iter()
                .filter(|l| l.enabled)
                .collect();
            let output = match result {
                Ok(output) => output,
                Err(Failure::Skipped(_)) => {
                    assert!(enabled.is_empty(), "skipped with lists on");
                    continue;
                }
                Err(other) => panic!("analysis failed: {other:?}"),
            };
            let mine: Vec<&Question> = questions.iter().filter(|q| q.analysis == *id).collect();
            trace.step(format!(
                "analysis {id} asked {:?} -> {:?}",
                mine.iter()
                    .map(|q| (&q.name, &q.outcome))
                    .collect::<Vec<_>>(),
                output.hits.first().map(|h| &h.evidence)
            ));
            // Rule 2: the bound on questions.
            assert!(
                mine.len() <= input.settings.urls.max_lookups,
                "too many questions"
            );
            // Rule 1: only registrable domains and public addresses, never
            // a path, a query, a skipped domain or an address to a domain list.
            let mut allowed = BTreeSet::new();
            for link in &input.view.links {
                for list in &enabled {
                    match link.ip {
                        Some(ip) if list.ips && !ip.to_string().starts_with("10.") => {
                            allowed.insert(query_name(ip, &list.zone));
                        }
                        Some(_) => {}
                        None => {
                            let reg = link.registrable.as_deref().unwrap();
                            if reg != "paypal.com" && reg != LOCAL {
                                allowed.insert(domain_query_name(reg, &list.zone));
                            }
                        }
                    }
                }
            }
            for q in &mine {
                assert!(allowed.contains(&q.name), "asked about {}", q.name);
                // Rule 3: no question to a zone that is cooling down.
                let zone = ZONES.iter().find(|z| q.name.ends_with(*z)).unwrap();
                let cooling = questions.iter().any(|f| {
                    f.name.ends_with(zone)
                        && failed(f).is_some_and(|d| {
                            let after = f.answer_seq.map_or(f.arrived < q.asked, |a| a < q.seq);
                            after && q.asked < f.arrived + d
                        })
                });
                assert!(!cooling, "asked {} while {zone} cools down", q.name);
            }
            // Every hit is justified by a listing that was fresh: answered
            // during this analysis, or held by the cache when it started.
            let names: BTreeMap<String, String> = allowed
                .iter()
                .map(|name| {
                    let zone = ZONES.iter().find(|z| name.ends_with(*z)).unwrap();
                    let subject = name.strip_suffix(&format!(".{zone}")).unwrap();
                    let shown = match subject.split('.').count() {
                        4 => {
                            let o: Vec<&str> = subject.split('.').collect();
                            format!("{}.{}.{}.{} ({zone})", o[3], o[2], o[1], o[0])
                        }
                        _ => format!("{subject} ({zone})"),
                    };
                    (shown, name.clone())
                })
                .collect();
            let hits: BTreeSet<String> = output
                .hits
                .iter()
                .flat_map(|h| h.evidence.clone())
                .collect();
            for shown in &hits {
                let name = names
                    .get(shown)
                    .unwrap_or_else(|| panic!("unknown evidence {shown}"));
                let fresh = mine.iter().any(|q| &q.name == name && listed_answer(q));
                // The cache was read when the analysis began; answers to
                // questions of the other analyses of this step, at that
                // same instant, may or may not have arrived before.
                let cached = cached_view(&questions, name, started, capacity, false).0
                    || cached_view(&questions, name, started, capacity, true).0;
                assert!(
                    fresh || cached,
                    "{shown} reported without a fresh listing at {:?}; answers: {:#?}",
                    started - epoch,
                    questions
                        .iter()
                        .filter(|q| &q.name == name)
                        .map(|q| (q.asked - epoch, q.arrived - epoch, &q.outcome, q.setting))
                        .collect::<Vec<_>>()
                );
            }
            reported += hits.len();
            // And every listing is reported.
            for q in mine.iter().filter(|q| listed_answer(q)) {
                let shown = names.iter().find(|(_, n)| **n == q.name).unwrap().0;
                assert!(
                    hits.contains(shown),
                    "{shown} was answered listed but not reported"
                );
            }
            if capacity == 1_000 {
                for (shown, name) in &names {
                    let asked_now = mine.iter().any(|q| &q.name == name);
                    let surely = cached_view(&questions, name, started, capacity, false).1
                        && cached_view(&questions, name, started, capacity, true).1;
                    if !asked_now && surely {
                        assert!(
                            hits.contains(shown),
                            "{shown} is listed in the cache but not reported"
                        );
                    }
                }
            }
        }
        // Rule 2 of the cache.
        assert!(lists.cache().len() <= capacity);
        // Rule 4: every question has its time limit, and they run side by
        // side, so no analysis waits much longer than one of them.
        assert!(
            ended.duration_since(started) <= LOOKUP_TIMEOUT,
            "an analysis took {:?}",
            ended.duration_since(started)
        );
    }
    assert!(reported > 0, "seed {seed} reported nothing");
}

#[tokio::test(start_paused = true)]
async fn the_analyzer_keeps_its_rules_under_random_answers() {
    if let Some(seed) = std::env::var("RUSTPOST_URL_LISTS_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        analyzer_run(seed, 400).await;
        return;
    }
    let fresh = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(7, |d| d.as_nanos() as u64);
    for seed in [0x9e37_79b9_7f4a_7c15, 1, 27, 51, 4242, 77, fresh] {
        analyzer_run(seed, 400).await;
    }
}
