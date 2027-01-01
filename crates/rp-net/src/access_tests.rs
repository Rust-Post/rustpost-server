use super::*;
use std::collections::BTreeMap;
use tokio::task::JoinHandle;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn policy(per_user: u32, per_client: u32) -> AccessPolicy {
    AccessPolicy {
        failed_per_user: per_user,
        failed_per_client: per_client,
        window: Duration::from_secs(60),
        ..AccessPolicy::default()
    }
}

/// An attempt that is decided at once: `None` refused.
async fn now(access: &Access, from: &str, user: &str) -> Option<Attempt> {
    match timeout_at(Instant::now(), access.login(ip(from), user)).await {
        Ok(decided) => decided,
        Err(_) => panic!("the attempt waits"),
    }
}

async fn fail(access: &Access, from: &str, user: &str) {
    now(access, from, user).await.expect("refused").wrong();
}

#[tokio::test(start_paused = true)]
async fn failures_of_a_username_count_from_everywhere_and_expire() {
    let access = Access::new(policy(2, 100));
    fail(&access, "10.0.0.1", "ana").await;
    fail(&access, "10.0.0.2", " ANA ").await;
    assert!(now(&access, "10.0.0.3", "ana").await.is_none());
    assert!(now(&access, "10.0.0.3", "eva").await.is_some());
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(now(&access, "10.0.0.3", "ana").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn an_ipv6_network_is_one_client() {
    let access = Access::new(policy(100, 2));
    fail(&access, "2001:db8::1", "a").await;
    fail(&access, "2001:db8::2", "b").await;
    assert!(now(&access, "2001:db8::ffff", "c").await.is_none());
    assert!(now(&access, "2001:db8:0:1::1", "c").await.is_some());
}

/// The open finding of PR #6: errors of the database used up the logins.
#[tokio::test(start_paused = true)]
async fn a_check_that_could_not_be_made_counts_for_nothing() {
    let access = Access::new(policy(2, 2));
    for _ in 0..10 {
        let attempt = now(&access, "10.0.0.1", "ana").await.expect("refused");
        attempt.undecided();
    }
    fail(&access, "10.0.0.1", "ana").await;
    assert!(now(&access, "10.0.0.1", "ana").await.is_some());
}

#[tokio::test(start_paused = true)]
async fn strangers_do_not_lock_the_owner_out_nor_does_the_owner_help_them() {
    let access = Access::new(policy(3, 100));
    now(&access, "10.0.0.1", "ana").await.unwrap().right();
    for stranger in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        fail(&access, stranger, "ana").await;
    }
    assert!(now(&access, "192.0.2.4", "ana").await.is_none());
    now(&access, "10.0.0.1", "ana").await.unwrap().right();
    // The owner's login gives the strangers no new guesses.
    assert!(now(&access, "192.0.2.4", "ana").await.is_none());
    // A known network has a limit of its own.
    for _ in 0..3 {
        fail(&access, "10.0.0.1", "ana").await;
    }
    assert!(now(&access, "10.0.0.1", "ana").await.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_right_password_does_not_forgive_the_network() {
    let access = Access::new(policy(100, 3));
    for victim in ["a", "b", "c"] {
        fail(&access, "10.0.0.1", victim).await;
        if let Some(own) = now(&access, "10.0.0.1", "mallory").await {
            own.right();
        }
    }
    assert!(now(&access, "10.0.0.1", "d").await.is_none());
}

#[tokio::test(start_paused = true)]
async fn many_logins_at_once_are_all_let_in() {
    let access = Access::new(policy(2, 3));
    let logins: Vec<JoinHandle<bool>> = (0..40)
        .map(|_| {
            let access = access.clone();
            tokio::spawn(async move {
                let Some(attempt) = access.login(ip("10.0.0.1"), "ana").await else {
                    return false;
                };
                tokio::time::sleep(Duration::from_millis(100)).await;
                attempt.right();
                true
            })
        })
        .collect();
    for login in logins {
        assert!(login.await.unwrap());
    }
}

#[tokio::test(start_paused = true)]
async fn trusted_networks_are_limited_by_username_only() {
    let mut policy = policy(3, 2);
    policy.trusted = vec![Cidr::parse("10.1.0.0/16").unwrap()];
    policy.connections.imap = 1;
    let access = Access::new(policy.clone());
    // Microsoft's, and one of the administrator's.
    for from in ["52.97.1.1", "10.1.2.3"] {
        for user in ["a", "b", "c", "d"] {
            let user = format!("{user}{from}");
            fail(&access, from, &user).await;
        }
        for _ in 0..3 {
            fail(&access, from, &format!("ana{from}")).await;
        }
        assert!(now(&access, from, &format!("ana{from}")).await.is_none());
        let slots = access.slots(Listener::Imap, 3);
        let held: Vec<_> = (0..3).map(|_| slots.admit(ip(from)).unwrap()).collect();
        assert_eq!(slots.admit(ip(from)).err(), Some(Full::Server));
        drop(held);
    }
    policy.trust_microsoft = false;
    access.set_policy(policy);
    let slots = access.slots(Listener::Imap, 3);
    let _held = slots.admit(ip("52.97.1.1")).unwrap();
    assert_eq!(slots.admit(ip("52.97.1.1")).err(), Some(Full::Client));
}

#[tokio::test(start_paused = true)]
async fn slots_come_back_and_follow_the_policy() {
    let access = Access::default();
    let mut policy = AccessPolicy {
        connections: Shares {
            imap: 2,
            smtp: 3,
            submission: 4,
            managesieve: 5,
        },
        ..AccessPolicy::default()
    };
    access.set_policy(policy.clone());
    for (listener, share) in [
        (Listener::Imap, 2),
        (Listener::Smtp, 3),
        (Listener::Submission, 4),
        (Listener::ManageSieve, 5),
    ] {
        let slots = access.slots(listener, 100);
        let held: Vec<_> = (0..share)
            .map(|_| slots.admit(ip("2001:db8::1")).unwrap())
            .collect();
        assert_eq!(slots.admit(ip("2001:db8::2")).err(), Some(Full::Client));
        let _other = slots.admit(ip("2001:db8:0:1::1")).unwrap();
        drop(held);
        // Nothing is kept for a client that left.
        assert_eq!(slots.held.lock().unwrap().clients.len(), 1);
        assert_eq!(slots.held.lock().unwrap().total, 1);
    }
    // A lower limit ends nothing and lets nobody new in until under it.
    let slots = access.slots(Listener::Imap, 3);
    let one = slots.admit(ip("10.0.0.1")).unwrap();
    let two = slots.admit(ip("10.0.0.1")).unwrap();
    policy.connections.imap = 1;
    access.set_policy(policy);
    drop(one);
    assert_eq!(slots.admit(ip("10.0.0.1")).err(), Some(Full::Client));
    drop(two);
    let _again = slots.admit(ip("10.0.0.1")).unwrap();
    let _b = slots.admit(ip("10.0.0.2")).unwrap();
    let _c = slots.admit(ip("10.0.0.3")).unwrap();
    assert_eq!(slots.admit(ip("10.0.0.4")).err(), Some(Full::Server));
    assert_eq!(slots.held.lock().unwrap().clients.len(), 3);
}

#[tokio::test(start_paused = true)]
async fn what_has_expired_is_dropped() {
    let access = Access::new(policy(3, 100));
    let held = now(&access, "10.0.0.1", "held").await.unwrap();
    {
        let mut logins = lock(&access.inner.logins);
        let since = Instant::now();
        for n in 0..SWEEP_AT {
            logins.counters.insert(
                Key::User(n.to_string()),
                Counter {
                    since,
                    failed: 1,
                    running: 0,
                },
            );
            let networks = HashMap::from([(ip("10.0.0.9"), since)]);
            logins.known.insert(n.to_string(), networks);
        }
    }
    tokio::time::advance(Duration::from_secs(50)).await;
    fail(&access, "10.0.0.2", "recent").await;
    tokio::time::advance(Duration::from_secs(20)).await;
    drop(now(&access, "10.0.0.2", "recent").await);
    // The running one (two counters) and the recent one (two).
    {
        let logins = lock(&access.inner.logins);
        assert_eq!(logins.counters.len(), 4);
        assert_eq!(logins.counters[&Key::User("recent".into())].failed, 2);
    }
    held.right();
    tokio::time::advance(KNOWN_FOR - Duration::from_secs(1)).await;
    drop(now(&access, "10.0.0.2", "other").await);
    let known = lock(&access.inner.logins).known.len();
    assert_eq!(
        known, 1,
        "only the login of 70 seconds later is young enough"
    );
}

/// Nobody can push the known networks of somebody else out.
#[tokio::test(start_paused = true)]
async fn known_networks_are_bounded_for_each_username() {
    let access = Access::new(policy(3, 1000));
    now(&access, "10.0.0.1", "ana").await.unwrap().right();
    for n in 0..=2 * MAX_KNOWN {
        tokio::time::advance(Duration::from_millis(1)).await;
        let from = format!("2001:db8:0:{n:x}::1");
        now(&access, &from, "mallory").await.unwrap().right();
    }
    {
        let logins = lock(&access.inner.logins);
        assert_eq!(logins.known["ana"].len(), 1);
        let networks = &logins.known["mallory"];
        assert_eq!(networks.len(), MAX_KNOWN);
        let newest = network_of(ip(&format!("2001:db8:0:{:x}::1", 2 * MAX_KNOWN)));
        assert!(networks.contains_key(&newest));
    }
    for stranger in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
        fail(&access, stranger, "ana").await;
    }
    assert!(now(&access, "10.0.0.1", "ana").await.is_some());
}

/// Trust is for the address given, not for the /64 around it, and what is
/// trusted takes nothing from the others there.
#[tokio::test(start_paused = true)]
async fn one_trusted_ipv6_address_says_nothing_about_its_network() {
    let mut policy = policy(100, 2);
    policy.trusted = vec![Cidr::parse("2001:db8::1").unwrap()];
    policy.connections.imap = 2;
    let access = Access::new(policy);
    for _ in 0..5 {
        fail(&access, "2001:db8::1", "a").await;
    }
    fail(&access, "2001:db8::2", "a").await;
    fail(&access, "2001:db8::2", "a").await;
    assert!(now(&access, "2001:db8::2", "a").await.is_none());
    assert!(now(&access, "2001:db8::1", "a").await.is_some());

    let slots = access.slots(Listener::Imap, 100);
    let _trusted: Vec<_> = (0..5)
        .map(|_| slots.admit(ip("2001:db8::1")).unwrap())
        .collect();
    let _two: Vec<_> = (0..2)
        .map(|_| slots.admit(ip("2001:db8::2")).unwrap())
        .collect();
    assert_eq!(slots.admit(ip("2001:db8::3")).err(), Some(Full::Client));
}

#[tokio::test(start_paused = true)]
async fn the_end_of_an_endless_username_is_not_kept() {
    let access = Access::new(policy(2, 100));
    let start = "a".repeat(MAX_USERNAME);
    fail(&access, "10.0.0.1", &format!("{start}1")).await;
    fail(&access, "10.0.0.1", &format!("{start}2")).await;
    assert!(now(&access, "10.0.0.1", &start).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn logins_at_once_from_a_new_network_forgive_strangers_once() {
    let access = Access::new(policy(3, 100));
    let first = now(&access, "10.0.0.1", "ana").await.unwrap();
    let second = now(&access, "10.0.0.1", "ana").await.unwrap();
    first.right();
    for stranger in ["192.0.2.1", "192.0.2.2"] {
        fail(&access, stranger, "ana").await;
    }
    second.right();
    fail(&access, "192.0.2.3", "ana").await;
    assert!(now(&access, "192.0.2.4", "ana").await.is_none());
}

/// A database that hangs holds no attempt for longer than the limit, also
/// when nobody waits for the answer any more.
#[tokio::test(start_paused = true)]
async fn a_check_that_hangs_ends_and_counts_for_nothing() {
    let access = Access::new(policy(2, 2));
    let hang = || std::future::pending::<Result<Option<()>, ()>>();
    let attempt = now(&access, "10.0.0.1", "ana").await.unwrap();
    let given_up = timeout(Duration::from_secs(1), attempt.check(hang())).await;
    assert!(given_up.is_err());
    let attempt = now(&access, "10.0.0.1", "ana").await.unwrap();
    let waits = {
        let access = access.clone();
        tokio::spawn(async move {
            let attempt = access.login(ip("10.0.0.1"), "ana").await;
            attempt.map(Attempt::undecided).is_some()
        })
    };
    let answer = attempt.check(hang()).await;
    assert!(matches!(answer, Err(Unchecked::TimedOut)), "{answer:?}");
    assert!(waits.await.unwrap(), "it waited for checks that had ended");
    assert!(lock(&access.inner.logins).counters.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_check_that_panics_counts_for_nothing() {
    let access = Access::new(policy(1, 1));
    for _ in 0..3 {
        let attempt = now(&access, "10.0.0.1", "ana").await;
        let attempt = attempt.expect("a check that panicked counted as a failure");
        let answer = attempt.check(async { panic!("seeded") as Result<Option<()>, ()> });
        assert!(matches!(answer.await, Err(Unchecked::Died)));
    }
}

#[tokio::test(start_paused = true)]
async fn a_check_counts_as_what_it_found() {
    let access = Access::new(policy(2, 100));
    let attempt = async || now(&access, "10.0.0.1", "ana").await;
    for _ in 0..3 {
        let checked = attempt()
            .await
            .unwrap()
            .check(async { Err::<Option<()>, _>("down") });
        assert!(matches!(checked.await, Err(Unchecked::Failed("down"))));
    }
    for _ in 0..2 {
        let checked = attempt()
            .await
            .unwrap()
            .check(async { Ok::<_, ()>(None::<()>) });
        assert!(matches!(checked.await, Ok(None)));
        let checked = attempt()
            .await
            .unwrap()
            .check(async { Ok::<_, ()>(Some(7)) });
        assert!(matches!(checked.await, Ok(Some(7))));
    }
    // Left by its client, it still counts as what it finds.
    for _ in 0..2 {
        let slow = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok::<_, ()>(None::<()>)
        };
        let checked = attempt().await.unwrap().check(slow);
        assert!(timeout(Duration::from_secs(1), checked).await.is_err());
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(attempt().await.is_none());
}

/// Attempts that end on one thread while another is about to wait: a wake
/// that got lost would leave one waiting for [`MAX_WAIT`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_wake_is_lost_between_threads() {
    let access = Access::new(policy(1, 1000));
    for round in 0..30_000 {
        let held = access.login(ip("10.0.0.1"), "ana").await.expect("refused");
        let waiter = {
            let access = access.clone();
            tokio::spawn(async move { access.login(ip("10.0.0.1"), "ana").await })
        };
        // Ends at about the moment the other looks, which takes a different
        // time on every machine: try many.
        for _ in 0..(round % 300) * 10 {
            std::hint::spin_loop();
        }
        held.undecided();
        let woken = tokio::time::timeout(MAX_WAIT / 3, waiter).await;
        let attempt = woken.expect("an attempt was not woken").unwrap();
        attempt.expect("refused").undecided();
    }
}

// The model: logins that overlap, end in any order and any way, are given
// up while they wait, with time passing and limits changing in between. The
// oracle below is told only what was asked and what came out.

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Go,
    Wait,
    Refuse,
}

/// The rules, written with a list of failures per counter name.
#[derive(Default)]
struct Oracle {
    /// Window start and failures.
    failed: BTreeMap<String, (Option<Instant>, u32)>,
    running: BTreeMap<String, u32>,
    known: BTreeMap<String, Instant>,
}

/// What the address counts as: its /64 in IPv6.
fn client(from: &str) -> &str {
    if from.contains(':') {
        "2001:db8::"
    } else {
        from
    }
}

impl Oracle {
    fn names(&self, policy: &AccessPolicy, from: &str, user: &str, now: Instant) -> Vec<String> {
        let place = format!("{user} at {}", client(from));
        let known = self
            .known
            .get(&place)
            .is_some_and(|last| now - *last < KNOWN_FOR);
        let mut names = vec![if known { place } else { user.to_owned() }];
        let trusted = policy.trusted.iter().any(|n| n.contains(ip(from)));
        if !trusted {
            names.push(client(from).to_owned());
        }
        names
    }

    fn count(&self, name: &str, now: Instant, window: Duration) -> u32 {
        match self.failed.get(name) {
            Some((Some(start), count)) if now - *start < window => *count,
            _ => 0,
        }
    }

    fn verdict(&self, policy: &AccessPolicy, from: &str, user: &str, now: Instant) -> Verdict {
        let names = self.names(policy, from, user, now);
        let limits = [policy.failed_per_user, policy.failed_per_client];
        let pairs = || names.iter().zip(limits);
        if pairs().any(|(name, limit)| self.count(name, now, policy.window) >= limit) {
            return Verdict::Refuse;
        }
        let over = |(name, limit): (&String, u32)| {
            let running = self.running.get(name).copied().unwrap_or(0);
            self.count(name, now, policy.window) + running >= limit
        };
        if pairs().any(over) {
            Verdict::Wait
        } else {
            Verdict::Go
        }
    }
}

struct Waiting {
    id: usize,
    from: &'static str,
    user: &'static str,
    since: Instant,
    task: JoinHandle<()>,
}

struct Running {
    from: &'static str,
    user: &'static str,
    names: Vec<String>,
    attempt: Attempt,
}

type Answers = Arc<Mutex<Vec<(usize, Option<Attempt>)>>>;

/// Lets every task that can run do so, without moving the clock.
async fn settle() {
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
}

fn random_policy(rng: &mut Rng) -> AccessPolicy {
    let mut policy = policy(1 + rng.below(3) as u32, 2 + rng.below(4) as u32);
    policy.window = Duration::from_secs(rng.pick(&[20, 60]));
    policy.trust_microsoft = false;
    if rng.below(2) == 0 {
        let trusted = rng.pick(&["10.0.0.3", "2001:db8::1"]);
        policy.trusted = vec![Cidr::parse(trusted).unwrap()];
    }
    policy
}

async fn run_model(seed: u64) -> Result<[usize; 4], String> {
    const FROM: [&str; 4] = ["10.0.0.1", "10.0.0.3", "2001:db8::1", "2001:db8::2"];
    const USERS: [&str; 2] = ["ana", "eva"];
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut policy = random_policy(&mut rng);
    let access = Access::new(policy.clone());
    let answers: Answers = Answers::default();
    let mut oracle = Oracle::default();
    let mut waiting: Vec<Waiting> = Vec::new();
    let mut running: Vec<Running> = Vec::new();
    let mut trace: Vec<String> = Vec::new();
    // Let in, refused, waited and then let in, timed out.
    let mut seen = [0; 4];
    for step in 0..120 {
        // Whether the step woke those who wait: then whoever still does
        // must really have to. Time alone wakes nobody before the deadline.
        let mut event = false;
        match rng.below(10) {
            0..=4 => {
                let (from, user) = (rng.pick(&FROM), rng.pick(&USERS));
                trace.push(format!("{step}: login {user} from {from}"));
                let (access, answers) = (access.clone(), answers.clone());
                let task = tokio::spawn(async move {
                    let answer = access.login(ip(from), user).await;
                    answers.lock().unwrap().push((step, answer));
                });
                waiting.push(Waiting {
                    id: step,
                    from,
                    user,
                    since: Instant::now(),
                    task,
                });
            }
            5..=7 if !running.is_empty() => {
                let at = rng.below(running.len() as u64) as usize;
                let ended = running.swap_remove(at);
                let now = Instant::now();
                for name in &ended.names {
                    *oracle.running.get_mut(name).unwrap() -= 1;
                }
                let how = rng.below(4);
                trace.push(format!(
                    "{step}: end {} {} by {how}",
                    ended.user, ended.from
                ));
                match how {
                    0 => {
                        let place = format!("{} at {}", ended.user, client(ended.from));
                        let known = oracle.known.get(&place);
                        let known = known.is_some_and(|last| now - *last < KNOWN_FOR);
                        if ended.names[0] == place || !known {
                            oracle.failed.remove(&ended.names[0]);
                        }
                        oracle.known.insert(place, now);
                        ended.attempt.right();
                    }
                    1 => ended.attempt.undecided(),
                    _ => {
                        for name in &ended.names {
                            let count = oracle.count(name, now, policy.window);
                            let entry = oracle.failed.entry(name.clone()).or_default();
                            if count == 0 {
                                entry.0 = Some(now);
                            }
                            entry.1 = count + 1;
                        }
                        if how == 2 {
                            ended.attempt.wrong();
                        } else {
                            drop(ended.attempt);
                        }
                    }
                }
                event = true;
            }
            8 => {
                let seconds = rng.pick(&[1, 7, 19, 31, 61, KNOWN_FOR.as_secs()]);
                trace.push(format!("{step}: {seconds} s pass"));
                tokio::time::advance(Duration::from_secs(seconds)).await;
            }
            9 if rng.below(3) == 0 => {
                policy = random_policy(&mut rng);
                trace.push(format!("{step}: {policy:?}"));
                access.set_policy(policy.clone());
                event = true;
            }
            _ if !waiting.is_empty() => {
                let gone = waiting.swap_remove(rng.below(waiting.len() as u64) as usize);
                trace.push(format!("{step}: login {} is given up", gone.id));
                gone.task.abort();
            }
            _ => {}
        }
        settle().await;
        let now = Instant::now();
        let fail = |why: String| Err(format!("seed {seed}: {why}\n{}", trace.join("\n")));
        for (id, answer) in std::mem::take(&mut *answers.lock().unwrap()) {
            let Some(at) = waiting.iter().position(|w| w.id == id) else {
                return fail(format!("an answer for login {id}, which was given up"));
            };
            let asked = waiting.swap_remove(at);
            let (from, user) = (asked.from, asked.user);
            let verdict = oracle.verdict(&policy, from, user, now);
            match answer {
                Some(attempt) => {
                    if verdict != Verdict::Go {
                        return fail(format!("login {id} let in, should {verdict:?}"));
                    }
                    seen[if id == step { 0 } else { 2 }] += 1;
                    let names = oracle.names(&policy, from, user, now);
                    for name in &names {
                        *oracle.running.entry(name.clone()).or_default() += 1;
                    }
                    running.push(Running {
                        from,
                        user,
                        names,
                        attempt,
                    });
                }
                None if verdict == Verdict::Refuse => seen[1] += 1,
                None if now - asked.since >= MAX_WAIT => seen[3] += 1,
                None => return fail(format!("login {id} refused, should {verdict:?}")),
            }
        }
        for left in &waiting {
            if now - left.since >= MAX_WAIT {
                return fail(format!("login {} waits for too long", left.id));
            }
            let verdict = oracle.verdict(&policy, left.from, left.user, now);
            if (event || left.id == step) && verdict != Verdict::Wait {
                return fail(format!("login {} waits, should {verdict:?}", left.id));
            }
        }
        let logins = lock(&access.inner.logins);
        for (key, counter) in &logins.counters {
            let name = match key {
                Key::Client(from) => from.to_string(),
                Key::User(user) => user.clone(),
                Key::UserAt(user, from) => format!("{user} at {from}"),
            };
            let expected = oracle.running.get(&name).copied().unwrap_or(0);
            if counter.running != expected || (counter.running == 0 && counter.failed == 0) {
                drop(logins);
                return fail(format!("the counter of {name} is wrong"));
            }
        }
    }
    Ok(seen)
}

#[tokio::test(start_paused = true)]
async fn the_model_keeps_every_rule() {
    let mut seen = [0; 4];
    for seed in 1..=300 {
        match run_model(seed).await {
            Ok(run) => (0..4).for_each(|i| seen[i] += run[i]),
            Err(why) => panic!("{why}"),
        }
    }
    // Every way out is exercised, or the model tests nothing.
    assert!(seen.iter().all(|n| *n > 20), "{seen:?}");
}
