//! JMAP for Quotas (RFC 9425): `Quota/get`, `Quota/changes`, `Quota/query`
//! (and `Quota/queryChanges`, answered in `lib.rs`), for the account's mail
//! quota (docs/quota.md 4).
//!
//! Rules:
//!
//! 1. An account with a limit has one `Quota` object, id `mail`; an
//!    unlimited account has none (`hardLimit` cannot be null).
//! 2. The object's only type is `Email`, so a request that does not use
//!    `urn:ietf:params:jmap:mail` sees no object at all (RFC 9425 4: no
//!    object without a type the client asked for).
//! 3. `used` and `hardLimit` come from one read of the account row
//!    (docs/quota.md 1, rule 9).
//! 4. The state is `<email state>-<limit or n>`, where `n` means the
//!    client sees no object (rule 1 or 2). Usage moves only in a
//!    transaction that also moves the email state, so any change of `used`
//!    moves the state; the limit part catches an administrator's change.
//! 5. A client never misses a change. The email state is read before the
//!    quota, so the state handed out is never newer than the data handed
//!    out with it: a write in between is reported again (a spurious
//!    update, which JMAP allows), never skipped. The limit part comes from
//!    the same read as the data.
//! 6. The state is the data's (RFC 8620 5.1): the email state is read again
//!    after the quota, and the reads are repeated while a write lands in
//!    between. Only when writes keep landing is an older state handed out,
//!    under rule 5.
//! 7. `Quota/changes` from `n` to a limit is `created`, from a limit to `n`
//!    `destroyed`; between two limits it is `updated`, with
//!    `updatedProperties` `["used"]` when only the email state differs and
//!    `null` when the limit does. A state this server could not have
//!    handed out is `cannotCalculateChanges`. (`["used"]` speaks of the
//!    object as of `sinceState`: a client that fetched the whole object
//!    again holds it as of the state `Quota/get` gave, and goes on from
//!    that one; the model test's client does.)

use crate::request::{
    Args, Ctx, MethodError, MethodResult, opt_bool, opt_ids, opt_int, opt_uint, properties, select,
};
use rp_core::Seq;
use rp_mail::Quota;
use serde_json::{Map, Value, json};

/// The id of the one object.
const ID: &str = "mail";

/// Every property of a `Quota` (RFC 9425 3). The last three are optional
/// and never set here, so asking for them returns nothing more.
const PROPERTIES: &[&str] = &[
    "id",
    "resourceType",
    "used",
    "hardLimit",
    "scope",
    "name",
    "types",
    "warnLimit",
    "softLimit",
    "description",
];

/// A `Quota` state (rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    email: Seq,
    /// `None` when the client sees no object.
    limit: Option<u64>,
}

impl State {
    fn text(self) -> String {
        match self.limit {
            Some(limit) => format!("{}-{limit}", self.email),
            None => format!("{}-n", self.email),
        }
    }

    /// A state as [`State::text`] writes it, or `None`.
    fn parse(text: &str) -> Option<Self> {
        let (email, limit) = text.split_once('-')?;
        let email = digits(email)?;
        let limit = match limit {
            "n" => None,
            limit => Some(digits(limit)?),
        };
        Some(Self {
            email: Seq::try_from(email).ok()?,
            limit,
        })
    }
}

/// Plain decimal digits, no sign.
fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What `Quota/changes` reports between two states (rule 7).
#[derive(Debug, PartialEq, Eq)]
enum Change {
    None,
    Created,
    Destroyed,
    /// `true` when only `used` may have changed.
    Updated(bool),
}

fn change(old: State, new: State) -> Change {
    match (old.limit, new.limit) {
        (None, None) => Change::None,
        (None, Some(_)) => Change::Created,
        (Some(_), None) => Change::Destroyed,
        (Some(a), Some(b)) if a != b => Change::Updated(false),
        _ if old.email != new.email => Change::Updated(true),
        _ => Change::None,
    }
}

/// Where the state and the quota come from: the store, or the model in
/// the tests.
trait Source {
    async fn email_state(&self) -> Result<Seq, MethodError>;
    async fn quota(&self) -> Result<Quota, MethodError>;
}

impl Source for Ctx<'_> {
    async fn email_state(&self) -> Result<Seq, MethodError> {
        Ok(self.mail.state(self.account.id, "email").await?)
    }

    async fn quota(&self) -> Result<Quota, MethodError> {
        Ok(self.mail.quota(self.account.id).await?)
    }
}

/// The quota as this request sees it, with its state.
#[derive(Clone, Copy, Debug)]
struct Snapshot {
    state: State,
    used: u64,
}

/// Rounds of reads before an older state is handed out (rule 6).
const SNAPSHOT_TRIES: usize = 3;

/// Reads the state, then the quota, then the state again (rules 5 and 6);
/// `mail` is whether the request uses the mail capability (rule 2).
async fn snapshot(source: &impl Source, mail: bool) -> Result<Snapshot, MethodError> {
    let mut email = source.email_state().await?;
    let mut tries = 0;
    loop {
        let quota = source.quota().await?;
        let again = source.email_state().await?;
        tries += 1;
        // Usage moves only with the email state, so an unchanged state
        // means no write landed between the reads: the data is the
        // state's. Otherwise `email` is still older than the data.
        if again == email || tries == SNAPSHOT_TRIES {
            let limit = if mail { quota.limit } else { None };
            return Ok(Snapshot {
                state: State { email, limit },
                used: quota.used,
            });
        }
        email = again;
    }
}

impl Snapshot {
    /// The object, if the client sees one (rules 1 and 2).
    fn object(&self, name: &str) -> Option<Map<String, Value>> {
        let limit = self.state.limit?;
        let object = json!({
            "id": ID,
            "resourceType": "octets",
            "used": self.used,
            "hardLimit": limit,
            "scope": "account",
            "name": name,
            "types": ["Email"],
        });
        match object {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }
}

/// What changed since the state `since`, the current one being `now`
/// (rule 7).
fn changes_since(since: &str, now: State) -> Result<Change, MethodError> {
    let unknown = || MethodError::new("cannotCalculateChanges", "unknown state");
    let old = State::parse(since).ok_or_else(unknown)?;
    // The email state never goes back.
    if old.email > now.email {
        return Err(unknown());
    }
    Ok(change(old, now))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let wanted = properties(args, "properties", PROPERTIES)?;
    let snapshot = snapshot(ctx, ctx.using.mail).await?;
    let object = snapshot.object(&ctx.account.login);
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => list.extend(object.map(|o| select(o, wanted.as_deref()))),
        Some(ids) => {
            for id in ids {
                match &object {
                    Some(o) if id == ID => list.push(select(o.clone(), wanted.as_deref())),
                    _ => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": snapshot.state.text(),
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn changes(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let since = match args.get("sinceState") {
        Some(Value::String(text)) => text.clone(),
        _ => return Err(MethodError::invalid("sinceState is required")),
    };
    // At most one object changes, so any valid maxChanges is enough.
    crate::changes::max_changes(args)?;
    let now = snapshot(ctx, ctx.using.mail).await?.state;
    let change = changes_since(&since, now)?;
    let (mut created, mut updated, mut destroyed) = (vec![], vec![], vec![]);
    let mut updated_properties = Value::Null;
    match change {
        Change::None => {}
        Change::Created => created.push(ID),
        Change::Destroyed => destroyed.push(ID),
        Change::Updated(only_used) => {
            updated.push(ID);
            if only_used {
                updated_properties = json!(["used"]);
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": since,
        "newState": now.text(),
        "hasMoreChanges": false,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "updatedProperties": updated_properties,
    }))
}

/// A `Quota/query` filter (RFC 9425 4.3, RFC 8620 5.5).
#[derive(Debug)]
enum Filter {
    /// `name` contains the text (case-insensitive).
    Name(String),
    Scope(String),
    ResourceType(String),
    /// `types` contains the value.
    Type(String),
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Vec<Filter>),
}

/// Operators nest at most this deep.
const MAX_FILTER_DEPTH: usize = 4;

fn parse_filter(value: &Value, depth: usize) -> Result<Filter, MethodError> {
    let Value::Object(map) = value else {
        return Err(MethodError::invalid("a filter must be an object"));
    };
    if let Some(operator) = map.get("operator") {
        if depth >= MAX_FILTER_DEPTH {
            return Err(MethodError::new(
                "unsupportedFilter",
                format!("filters nest at most {MAX_FILTER_DEPTH} operators deep"),
            ));
        }
        let Some(Value::Array(conditions)) = map.get("conditions") else {
            return Err(MethodError::invalid("an operator needs conditions"));
        };
        let parts = conditions
            .iter()
            .map(|c| parse_filter(c, depth + 1))
            .collect::<Result<Vec<_>, _>>()?;
        return match operator.as_str() {
            Some("AND") => Ok(Filter::And(parts)),
            Some("OR") => Ok(Filter::Or(parts)),
            Some("NOT") => Ok(Filter::Not(parts)),
            _ => Err(MethodError::invalid("operator is AND, OR or NOT")),
        };
    }
    let mut parts = Vec::new();
    for (key, value) in map {
        let Value::String(text) = value else {
            return Err(MethodError::invalid(format!("{key} must be a string")));
        };
        parts.push(match key.as_str() {
            "name" => Filter::Name(text.to_lowercase()),
            "scope" => Filter::Scope(text.clone()),
            "resourceType" => Filter::ResourceType(text.clone()),
            "type" => Filter::Type(text.clone()),
            _ => {
                return Err(MethodError::new(
                    "unsupportedFilter",
                    format!("cannot filter on {key}"),
                ));
            }
        });
    }
    Ok(Filter::And(parts))
}

fn matches(filter: &Filter, object: &Map<String, Value>) -> bool {
    let text = |key: &str| object.get(key).and_then(Value::as_str).unwrap_or_default();
    match filter {
        Filter::Name(needle) => text("name").to_lowercase().contains(needle.as_str()),
        Filter::Scope(scope) => text("scope") == scope,
        Filter::ResourceType(kind) => text("resourceType") == kind,
        Filter::Type(kind) => object
            .get("types")
            .and_then(Value::as_array)
            .is_some_and(|types| types.iter().any(|t| t.as_str() == Some(kind))),
        Filter::And(parts) => parts.iter().all(|p| matches(p, object)),
        Filter::Or(parts) => parts.iter().any(|p| matches(p, object)),
        Filter::Not(parts) => !parts.iter().any(|p| matches(p, object)),
    }
}

/// Checks `sort`: `name` and `used` (RFC 9425 4.3). There is at most one
/// object, so any valid sort leaves it where it is.
fn check_sort(args: &Args) -> Result<(), MethodError> {
    let items = match args.get("sort") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(MethodError::invalid("sort must be an array")),
    };
    for item in items {
        let Value::Object(comparator) = item else {
            return Err(MethodError::invalid("a comparator must be an object"));
        };
        match comparator.get("property") {
            Some(Value::String(p)) if p == "name" || p == "used" => {}
            Some(Value::String(_)) => {
                return Err(MethodError::new(
                    "unsupportedSort",
                    "quotas sort by name or used",
                ));
            }
            _ => return Err(MethodError::invalid("a comparator needs a property")),
        }
        opt_bool(comparator, "isAscending")?;
        // The session offers no collation algorithm.
        if comparator.get("collation").is_some_and(|c| !c.is_null()) {
            return Err(MethodError::new(
                "unsupportedSort",
                "no collation algorithm is offered",
            ));
        }
    }
    Ok(())
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let filter = match args.get("filter") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_filter(value, 0)?),
    };
    check_sort(args)?;
    let position = opt_int(args, "position")?.unwrap_or(0);
    let anchor = match args.get("anchor") {
        None | Some(Value::Null) => None,
        Some(Value::String(anchor)) => Some(anchor.clone()),
        Some(_) => return Err(MethodError::invalid("anchor must be an id")),
    };
    let anchor_offset = opt_int(args, "anchorOffset")?.unwrap_or(0);
    let limit = opt_uint(args, "limit")?;
    let calculate_total = opt_bool(args, "calculateTotal")?;

    let snapshot = snapshot(ctx, ctx.using.mail).await?;
    let found: Vec<&str> = snapshot
        .object(&ctx.account.login)
        .filter(|object| filter.as_ref().is_none_or(|f| matches(f, object)))
        .map(|_| ID)
        .into_iter()
        .collect();
    let total = found.len() as i64;
    let start = match anchor {
        Some(anchor) => {
            let index = found.iter().position(|id| *id == anchor).ok_or_else(|| {
                MethodError::new("anchorNotFound", "anchor is not in the results")
            })?;
            (index as i64).saturating_add(anchor_offset).max(0)
        }
        None if position < 0 => total.saturating_add(position).max(0),
        None => position,
    };
    let from = start.min(total) as usize;
    let to = match limit {
        Some(limit) => start
            .saturating_add(i64::try_from(limit).unwrap_or(i64::MAX))
            .min(total) as usize,
        None => total as usize,
    };
    let ids = found.get(from..to).unwrap_or_default();
    let mut response = json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": snapshot.state.text(),
        "canCalculateChanges": false,
        "position": start,
        "ids": ids,
    });
    if calculate_total {
        response["total"] = json!(total);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fmt::Write as _;

    /// The account as the store holds it. `used` moves only with `email`,
    /// as in the store, where usage changes in the transaction of an
    /// email change.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct World {
        email: Seq,
        used: u64,
        limit: Option<u64>,
    }

    /// A seeded generator (splitmix64), so a failure replays.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// The outside world: other sessions write between any two reads.
    struct Model {
        world: RefCell<World>,
        rng: RefCell<Rng>,
        trace: RefCell<String>,
        /// The world when the email state was last read.
        at_email_read: RefCell<World>,
        /// The world when the quota was last read.
        at_quota_read: RefCell<World>,
    }

    impl Model {
        /// Maybe one write by another session.
        fn interleave(&self) {
            let mut rng = self.rng.borrow_mut();
            let mut w = self.world.borrow_mut();
            let op = rng.below(8);
            match op {
                // A delivery or an append.
                0 => {
                    w.email += 1;
                    w.used += 1 + rng.below(50);
                }
                // An expunge.
                1 if w.used > 0 => {
                    w.email += 1;
                    w.used -= 1 + rng.below(w.used);
                }
                // A flag change: the state moves, usage does not.
                2 => w.email += 1,
                // An administrator changes the limit.
                3 => {
                    w.limit = match rng.below(4) {
                        0 => None,
                        n => Some(n * 100),
                    }
                }
                _ => return,
            }
            let _ = writeln!(self.trace.borrow_mut(), "  write {op}: {w:?}");
        }
    }

    impl Source for Model {
        async fn email_state(&self) -> Result<Seq, MethodError> {
            self.interleave();
            *self.at_email_read.borrow_mut() = *self.world.borrow();
            Ok(self.world.borrow().email)
        }

        async fn quota(&self) -> Result<Quota, MethodError> {
            self.interleave();
            let w = *self.world.borrow();
            *self.at_quota_read.borrow_mut() = w;
            Ok(Quota {
                used: w.used,
                limit: w.limit,
            })
        }
    }

    /// What the client holds: `None` is no object.
    type Known = Option<(u64, u64)>;

    fn known(snapshot: &Snapshot) -> Known {
        snapshot.state.limit.map(|limit| (snapshot.used, limit))
    }

    /// Rules 5 and 7 against a client that keeps its copy in step with
    /// `Quota/get` and `Quota/changes`: whatever `Quota/changes` does not
    /// report, the client's copy still matches the account as of the new
    /// state (usage when its email state was read, the limit when the
    /// quota was).
    async fn run(seed: u64) -> Result<(), String> {
        let model = Model {
            world: RefCell::new(World {
                email: 1,
                used: 0,
                limit: Some(1000),
            }),
            rng: RefCell::new(Rng(seed)),
            trace: RefCell::new(String::new()),
            at_email_read: RefCell::new(World {
                email: 0,
                used: 0,
                limit: None,
            }),
            at_quota_read: RefCell::new(World {
                email: 0,
                used: 0,
                limit: None,
            }),
        };
        let mail = !seed.is_multiple_of(5);
        let fail = |why: String| {
            Err(format!(
                "seed {seed} (mail {mail}): {why}\ntrace:\n{}",
                model.trace.borrow()
            ))
        };
        let first = snapshot(&model, mail).await.map_err(|e| e.description)?;
        let mut state = first.state.text();
        let mut copy = known(&first);
        let _ = writeln!(model.trace.borrow_mut(), "get: {state} {copy:?}");
        for _ in 0..40 {
            let now = snapshot(&model, mail).await.map_err(|e| e.description)?;
            let change = match changes_since(&state, now.state) {
                Ok(change) => change,
                Err(e) => return fail(format!("{state}: {}", e.description)),
            };
            let (at_email, at_quota) =
                (*model.at_email_read.borrow(), *model.at_quota_read.borrow());
            let _ = writeln!(
                model.trace.borrow_mut(),
                "changes {state} -> {}: {change:?}",
                now.state.text()
            );
            let limit = if mail { at_quota.limit } else { None };
            let truth: Known = limit.map(|limit| (at_email.used, limit));
            match change {
                Change::None if copy != truth => {
                    return fail(format!("missed: client {copy:?}, account {truth:?}"));
                }
                Change::Updated(true) if copy.map(|c| c.1) != limit => {
                    return fail(format!(
                        "only used, but the limit moved: {copy:?} {limit:?}"
                    ));
                }
                Change::Created if copy.is_some() => return fail("created twice".into()),
                Change::Destroyed if copy.is_none() => return fail("destroyed nothing".into()),
                Change::Updated(_) if copy.is_none() => return fail("updated nothing".into()),
                _ => {}
            }
            state = now.state.text();
            match change {
                Change::None => {}
                Change::Destroyed => copy = None,
                // Only `used`: the rest of the copy is as of the new state.
                Change::Updated(true) => {
                    let fetched = snapshot(&model, mail).await.map_err(|e| e.description)?;
                    copy = match (copy, known(&fetched)) {
                        (Some((_, limit)), Some((used, _))) => Some((used, limit)),
                        // Gone meanwhile (`notFound`): as a whole fetch.
                        (_, whole) => {
                            state = fetched.state.text();
                            whole
                        }
                    };
                    let _ = writeln!(model.trace.borrow_mut(), "  fetched used {copy:?}");
                }
                // A whole object is as of the state `Quota/get` gave with
                // it, which may be newer than `newState`.
                Change::Created | Change::Updated(false) => {
                    let fetched = snapshot(&model, mail).await.map_err(|e| e.description)?;
                    copy = known(&fetched);
                    state = fetched.state.text();
                    let _ = writeln!(model.trace.borrow_mut(), "  fetched {state} {copy:?}");
                }
            }
        }
        Ok(())
    }

    /// A source whose account takes one delivery right after the first
    /// quota read: the email state moves from 1 to 2 and usage from 0 to 10.
    struct OneWrite {
        reads: RefCell<u32>,
        written: RefCell<bool>,
    }

    impl Source for OneWrite {
        async fn email_state(&self) -> Result<Seq, MethodError> {
            Ok(if *self.written.borrow() { 2 } else { 1 })
        }

        async fn quota(&self) -> Result<Quota, MethodError> {
            *self.reads.borrow_mut() += 1;
            let used = if *self.written.borrow() { 10 } else { 0 };
            *self.written.borrow_mut() = true;
            Ok(Quota {
                used,
                limit: Some(100),
            })
        }
    }

    /// Rule 6 (CodeRabbit on #43): the data handed out is the state's.
    #[tokio::test]
    async fn the_state_is_the_datas() {
        let source = OneWrite {
            reads: RefCell::new(0),
            written: RefCell::new(false),
        };
        let snapshot = snapshot(&source, true).await.unwrap();
        assert_eq!(snapshot.state.text(), "2-100");
        assert_eq!(snapshot.used, 10);
        assert_eq!(*source.reads.borrow(), 2);
    }

    #[tokio::test]
    async fn model_no_change_is_missed() {
        for seed in 0..3000 {
            if let Err(failure) = run(seed).await {
                panic!("{failure}");
            }
        }
    }

    fn state(email: Seq, limit: Option<u64>) -> State {
        State { email, limit }
    }

    #[test]
    fn states_round_trip_and_garbage_is_unknown() {
        for s in [state(0, None), state(7, Some(0)), state(12, Some(1 << 40))] {
            assert_eq!(State::parse(&s.text()), Some(s));
        }
        for garbage in [
            "", "7", "7-", "-n", "n-7", "7-x", "+7-n", "7--1", "7-n-1", "x-n", " 7-n",
        ] {
            assert_eq!(State::parse(garbage), None, "{garbage:?}");
        }
    }

    #[test]
    fn changes_between_states() {
        let n = |e| state(e, None);
        let l = |e, l| state(e, Some(l));
        assert_eq!(change(n(1), n(5)), Change::None);
        assert_eq!(change(n(1), l(1, 10)), Change::Created);
        assert_eq!(change(l(1, 10), n(1)), Change::Destroyed);
        assert_eq!(change(l(1, 10), l(1, 20)), Change::Updated(false));
        assert_eq!(change(l(1, 10), l(4, 20)), Change::Updated(false));
        assert_eq!(change(l(1, 10), l(4, 10)), Change::Updated(true));
        assert_eq!(change(l(4, 10), l(4, 10)), Change::None);
    }
}
