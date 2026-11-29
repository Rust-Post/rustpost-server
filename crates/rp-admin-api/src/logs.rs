//! Recent log lines of this process, for the console's log page.
//!
//! A [`LogBuffer`] is a bounded ring in memory that a `tracing` layer
//! feeds. It is per node and not durable by design: the scaling contract
//! keeps durable state out of memory, and this is not state anyone
//! depends on, only a window onto the process's own log output.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::Params;
use axum::Json;
use axum::extract::State;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use utoipa::{IntoParams, ToSchema};

/// Lines kept unless the caller chooses otherwise.
pub const DEFAULT_LOG_LINES: usize = 2000;
/// Longest message or field value kept, in characters.
const MAX_TEXT: usize = 2000;
const DEFAULT_LIMIT: usize = 200;
const MAX_LIMIT: usize = 1000;
/// Fields whose name contains one of these never reach the buffer. The
/// server does not log secrets; this is for the day someone does.
/// `passphrase` and `secret_key` (the latter covered by `secret`) come from
/// docs/crypto.md 8.4.
const SECRET_NAMES: [&str; 6] = [
    "password",
    "secret",
    "token",
    "cookie",
    "authorization",
    "passphrase",
];
const REDACTED: &str = "[redacted]";

#[derive(Clone, Debug)]
struct Line {
    seq: u64,
    time: OffsetDateTime,
    level: Level,
    target: String,
    message: String,
    fields: Vec<(String, String)>,
}

struct Ring {
    /// The sequence number of the newest line; 0 before the first.
    last: u64,
    lines: VecDeque<Line>,
}

struct Inner {
    node: String,
    /// Distinguishes this process from others, and from itself after a
    /// restart, in cursors.
    instance: String,
    capacity: usize,
    ring: Mutex<Ring>,
}

/// The ring buffer. Clones share it.
#[derive(Clone)]
pub struct LogBuffer(Arc<Inner>);

/// What a read wants.
#[derive(Debug, Default)]
struct Wanted {
    /// The least severe level.
    level: Option<Level>,
    target: Option<String>,
    /// Lowercase.
    text: Option<String>,
    limit: usize,
}

struct Read {
    lines: Vec<Line>,
    next: u64,
    reset: bool,
}

fn cut(text: &str) -> String {
    if text.chars().count() <= MAX_TEXT {
        text.to_owned()
    } else {
        text.chars().take(MAX_TEXT).collect()
    }
}

impl LogBuffer {
    /// A buffer of `capacity` lines for the process named `hostname`.
    pub fn new(hostname: &str, capacity: usize) -> Self {
        let instance = uuid::Uuid::now_v7().simple().to_string();
        Self(Arc::new(Inner {
            // The tail of a UUIDv7 is its random part.
            node: format!("{hostname}/{}", &instance[24..]),
            instance,
            capacity: capacity.max(1),
            ring: Mutex::new(Ring {
                last: 0,
                lines: VecDeque::new(),
            }),
        }))
    }

    /// The `tracing` layer that fills this buffer. It sees what the
    /// subscriber's filter lets through.
    pub fn layer(&self) -> LogLayer {
        LogLayer(self.clone())
    }

    fn push(&self, mut line: Line) {
        // A poisoned lock means a panic while holding it; the log page is
        // not worth propagating that.
        let Ok(mut ring) = self.0.ring.lock() else {
            return;
        };
        ring.last += 1;
        line.seq = ring.last;
        if ring.lines.len() == self.0.capacity {
            ring.lines.pop_front();
        }
        ring.lines.push_back(line);
    }

    fn cursor(&self, seq: u64) -> String {
        URL_SAFE_NO_PAD.encode(format!("{}:{seq}", self.0.instance))
    }

    /// The position a cursor names, if it is one of this process's.
    fn position(&self, cursor: &str) -> Option<u64> {
        let bytes = URL_SAFE_NO_PAD.decode(cursor).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let (instance, seq) = text.split_once(':')?;
        (instance == self.0.instance).then(|| seq.parse().ok())?
    }

    fn read(&self, since: Option<&str>, wanted: &Wanted) -> Read {
        let Ok(ring) = self.0.ring.lock() else {
            return Read {
                lines: Vec::new(),
                next: 0,
                reset: false,
            };
        };
        let matches = |line: &&Line| {
            wanted.level.is_none_or(|level| line.level <= level)
                && wanted.target.as_deref().is_none_or(|target| {
                    line.target
                        .strip_prefix(target)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
                })
                && wanted.text.as_deref().is_none_or(|text| {
                    line.message.to_lowercase().contains(text)
                        || line
                            .fields
                            .iter()
                            .any(|(_, value)| value.to_lowercase().contains(text))
                })
        };
        let oldest = ring.lines.front().map_or(ring.last + 1, |line| line.seq);
        // A position is good while nothing after it has been overwritten.
        let position = since.map(|cursor| {
            self.position(cursor)
                .filter(|&seq| seq <= ring.last && seq + 1 >= oldest)
        });
        match position {
            Some(Some(after)) => {
                let lines: Vec<Line> = ring
                    .lines
                    .iter()
                    .filter(|line| line.seq > after)
                    .filter(matches)
                    .take(wanted.limit)
                    .cloned()
                    .collect();
                // Cut short: go on from the last line given. Otherwise
                // everything up to the newest line has been looked at.
                let next = if lines.len() == wanted.limit {
                    lines.last().map_or(ring.last, |line| line.seq)
                } else {
                    ring.last
                };
                Read {
                    lines,
                    next,
                    reset: false,
                }
            }
            start => {
                let mut lines: Vec<Line> = ring
                    .lines
                    .iter()
                    .rev()
                    .filter(matches)
                    .take(wanted.limit)
                    .cloned()
                    .collect();
                lines.reverse();
                Read {
                    lines,
                    next: ring.last,
                    reset: start.is_some(),
                }
            }
        }
    }
}

/// Feeds a [`LogBuffer`]; see [`LogBuffer::layer`].
pub struct LogLayer(LogBuffer);

#[derive(Default)]
struct Fields {
    message: String,
    fields: Vec<(String, String)>,
}

impl Fields {
    fn add(&mut self, field: &Field, value: String) {
        let name = field.name();
        if name == "message" {
            self.message = cut(&value);
        } else if SECRET_NAMES
            .iter()
            .any(|secret| name.to_ascii_lowercase().contains(secret))
        {
            self.fields.push((name.to_owned(), REDACTED.to_owned()));
        } else {
            self.fields.push((name.to_owned(), cut(&value)));
        }
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.add(field, format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.add(field, value.to_owned());
    }
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let meta = event.metadata();
        self.0.push(Line {
            seq: 0,
            time: OffsetDateTime::now_utc(),
            level: *meta.level(),
            target: meta.target().to_owned(),
            message: fields.message,
            fields: fields.fields,
        });
    }
}

/// The query of the log endpoint.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LogParams {
    /// `nextCursor` of the previous answer, to get what came after it.
    pub since: Option<String>,
    /// The least severe level wanted.
    #[param(value_type = Option<String>, example = "warn")]
    pub level: Option<String>,
    /// A target or the prefix of one, such as `rp_smtp`.
    pub target: Option<String>,
    /// Case-insensitive substring of the message or a field value.
    pub q: Option<String>,
    /// Most lines to return, 1 to 1000 (larger values count as 1000).
    /// Default 200.
    #[param(value_type = Option<u32>, minimum = 1, maximum = 1000)]
    pub limit: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[schema(example = json!({
    "seq": 4711, "time": "2026-11-27T10:00:00.123Z", "level": "info", "target": "rp_smtp",
    "message": "message accepted", "fields": { "peer": "192.0.2.7:50000", "size": "2048" }
}))]
pub struct LogLine {
    /// Counts the lines this process logged; grows by one per line.
    pub seq: u64,
    pub time: String,
    #[schema(examples("error", "warn", "info", "debug", "trace"))]
    pub level: &'static str,
    /// The module that logged the line.
    pub target: String,
    pub message: String,
    /// The line's structured fields; every value is a string.
    #[schema(value_type = Object)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// Recent log lines of the node that answered. Kept in memory only.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Logs {
    /// The process that answered: its hostname and a short instance id.
    pub node: String,
    /// How many lines the buffer holds.
    pub capacity: usize,
    /// `since` was not a position in this node's buffer; the answer starts
    /// over with the newest lines.
    pub reset: bool,
    /// Pass as `since` to follow the log.
    pub next_cursor: String,
    /// Oldest first.
    pub items: Vec<LogLine>,
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::ERROR => "error",
        Level::WARN => "warn",
        Level::INFO => "info",
        Level::DEBUG => "debug",
        Level::TRACE => "trace",
    }
}

fn wanted(params: &LogParams) -> Result<Wanted, ApiError> {
    let mut errors = Vec::new();
    let text = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    let level = match text(&params.level)
        .map(|l| l.to_ascii_lowercase())
        .as_deref()
    {
        None => None,
        Some("error") => Some(Level::ERROR),
        Some("warn") => Some(Level::WARN),
        Some("info") => Some(Level::INFO),
        Some("debug") => Some(Level::DEBUG),
        Some("trace") => Some(Level::TRACE),
        Some(_) => {
            errors.push(FieldError::new("level", "value.invalid"));
            None
        }
    };
    let limit = match text(&params.limit) {
        None => DEFAULT_LIMIT,
        Some(raw) => match raw.parse::<usize>() {
            Ok(0) | Err(_) => {
                errors.push(FieldError::new("limit", "value.invalid"));
                DEFAULT_LIMIT
            }
            Ok(n) => n.min(MAX_LIMIT),
        },
    };
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    Ok(Wanted {
        level,
        target: text(&params.target),
        text: text(&params.q).map(|q| q.to_lowercase()),
        limit,
    })
}

/// Recent log lines of the node that answers (server_admin). Per node and
/// not durable: see docs/admin-api.md.
#[utoipa::path(
    get, path = "/api/admin/logs", tag = "logs",
    params(LogParams),
    responses(
        (status = 200, body = Logs),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`: not a server_admin", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid`: bad `level` or `limit`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn logs(
    State(admin): State<Admin>,
    authz: Authz,
    Params(params): Params<LogParams>,
) -> Result<Json<Logs>, ApiError> {
    authz.require_server_admin()?;
    let wanted = wanted(&params)?;
    let buffer = &admin.logs;
    let since = params.since.as_deref().filter(|s| !s.is_empty());
    let read = buffer.read(since, &wanted);
    let items = read
        .lines
        .into_iter()
        .map(|line| LogLine {
            seq: line.seq,
            time: line
                .time
                .replace_nanosecond(line.time.millisecond() as u32 * 1_000_000)
                .ok()
                .and_then(|t| t.format(&Rfc3339).ok())
                .unwrap_or_default(),
            level: level_name(line.level),
            target: line.target,
            message: line.message,
            fields: line
                .fields
                .into_iter()
                .map(|(name, value)| (name, serde_json::Value::String(value)))
                .collect(),
        })
        .collect();
    Ok(Json(Logs {
        node: buffer.0.node.clone(),
        capacity: buffer.0.capacity,
        reset: read.reset,
        next_cursor: buffer.cursor(read.next),
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    fn logged(buffer: &LogBuffer, work: impl FnOnce()) {
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        tracing::subscriber::with_default(subscriber, work);
    }

    fn all(limit: usize) -> Wanted {
        Wanted {
            limit,
            ..Wanted::default()
        }
    }

    fn messages(read: &Read) -> Vec<&str> {
        read.lines.iter().map(|l| l.message.as_str()).collect()
    }

    #[test]
    fn lines_keep_their_fields_and_hide_secrets() {
        let buffer = LogBuffer::new("mail.example.org", 10);
        logged(&buffer, || {
            let peer = "192.0.2.7:50000";
            tracing::info!(%peer, size = 2048, junk = false, "message accepted");
            tracing::warn!(password = "hunter2", session_token = %"abc", user = "ana", "odd");
        });
        let read = buffer.read(None, &all(10));
        assert_eq!(messages(&read), ["message accepted", "odd"]);
        let first = &read.lines[0];
        assert_eq!((first.seq, first.level), (1, Level::INFO));
        assert!(first.target.starts_with("rp_admin_api"));
        let pair = |n: &str, v: &str| (n.to_owned(), v.to_owned());
        assert_eq!(
            first.fields,
            [
                pair("peer", "192.0.2.7:50000"),
                pair("size", "2048"),
                pair("junk", "false")
            ]
        );
        assert_eq!(
            read.lines[1].fields,
            [
                pair("password", REDACTED),
                pair("session_token", REDACTED),
                pair("user", "ana")
            ]
        );
        assert!(buffer.0.node.starts_with("mail.example.org/"));
    }

    #[test]
    fn a_cursor_follows_the_log_and_notices_gaps() {
        let buffer = LogBuffer::new("node", 3);
        let read = buffer.read(None, &all(10));
        assert!(read.lines.is_empty() && !read.reset);
        let start = buffer.cursor(read.next);

        logged(&buffer, || {
            tracing::info!("one");
            tracing::info!("two");
        });
        let read = buffer.read(Some(&start), &all(10));
        assert_eq!((messages(&read), read.reset), (vec!["one", "two"], false));
        let cursor = buffer.cursor(read.next);
        // Nothing new: an empty answer and the same position.
        let read = buffer.read(Some(&cursor), &all(10));
        assert!(read.lines.is_empty() && !read.reset);
        assert_eq!(buffer.cursor(read.next), cursor);

        // A limit cuts the answer short; the cursor goes on from there.
        logged(&buffer, || {
            tracing::info!("three");
            tracing::info!("four");
        });
        let read = buffer.read(Some(&cursor), &all(1));
        assert_eq!(messages(&read), ["three"]);
        let read = buffer.read(Some(&buffer.cursor(read.next)), &all(1));
        assert_eq!(messages(&read), ["four"]);

        // The buffer holds three lines, so "one" is gone: the first cursor
        // has a gap after it and the answer starts over.
        let read = buffer.read(Some(&start), &all(10));
        assert_eq!(
            (messages(&read), read.reset),
            (vec!["two", "three", "four"], true)
        );
        // Without a cursor, the newest lines, oldest first, and no reset.
        let read = buffer.read(None, &all(2));
        assert_eq!(
            (messages(&read), read.reset),
            (vec!["three", "four"], false)
        );

        // Another process's cursor, a cursor from the future and garbage
        // all start over.
        let other = LogBuffer::new("node", 3);
        for cursor in [
            other.cursor(1),
            buffer.cursor(99),
            "!!".into(),
            String::new(),
        ] {
            let read = buffer.read(Some(&cursor), &all(10));
            assert!(read.reset, "{cursor}");
            assert_eq!(read.lines.len(), 3);
        }
    }

    #[test]
    fn filters_by_level_target_and_text() {
        let buffer = LogBuffer::new("node", 10);
        logged(&buffer, || {
            tracing::error!(target: "rp_smtp", "broken");
            tracing::warn!(target: "rp_smtp::session", peer = "192.0.2.7", "slow");
            tracing::info!(target: "rp_smtpx", "fine");
            tracing::debug!(target: "rp_queue", "detail");
        });
        let read = |wanted: Wanted| {
            let read = buffer.read(None, &wanted);
            read.lines
                .iter()
                .map(|l| l.message.clone())
                .collect::<Vec<_>>()
        };
        let level = |level| Wanted {
            level: Some(level),
            ..all(10)
        };
        assert_eq!(read(level(Level::WARN)), ["broken", "slow"]);
        assert_eq!(read(level(Level::ERROR)), ["broken"]);
        assert_eq!(read(level(Level::TRACE)).len(), 4);
        let target = Wanted {
            target: Some("rp_smtp".into()),
            ..all(10)
        };
        assert_eq!(read(target), ["broken", "slow"], "a prefix ends at ::");
        let text = |text: &str| Wanted {
            text: Some(text.into()),
            ..all(10)
        };
        assert_eq!(read(text("192.0.2")), ["slow"]);
        assert_eq!(read(text("fine")), ["fine"]);
        // A cursor skips lines that do not match without losing its place.
        let start = buffer.cursor(0);
        let got = buffer.read(Some(&start), &level(Level::ERROR));
        assert_eq!((messages(&got), got.next), (vec!["broken"], 4));
    }

    #[test]
    fn parameters_are_checked() {
        let ok = wanted(&LogParams {
            level: Some(" WARN ".into()),
            limit: Some("5000".into()),
            q: Some("  Peer ".into()),
            ..LogParams::default()
        })
        .unwrap();
        assert_eq!(ok.level, Some(Level::WARN));
        assert_eq!((ok.limit, ok.text.as_deref()), (1000, Some("peer")));
        assert_eq!(wanted(&LogParams::default()).unwrap().limit, 200);
        let error = wanted(&LogParams {
            level: Some("loud".into()),
            limit: Some("0".into()),
            ..LogParams::default()
        })
        .unwrap_err();
        assert_eq!(
            error.problem().errors.clone().unwrap(),
            [
                FieldError::new("level", "value.invalid"),
                FieldError::new("limit", "value.invalid")
            ]
        );
    }
}
