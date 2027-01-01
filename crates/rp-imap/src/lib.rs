//! IMAP server. The session loop is ours; parsing and encoding live in
//! `rp-imap-wire`, and all data access goes through `rp-mail`.

mod condstore;
mod fetch;
mod logging;
mod organize;
mod quota;
mod search;

use anyhow::Context;
use base64::Engine;
use rp_bus::Subscription;
use rp_core::flags;
use rp_imap_wire::decode::{Decoder, Event};
use rp_imap_wire::{
    Bound, Command, Flags, NumSet, QResync, SeqSet, StatusItem, StoreKind, Tagged, encode,
};
use rp_mail::{
    Account, CountsWanted, FlagOp, FlagUpdate, Mail, MailError, Mailbox, MailboxCounts, MessageRow,
    Refusal,
};
use rp_net::Stream;
use rp_net::access::{Access, Listener};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;

const DELIMITER: char = rp_mail::DELIMITER;
const MAX_AUTH_FAILURES: u32 = 3;
const SYSTEM_FLAGS: &str = "\\Answered \\Flagged \\Deleted \\Seen \\Draft";

#[derive(Clone)]
pub struct Config {
    /// The largest message APPEND takes, announced as APPENDLIMIT (RFC
    /// 7889). A command may be `rp_imap_wire::decode::COMMAND_ROOM`
    /// octets longer, for its other arguments.
    pub max_message_size: u32,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    /// How long a connection may take over each step before it has logged
    /// in: the TLS handshake, and each wait for a command.
    pub login_timeout: Duration,
    /// Failed logins, counted across connections and protocols, and the
    /// share of `max_connections` one client network may hold.
    pub access: Access,
    /// How often an idling session looks for changes even without a
    /// notice from the bus, in case one was lost.
    pub idle_poll: Duration,
    /// How often an idling session sends an untagged OK, counted from the
    /// start of the IDLE or the last one, so NAT and mobile networks that
    /// forget quiet connections keep this one open and a change still
    /// reaches the client.
    pub idle_keepalive: Duration,
    pub tls: Option<TlsAcceptor>,
    /// Allows passwords on unencrypted connections. Only for tests on
    /// loopback: this exposes credentials on any real network.
    pub allow_plaintext_auth: bool,
    /// Announces IMAP4rev2 (RFC 9051) and lets `ENABLE IMAP4rev2` turn it
    /// on. On by default; turning it off leaves every client on IMAP4rev1,
    /// with the extensions IMAP4rev2 folds in still announced by name.
    pub imap4rev2: bool,
}

impl Config {
    pub fn new() -> Self {
        Self {
            max_message_size: 25 * 1024 * 1024,
            max_connections: 2048,
            idle_timeout: Duration::from_secs(30 * 60),
            login_timeout: Duration::from_secs(60),
            access: Access::default(),
            idle_poll: Duration::from_secs(30),
            idle_keepalive: Duration::from_secs(2 * 60),
            tls: None,
            allow_plaintext_auth: false,
            imap4rev2: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

/// Accepts connections until the listener fails. With `implicit_tls`, each
/// connection does its handshake before the greeting.
pub async fn serve(
    listener: TcpListener,
    mail: Mail,
    config: Config,
    implicit_tls: bool,
) -> anyhow::Result<()> {
    let slots = config.access.slots(Listener::Imap, config.max_connections);
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting IMAP")?;
        let slot = match slots.admit(peer.ip()) {
            Ok(slot) => slot,
            Err(full) => {
                tracing::debug!(%peer, ?full, "imap connection refused: no slot");
                // Said only where it can be read: before TLS there is no
                // way to, and the write must not hold up the accept loop.
                if !implicit_tls {
                    let _ = tcp.try_write(b"* BYE too many connections\r\n");
                }
                continue;
            }
        };
        let (mail, config) = (mail.clone(), config.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let mut stream = Stream::Plain(tcp);
            if implicit_tls {
                let Some(acceptor) = config.tls.clone() else {
                    return;
                };
                stream = match timeout(config.login_timeout, stream.upgrade(&acceptor)).await {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        tracing::debug!(%peer, %error, "imap tls handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "imap tls handshake timed out");
                        return;
                    }
                };
            }
            let mut session = Session::new(stream, peer, mail, config);
            if let Err(error) = session.run().await {
                // A connection that breaks is routine; one the server ends
                // because it could not read or store mail is not.
                if error.is::<MailError>() {
                    tracing::error!(%peer, %error, "imap session ended by a server failure");
                } else {
                    tracing::debug!(%peer, %error, "imap session ended with error");
                }
            }
        });
    }
}

pub(crate) struct Selected {
    pub mailbox: Mailbox,
    pub read_only: bool,
    /// Messages in sequence order. This is the session's view: it changes
    /// only at points where the protocol allows telling the client.
    pub rows: Vec<MessageRow>,
    /// Keywords the client was told about in a FLAGS response. A client
    /// may expect to hear of a keyword there before it shows on a message.
    pub keywords: BTreeSet<String>,
    /// UIDs of the messages that are `\\Recent` in this session: the ones
    /// it was the first to be shown (RFC 3501 2.3.2). A read-only session
    /// shows them without claiming them, so they stay recent for the next.
    pub recent: BTreeSet<u32>,
    /// The search result variable `$` (RFC 9051 6.4.4.1, from SEARCHRES,
    /// RFC 5182): the UIDs the last `SEARCH RETURN (SAVE)` kept, ascending.
    /// It lives and dies with the selection, so SELECT, EXAMINE, UNSELECT
    /// and CLOSE leave it empty. UIDs are never reused, so one that left the
    /// mailbox stands for nothing: `$` names the messages of the view whose
    /// UID it holds, and a message drops out of it once its EXPUNGE has been
    /// reported.
    pub saved: Vec<u32>,
}

/// The FLAGS list: system flags plus the keywords in use.
fn flags_list(keywords: &BTreeSet<String>) -> String {
    let mut list = SYSTEM_FLAGS.to_owned();
    for keyword in keywords {
        list.push(' ');
        list.push_str(keyword);
    }
    format!("({list})")
}

fn keywords_of(rows: &[MessageRow]) -> BTreeSet<String> {
    rows.iter().flat_map(|row| row.keywords.clone()).collect()
}

impl Selected {
    /// A FLAGS response if `rows` use keywords the client has not heard of.
    fn announce(&mut self, rows: &[MessageRow]) -> Option<String> {
        let fresh = keywords_of(rows);
        if fresh.is_subset(&self.keywords) {
            return None;
        }
        self.keywords.extend(fresh);
        Some(format!("* FLAGS {}", flags_list(&self.keywords)))
    }

    pub fn largest_uid(&self) -> u32 {
        self.rows.last().map_or(0, |row| row.uid)
    }

    /// `$` as the numbers a command takes: UIDs for a UID command,
    /// sequence numbers in the view otherwise (RFC 9051 6.4.4.1). Only
    /// messages in the view are named, so an empty `$`, or one whose
    /// messages are all gone, is an empty set: a valid set that matches
    /// nothing.
    fn saved_set(&self, by_uid: bool) -> NumSet {
        let numbers: Vec<u32> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| self.saved.binary_search(&row.uid).is_ok())
            .map(|(i, row)| if by_uid { row.uid } else { i as u32 + 1 })
            .collect();
        let mut ranges: Vec<(Bound, Bound)> = Vec::new();
        for number in numbers {
            match ranges.last_mut() {
                Some((_, Bound::Value(end))) if end.checked_add(1) == Some(number) => {
                    *end = number;
                }
                _ => ranges.push((Bound::Value(number), Bound::Value(number))),
            }
        }
        NumSet(ranges)
    }

    pub fn matching(&self, set: &NumSet, by_uid: bool) -> Vec<usize> {
        let largest = if by_uid {
            self.largest_uid()
        } else {
            self.rows.len() as u32
        };
        let values = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, row)| if by_uid { row.uid } else { i as u32 + 1 });
        ascending_matches(values, set, largest)
    }
}

/// The positions of the `values` that `set` contains, `*` being `largest`.
/// `values` ascend, as sequence numbers and the UIDs of a view do, so the
/// ranges are sorted once and walked beside them: the cost is the sort plus
/// one pass, not values times ranges, which a scattered set (such as `$`
/// after `SEARCH RETURN (SAVE) UNSEEN`, one range per message) would make
/// quadratic.
fn ascending_matches(values: impl Iterator<Item = u32>, set: &NumSet, largest: u32) -> Vec<usize> {
    let resolve = |bound| match bound {
        Bound::Value(v) => v,
        Bound::Star => largest,
    };
    let mut ranges: Vec<(u32, u32)> = set
        .0
        .iter()
        .map(|&(a, b)| {
            let (a, b) = (resolve(a), resolve(b));
            (a.min(b), a.max(b))
        })
        .collect();
    ranges.sort_unstable();
    let mut out = Vec::new();
    let mut next = 0;
    let mut previous = None;
    for (i, value) in values.enumerate() {
        debug_assert!(previous < Some(value), "values must ascend");
        previous = Some(value);
        // Ranges that end before this value end before every later one.
        while ranges.get(next).is_some_and(|&(_, end)| end < value) {
            next += 1;
        }
        // Every range left starts at or after this one.
        let Some(&(start, _)) = ranges.get(next) else {
            break;
        };
        if start <= value {
            out.push(i);
        }
    }
    out
}

pub(crate) fn row_flags(row: &MessageRow) -> Flags {
    Flags {
        sys: row.sys_flags,
        deleted: row.deleted,
        keywords: row.keywords.clone(),
    }
}

/// The text of a NO for a change the mail model refused (RFC 5530 codes,
/// and HASCHILDREN from RFC 9051 7.1).
pub(crate) fn refusal_text(why: Refusal) -> &'static str {
    match why {
        Refusal::NameTaken => "NO [ALREADYEXISTS] mailbox already exists",
        Refusal::InvalidName => "NO [CANNOT] invalid mailbox name",
        Refusal::RoleMailbox => "NO [CANNOT] special-use mailboxes cannot be renamed or deleted",
        // Only DELETE meets this, and deleting the children first lets it
        // succeed: the store checks for a role first, so a role mailbox
        // with children still gets CANNOT.
        Refusal::HasChild => "NO [HASCHILDREN] mailbox has children",
        Refusal::HasEmail => "NO [CANNOT] mailbox is not empty",
        Refusal::ParentCycle => "NO [CANNOT] a mailbox cannot move under itself",
        Refusal::NoMailbox | Refusal::NoMailboxes => "NO [NONEXISTENT] no such mailbox",
        Refusal::TooManyKeywords => "NO [LIMIT] too many keywords on one message",
        // RFC 9208 4.3.1; docs/quota.md 4.
        Refusal::OverQuota => "NO [OVERQUOTA] mailbox full",
        Refusal::NotesMailbox => {
            "NO [CANNOT] only an assistant's notes go in the notes folder, and no folder under it"
        }
    }
}

/// `refusal_text` for APPEND, COPY and MOVE. Their target is looked up by
/// name before the change, so a target that another session deletes in
/// between is only found missing by the change itself. It is still a
/// target that does not exist, which RFC 9051 (6.3.12, 6.4.7, 6.4.8)
/// answers with TRYCREATE, not NONEXISTENT.
pub(crate) fn target_refusal_text(why: Refusal) -> &'static str {
    match why {
        Refusal::NoMailbox => "NO [TRYCREATE] no such mailbox",
        other => refusal_text(other),
    }
}

/// The NO for a STORE or APPEND keyword that `rp_mail::keyword` refuses.
/// The parser lets only atoms through as keywords, so the only reason left
/// is the length: an implementation limit (RFC 5530 LIMIT), not the
/// protocol error that BAD reports (RFC 9051 7.1.3).
const KEYWORD_TOO_LONG: &str = "NO [LIMIT] keyword too long";

/// A name the client sent, for a log line: at most 128 characters,
/// escaped so that it cannot forge another line.
fn loggable(text: &str) -> String {
    text.chars()
        .take(128)
        .flat_map(char::escape_debug)
        .collect()
}

/// An IDLE in progress: the tag to complete and the account's notices.
struct Idling {
    tag: String,
    events: Subscription,
    /// When the session started idling or last sent a keepalive.
    spoke: Instant,
    /// When the session started idling or last looked for changes.
    looked: Instant,
}

enum Wake {
    Input(std::io::Result<usize>),
    Notice(bool),
    /// The poll interval passed: look for changes.
    Tick,
    /// The keepalive interval passed: speak up, without reading the mailbox.
    Ping,
}

struct Session {
    stream: Option<Stream>,
    peer: SocketAddr,
    mail: Mail,
    config: Config,
    decoder: Decoder,
    account: Option<Account>,
    selected: Option<Selected>,
    pending_auth: Option<String>,
    auth_failures: u32,
    idle: Option<Idling>,
    /// CONDSTORE is on for this session (see `condstore`).
    condstore: bool,
    /// QRESYNC is on; it implies `condstore`.
    qresync: bool,
    /// The client sent `ENABLE IMAP4rev2` (RFC 9051 Appendix A): until it
    /// does, answers follow IMAP4rev1, as RFC 9051 7.2.2 asks of a server
    /// that announces both.
    rev2: bool,
}

enum Flow {
    Continue,
    Close,
}

impl Session {
    fn new(stream: Stream, peer: SocketAddr, mail: Mail, config: Config) -> Self {
        let decoder = Decoder::new(config.max_message_size);
        Self {
            stream: Some(stream),
            peer,
            mail,
            config,
            decoder,
            account: None,
            selected: None,
            pending_auth: None,
            auth_failures: 0,
            idle: None,
            condstore: false,
            qresync: false,
            rev2: false,
        }
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.log_sent(bytes);
        let limit = self.write_limit();
        rp_net::within(limit, self.stream()?.write_all(bytes)).await?;
        Ok(())
    }

    async fn line(&mut self, text: &str) -> anyhow::Result<()> {
        // One write per line: after "OK Begin TLS" the client starts TLS at
        // once and must not receive the CRLF as a separate segment.
        let mut line = Vec::with_capacity(text.len() + 2);
        line.extend_from_slice(text.as_bytes());
        line.extend_from_slice(b"\r\n");
        self.log_sent(&line);
        let limit = self.write_limit();
        rp_net::within(limit, self.stream()?.write_all(&line)).await?;
        Ok(())
    }

    /// Logs a tagged status at DEBUG; other output is not looked at.
    fn log_sent(&self, bytes: &[u8]) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        if let Some(status) = logging::status(bytes) {
            tracing::debug!(
                peer = %self.peer,
                tag = %status.tag,
                status = %status.status,
                code = %logging::truncate(status.code.to_owned()),
                text = %logging::truncate(status.text.to_owned()),
                "imap response"
            );
        }
    }

    async fn flush(&mut self) -> anyhow::Result<()> {
        let limit = self.write_limit();
        rp_net::within(limit, self.stream()?.flush()).await?;
        Ok(())
    }

    /// Before login a client gets no more time to read an answer than to
    /// send a command: it holds a slot that anyone can take.
    fn write_limit(&self) -> Option<Duration> {
        self.account.is_none().then_some(self.config.login_timeout)
    }

    fn can_authenticate(&mut self) -> anyhow::Result<bool> {
        let is_tls = self.stream()?.is_tls();
        Ok(is_tls || self.config.allow_plaintext_auth)
    }

    /// The same before and after ENABLE (RFC 9051 6.3.1): only the
    /// configuration, the connection's TLS and logging in change it.
    fn capabilities(&mut self) -> anyhow::Result<String> {
        let append_limit = format!("APPENDLIMIT={}", self.config.max_message_size);
        let mut list = vec!["IMAP4rev1"];
        if self.config.imap4rev2 {
            list.push("IMAP4rev2");
        }
        list.extend([
            append_limit.as_str(),
            "CHILDREN",
            "CONDSTORE",
            "ENABLE",
            "ESEARCH",
            "ID",
            "IDLE",
            "LIST-EXTENDED",
            "LIST-STATUS",
            // Not LITERAL+: RFC 7888 5 forbids announcing both, and
            // IMAP4rev2 has LITERAL- (RFC 9051 Appendix E).
            "LITERAL-",
            "MOVE",
            "NAMESPACE",
            "QRESYNC",
            // RFC 9208: one resource, STORAGE, and no QUOTASET (limits are
            // an administrator's; docs/quota.md 4).
            "QUOTA",
            "QUOTA=RES-STORAGE",
            "SEARCHRES",
            "SPECIAL-USE",
            "STATUS=SIZE",
            "UIDPLUS",
            "UNSELECT",
        ]);
        // STARTTLS is valid only before authentication (RFC 9051 6.2,
        // RFC 3501 6.2), so it is not offered once logged in.
        if self.config.tls.is_some() && !self.stream()?.is_tls() && self.account.is_none() {
            list.push("STARTTLS");
        }
        if self.can_authenticate()? {
            list.extend(["AUTH=PLAIN", "SASL-IR"]);
        } else {
            list.push("LOGINDISABLED");
        }
        Ok(list.join(" "))
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let greeting = format!("* OK [CAPABILITY {}] RustPost ready", self.capabilities()?);
        self.line(&greeting).await?;
        self.flush().await?;

        let idle = self.config.idle_timeout;
        let mut chunk = vec![0; 64 * 1024];
        let mut last_input = Instant::now();
        let mut last_event = last_input;
        loop {
            while let Some(event) = self.decoder.next_event() {
                // Asking for a literal or for the SASL response ends no
                // command: its time goes on.
                let ends = !matches!(event, Event::SendContinuation);
                let flow = self.handle_event(event).await?;
                self.flush().await?;
                if ends && self.pending_auth.is_none() {
                    last_event = Instant::now();
                }
                if matches!(flow, Flow::Close) {
                    let limit = Some(self.config.login_timeout);
                    let _ = rp_net::within(limit, self.stream()?.shutdown()).await;
                    return Ok(());
                }
            }
            let n = if self.idle.is_some() {
                match self.wait_while_idle(&mut chunk).await? {
                    Wake::Input(read) => read?,
                    Wake::Notice(alive) => {
                        if !alive && let Some(account) = &self.account {
                            // The bus went away; watch a fresh channel.
                            let events = self.mail.subscribe(account.id);
                            if let Some(idling) = self.idle.as_mut() {
                                idling.events = events;
                            }
                        }
                        self.sync().await?;
                        self.mark_looked();
                        self.flush().await?;
                        continue;
                    }
                    Wake::Tick | Wake::Ping if last_input.elapsed() >= idle => {
                        self.line("* BYE idle timeout").await?;
                        self.flush().await?;
                        return Ok(());
                    }
                    Wake::Tick => {
                        self.sync().await?;
                        self.mark_looked();
                        self.flush().await?;
                        continue;
                    }
                    Wake::Ping => {
                        self.keep_alive().await?;
                        self.flush().await?;
                        continue;
                    }
                }
            } else {
                // Until it logs in, a connection gets less patience: it
                // holds a slot that anyone can take. The time is for the
                // whole command, however many reads it comes in.
                let until = if self.account.is_some() {
                    Instant::now() + idle
                } else {
                    last_event + self.config.login_timeout
                };
                let read = timeout_at(until, self.stream()?.read(&mut chunk)).await;
                match read {
                    Ok(result) => result?,
                    Err(_) => {
                        self.line("* BYE idle timeout").await?;
                        self.flush().await?;
                        return Ok(());
                    }
                }
            };
            if n == 0 {
                return Ok(());
            }
            last_input = Instant::now();
            self.decoder.push(&chunk[..n]);
        }
    }

    /// Waits for client input, a notice that the account changed, the
    /// poll interval or the keepalive, whichever comes first. Each timer
    /// counts from its own last run, so neither delays the other, and a
    /// keepalive never reads the mailbox.
    async fn wait_while_idle(&mut self, chunk: &mut [u8]) -> anyhow::Result<Wake> {
        let stream = self.stream.as_mut().context("connection is gone")?;
        let idling = self.idle.as_mut().context("not idling")?;
        let poll = self
            .config
            .idle_poll
            .saturating_sub(idling.looked.elapsed());
        let ping = self
            .config
            .idle_keepalive
            .saturating_sub(idling.spoke.elapsed());
        Ok(tokio::select! {
            read = stream.read(chunk) => Wake::Input(read),
            alive = idling.events.changed() => Wake::Notice(alive),
            _ = tokio::time::sleep(poll) => Wake::Tick,
            _ = tokio::time::sleep(ping) => Wake::Ping,
        })
    }

    fn mark_looked(&mut self) {
        if let Some(idling) = self.idle.as_mut() {
            idling.looked = Instant::now();
        }
    }

    /// Sends an untagged OK when the keepalive interval has passed since
    /// the IDLE started or the last one (RFC 2177 lets the server send
    /// untagged responses at any time), so the network along the way
    /// keeps treating the connection as in use.
    async fn keep_alive(&mut self) -> anyhow::Result<()> {
        let keepalive = self.config.idle_keepalive;
        let due = self
            .idle
            .as_ref()
            .is_some_and(|idling| idling.spoke.elapsed() >= keepalive);
        if due {
            self.line("* OK Still here").await?;
            if let Some(idling) = self.idle.as_mut() {
                idling.spoke = Instant::now();
            }
        }
        Ok(())
    }

    /// IDLE (RFC 2177): from here until DONE, changes to the account are
    /// pushed to the client as they happen.
    async fn idle(&mut self, tag: String) -> anyhow::Result<()> {
        let account = self.account()?;
        // Watch before looking, so a change between the two still wakes us.
        let events = self.mail.subscribe(account.id);
        self.line("+ idling").await?;
        self.sync().await?;
        self.idle = Some(Idling {
            tag,
            events,
            spoke: Instant::now(),
            looked: Instant::now(),
        });
        self.decoder.expect_idle_done();
        Ok(())
    }

    async fn handle_event(&mut self, event: Event) -> anyhow::Result<Flow> {
        match event {
            Event::Command(Tagged { tag, command }) => {
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let (name, args) = logging::summary(&command);
                    tracing::debug!(peer = %self.peer, %tag, command = name, %args, "imap command");
                }
                return self.handle(tag, command).await;
            }
            Event::SendContinuation => self.line("+ OK").await?,
            Event::AuthData(data) => {
                if let Some(tag) = self.pending_auth.take() {
                    return self.finish_plain(tag, &data).await;
                }
            }
            Event::AuthCancelled => {
                if let Some(tag) = self.pending_auth.take() {
                    self.line(&format!("{tag} BAD authentication cancelled"))
                        .await?;
                }
            }
            Event::IdleDone => {
                tracing::debug!(peer = %self.peer, command = "DONE", "imap command");
                if let Some(idling) = self.idle.take() {
                    self.ok(&idling.tag, "IDLE").await?;
                }
            }
            Event::IdleInvalid => {
                if let Some(idling) = self.idle.take() {
                    self.line(&format!("{} BAD expected DONE", idling.tag))
                        .await?;
                }
            }
            Event::Bad { tag } => {
                tracing::debug!(peer = %self.peer, %tag, command = "<invalid>", "imap command");
                self.line(&format!("{tag} BAD invalid command")).await?;
            }
            Event::AppendTooBig { tag } => {
                tracing::debug!(peer = %self.peer, %tag, command = "<append too big>", "imap command");
                // RFC 7889 4: a message over APPENDLIMIT gets TOOBIG.
                self.line(&format!("{tag} NO [TOOBIG] message too large"))
                    .await?;
            }
            Event::NonSyncTooBig { tag } => {
                let tag = tag.as_deref().unwrap_or("*");
                tracing::debug!(peer = %self.peer, %tag, command = "<literal too big>", "imap command");
                // RFC 7888 5 asks for BAD with TOOBIG for an APPEND; any
                // other command gets the same.
                let max = rp_imap_wire::decode::MAX_NONSYNC_LITERAL;
                self.line(&format!(
                    "{tag} BAD [TOOBIG] non-synchronizing literal over {max} octets"
                ))
                .await?;
            }
            Event::Malformed => {
                tracing::debug!(peer = %self.peer, command = "<malformed>", "imap command");
                self.line("* BAD invalid command").await?;
            }
            Event::TooLarge => {
                tracing::debug!(peer = %self.peer, command = "<too large>", "imap command");
                // TOOBIG is for what passes the server's size limit (RFC
                // 4469 4.2), and RFC 7888 5 asks for it on a BYE that
                // refuses a literal.
                self.line("* BYE [TOOBIG] message too large").await?;
                return Ok(Flow::Close);
            }
        }
        Ok(Flow::Continue)
    }

    async fn handle(&mut self, tag: String, command: Command) -> anyhow::Result<Flow> {
        match (&self.account, &command) {
            (
                None,
                Command::Select { .. }
                | Command::List { .. }
                | Command::Status { .. }
                | Command::Append { .. }
                | Command::Namespace
                | Command::Subscribe { .. }
                | Command::Copy { .. }
                | Command::Move { .. }
                | Command::Create { .. }
                | Command::Delete { .. }
                | Command::Rename { .. }
                | Command::Idle
                | Command::Unselect
                | Command::Close
                | Command::Check
                | Command::Expunge { .. }
                | Command::Fetch { .. }
                | Command::Store { .. }
                | Command::Search { .. }
                | Command::Enable { .. }
                // RFC 9208 8: no quota is told before authentication.
                | Command::GetQuota { .. }
                | Command::GetQuotaRoot { .. }
                | Command::SetQuota { .. },
            ) => {
                self.line(&format!("{tag} NO authenticate first")).await?;
                return Ok(Flow::Continue);
            }
            (Some(_), Command::Login { .. } | Command::Authenticate { .. }) => {
                self.line(&format!("{tag} BAD already authenticated"))
                    .await?;
                return Ok(Flow::Continue);
            }
            // STARTTLS is valid only in the not authenticated state (RFC
            // 9051 6.2, RFC 3501 6.2); a command in the wrong state gets
            // BAD or NO (section 3 of both). The session goes on unchanged.
            (Some(_), Command::StartTls) => {
                self.line(&format!(
                    "{tag} BAD STARTTLS is only valid before authentication"
                ))
                .await?;
                return Ok(Flow::Continue);
            }
            _ => {}
        }

        match command {
            Command::Capability => {
                let list = self.capabilities()?;
                self.line(&format!("* CAPABILITY {list}")).await?;
                self.ok(&tag, "CAPABILITY").await?;
            }
            Command::Noop | Command::Check => {
                self.sync().await?;
                self.ok(&tag, "done").await?;
            }
            Command::Logout => {
                self.line("* BYE logging out").await?;
                self.ok(&tag, "LOGOUT").await?;
                return Ok(Flow::Close);
            }
            Command::StartTls => return self.start_tls(tag).await,
            Command::Login { user, password } => return self.login(tag, user, password).await,
            Command::Authenticate { mechanism, initial } => {
                return self.authenticate(tag, mechanism, initial).await;
            }
            Command::Select {
                mailbox,
                read_only,
                condstore,
                qresync,
            } => {
                self.select(tag, mailbox, read_only, condstore, qresync)
                    .await?
            }
            // RFC 9051 6.4.2 (and RFC 3691): BAD with no mailbox selected.
            Command::Unselect => match self.selected.take() {
                Some(_) => self.ok(&tag, "UNSELECT").await?,
                None => self.no_selected(&tag).await?,
            },
            Command::Close => self.close(tag).await?,
            Command::Expunge { uids } => {
                let uids = uids.map(|set| self.numbers(set, true));
                self.expunge(tag, uids).await?
            }
            Command::List {
                reference,
                patterns,
                lsub,
                extended,
            } => {
                self.list(tag, reference, patterns, lsub, extended).await?;
            }
            Command::Status { mailbox, items } => self.status(tag, mailbox, items).await?,
            Command::Append {
                mailbox,
                flags,
                date,
                message,
            } => {
                self.append(tag, mailbox, flags, date, message).await?;
            }
            Command::Fetch {
                set,
                items,
                uid,
                changed_since,
                vanished,
            } => {
                let set = self.numbers(set, uid);
                self.fetch(tag, set, items, uid, changed_since, vanished)
                    .await?;
            }
            Command::Store {
                set,
                kind,
                flags,
                silent,
                uid,
                unchanged_since,
            } => {
                let request = StoreRequest {
                    set: self.numbers(set, uid),
                    kind,
                    flags,
                    silent,
                    uid,
                    unchanged_since,
                };
                self.store(tag, request).await?;
            }
            Command::Search {
                charset,
                keys,
                uid,
                ret,
            } => {
                self.search(tag, charset, keys, uid, ret).await?;
            }
            Command::Id => {
                self.line("* ID (\"name\" \"RustPost\")").await?;
                self.ok(&tag, "ID").await?;
            }
            Command::Namespace => {
                let namespace = format!("* NAMESPACE ((\"\" \"{DELIMITER}\")) NIL NIL");
                self.line(&namespace).await?;
                self.ok(&tag, "NAMESPACE").await?;
            }
            Command::Subscribe { mailbox, subscribe } => {
                self.subscribe(tag, mailbox, subscribe).await?;
            }
            Command::Copy { set, mailbox, uid } => {
                let set = self.numbers(set, uid);
                self.copy(tag, set, mailbox, uid, false).await?
            }
            Command::Move { set, mailbox, uid } => {
                let set = self.numbers(set, uid);
                self.copy(tag, set, mailbox, uid, true).await?
            }
            Command::Create { mailbox } => self.create(tag, mailbox).await?,
            Command::Delete { mailbox } => self.delete(tag, mailbox).await?,
            Command::Rename { from, to } => self.rename(tag, from, to).await?,
            Command::Idle => self.idle(tag).await?,
            Command::Enable { capabilities } => self.enable(tag, capabilities).await?,
            Command::GetQuota { root } => self.get_quota(tag, root).await?,
            Command::GetQuotaRoot { mailbox } => self.get_quota_root(tag, mailbox).await?,
            Command::SetQuota { .. } => self.set_quota(tag).await?,
            Command::Unsupported => {
                self.line(&format!("{tag} NO command not supported yet"))
                    .await?;
            }
        }
        Ok(Flow::Continue)
    }

    /// The numbers a set names: `$` resolved against the selected
    /// mailbox's view (see `Selected::saved`), as UIDs with `by_uid`. With
    /// nothing selected `$` is empty; the command refuses that on its own.
    fn numbers(&self, set: SeqSet, by_uid: bool) -> NumSet {
        match set {
            SeqSet::Set(set) => set,
            SeqSet::Saved => self
                .selected
                .as_ref()
                .map_or(NumSet(Vec::new()), |selected| selected.saved_set(by_uid)),
        }
    }

    pub(crate) async fn ok(&mut self, tag: &str, what: &str) -> anyhow::Result<()> {
        self.line(&format!("{tag} OK {what} completed")).await
    }

    /// Answers NO for a refused change; anything else is a real failure.
    pub(crate) async fn refused(&mut self, tag: &str, error: MailError) -> anyhow::Result<()> {
        match error.refusal() {
            Some(why) => self.line(&format!("{tag} {}", refusal_text(why))).await,
            // Deleted by another session between the lookup and the
            // change: a NO, not the end of the session.
            None if error.is_not_found() => {
                self.line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                    .await
            }
            None => Err(error.into()),
        }
    }

    /// `refused` for APPEND, COPY and MOVE (see `target_refusal_text`).
    pub(crate) async fn refused_target(
        &mut self,
        tag: &str,
        error: MailError,
    ) -> anyhow::Result<()> {
        match error.refusal() {
            Some(why) => {
                self.line(&format!("{tag} {}", target_refusal_text(why)))
                    .await
            }
            None => Err(error.into()),
        }
    }

    async fn no_selected(&mut self, tag: &str) -> anyhow::Result<()> {
        self.line(&format!("{tag} BAD no mailbox selected")).await
    }

    async fn start_tls(&mut self, tag: String) -> anyhow::Result<Flow> {
        let Some(acceptor) = self.config.tls.clone() else {
            self.line(&format!("{tag} BAD STARTTLS not available"))
                .await?;
            return Ok(Flow::Continue);
        };
        if self.stream()?.is_tls() {
            self.line(&format!("{tag} BAD already using TLS")).await?;
            return Ok(Flow::Continue);
        }
        self.line(&format!("{tag} OK begin TLS")).await?;
        self.flush().await?;
        // A new decoder discards anything sent before the handshake, which
        // is what stops STARTTLS command injection. STARTTLS comes before
        // login, so before any ENABLE IMAP4rev2: the decoder starts as a
        // new session's does.
        self.decoder = Decoder::new(self.config.max_message_size);
        let stream = self.stream.take().context("connection is gone")?;
        let upgraded = timeout(self.config.login_timeout, stream.upgrade(&acceptor))
            .await
            .context("TLS handshake timed out")??;
        self.stream = Some(upgraded);
        Ok(Flow::Continue)
    }

    async fn login(&mut self, tag: String, user: String, password: String) -> anyhow::Result<Flow> {
        if !self.can_authenticate()? {
            self.line(&format!(
                "{tag} NO [PRIVACYREQUIRED] use TLS before logging in"
            ))
            .await?;
            return Ok(Flow::Continue);
        }
        self.check_credentials(tag, user, password, None).await
    }

    async fn authenticate(
        &mut self,
        tag: String,
        mechanism: String,
        initial: Option<Vec<u8>>,
    ) -> anyhow::Result<Flow> {
        if !self.can_authenticate()? {
            self.line(&format!("{tag} NO [PRIVACYREQUIRED] use TLS first"))
                .await?;
            return Ok(Flow::Continue);
        }
        if mechanism != "PLAIN" {
            self.line(&format!("{tag} NO unsupported mechanism"))
                .await?;
            return Ok(Flow::Continue);
        }
        match initial {
            Some(data) => self.finish_plain(tag, &data).await,
            None => {
                self.line("+ ").await?;
                self.pending_auth = Some(tag);
                self.decoder.expect_auth_data();
                Ok(Flow::Continue)
            }
        }
    }

    /// SASL PLAIN is `authzid NUL authcid NUL password` (RFC 4616). Acting
    /// as another user is not supported, so an authzid that names anyone
    /// but the user the credentials log in is refused, once they are
    /// checked (see `check_credentials`).
    async fn finish_plain(&mut self, tag: String, data: &[u8]) -> anyhow::Result<Flow> {
        let parts: Vec<&[u8]> = data.split(|&b| b == 0).collect();
        let parsed = match parts.as_slice() {
            [authz, user, password] => match (
                std::str::from_utf8(authz),
                std::str::from_utf8(user),
                std::str::from_utf8(password),
            ) {
                (Ok(authz), Ok(user), Ok(password)) => Some((authz, user, password)),
                _ => None,
            },
            _ => None,
        };
        let Some((authz, user, password)) = parsed else {
            self.line(&format!(
                "{tag} NO [AUTHENTICATIONFAILED] invalid credentials"
            ))
            .await?;
            return Ok(Flow::Continue);
        };
        // An empty authzid asks to act as the authcid itself (RFC 4422
        // 3.4.1).
        let act_as = (!authz.is_empty()).then_some(authz);
        self.check_credentials(tag, user.to_owned(), password.to_owned(), act_as)
            .await
    }

    /// Logs in as `user`, unless `act_as` (a SASL authzid) names someone
    /// else: a user name other than the account's login, compared as
    /// `user` is, without case or surrounding spaces. That is refused with
    /// AUTHORIZATIONFAILED only after the password is checked: RFC 9051
    /// 7.1 gives that code for when "authentication succeeded", "only
    /// applicable when the authentication and authorization identities are
    /// different", and RFC 4616 checks the credentials before the authzid.
    /// So only a client that sent the account's right password learns that
    /// it was right, which the same password without an authzid would have
    /// told it by logging in. A wrong password gets AUTHENTICATIONFAILED as
    /// from LOGIN and counts toward the failures that end the session, and
    /// a right one is recorded as a login is (`Mail::authenticate`), so an
    /// authzid is no quieter a way to test passwords than LOGIN.
    async fn check_credentials(
        &mut self,
        tag: String,
        user: String,
        password: String,
        act_as: Option<&str>,
    ) -> anyhow::Result<Flow> {
        // Failures are counted across connections and protocols: three
        // tries per connection would otherwise be as many as connections.
        let Some(attempt) = self.config.access.login(self.peer.ip(), &user).await else {
            tracing::info!(peer = %self.peer, login = %loggable(&user),
                "imap login refused: too many attempts");
            self.line(&format!(
                "{tag} NO [LIMIT] too many failed logins, try again later"
            ))
            .await?;
            self.line("* BYE too many failed logins").await?;
            return Ok(Flow::Close);
        };
        let check = {
            let (mail, user) = (self.mail.clone(), user.clone());
            attempt.check(async move { mail.authenticate(&user, password).await })
        };
        let account = match check.await {
            Ok(Some(account)) => account,
            Ok(None) => {
                tracing::info!(peer = %self.peer, login = %loggable(&user), "imap login failed");
                return self
                    .auth_failed(&tag, "[AUTHENTICATIONFAILED] invalid credentials")
                    .await;
            }
            Err(error) => {
                tracing::error!(%error, "authentication failed");
                self.line(&format!("{tag} NO [UNAVAILABLE] try again later"))
                    .await?;
                return Ok(Flow::Continue);
            }
        };
        if let Some(authz) = act_as
            && rp_core::normalize_address(authz) != account.login
        {
            tracing::info!(
                peer = %self.peer,
                account = %account.id,
                authzid = %loggable(authz),
                "imap login refused: acting as another user"
            );
            return self
                .auth_failed(&tag, "[AUTHORIZATIONFAILED] cannot act as another user")
                .await;
        }
        tracing::info!(peer = %self.peer, account = %account.id, "imap login");
        self.account = Some(account);
        let list = self.capabilities()?;
        self.line(&format!("{tag} OK [CAPABILITY {list}] logged in"))
            .await?;
        Ok(Flow::Continue)
    }

    /// Answers a LOGIN or AUTHENTICATE that failed; the third failure in a
    /// session ends it.
    async fn auth_failed(&mut self, tag: &str, text: &str) -> anyhow::Result<Flow> {
        self.auth_failures += 1;
        self.line(&format!("{tag} NO {text}")).await?;
        if self.auth_failures >= MAX_AUTH_FAILURES {
            self.line("* BYE too many failed logins").await?;
            return Ok(Flow::Close);
        }
        Ok(Flow::Continue)
    }

    pub(crate) fn account(&self) -> anyhow::Result<Account> {
        self.account.clone().context("not authenticated")
    }

    async fn select(
        &mut self,
        tag: String,
        name: String,
        read_only: bool,
        condstore: bool,
        qresync: Option<QResync>,
    ) -> anyhow::Result<()> {
        if qresync.is_some() && !self.qresync {
            return self
                .line(&format!("{tag} BAD QRESYNC is not enabled"))
                .await;
        }
        // RFC 7162 3.2.11: the old mailbox's responses end here.
        if self.selected.take().is_some() {
            self.line("* OK [CLOSED] previous mailbox closed").await?;
        }
        if condstore {
            // Nothing is selected, so this only sets the flag.
            self.enable_condstore().await?;
        }
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        let rows = self.mail.messages(account.id, mailbox.id).await?;
        let keywords = keywords_of(&rows);
        // Read before anything is sent, so a failure cannot cut the
        // answer off halfway.
        let list = if self.rev2 {
            Some(self.select_list_line(account.id, &mailbox).await?)
        } else {
            None
        };

        self.line(&format!("* FLAGS {}", flags_list(&keywords)))
            .await?;
        if read_only {
            self.line("* OK [PERMANENTFLAGS ()] read-only").await?;
        } else {
            let mut permanent = keywords.clone();
            // `\*`: the client may create new keywords.
            permanent.insert("\\*".to_owned());
            let permanent = flags_list(&permanent);
            self.line(&format!("* OK [PERMANENTFLAGS {permanent}] stored"))
                .await?;
        }
        let recent = self
            .recent_among(account.id, mailbox.id, read_only, &rows, 0)
            .await;
        self.line(&format!("* {} EXISTS", rows.len())).await?;
        if let Some(line) = list {
            // RFC 9051 6.3.2: a LIST response with the mailbox's name and
            // accurate attributes, which IMAP4rev2 asks for in place of
            // RECENT and the UNSEEN code it dropped.
            self.send(&line).await?;
        } else {
            self.line(&format!("* {} RECENT", recent.len())).await?;
            if let Some(first) = rows.iter().position(|r| r.sys_flags & flags::SEEN == 0) {
                self.line(&format!("* OK [UNSEEN {}] first unseen", first + 1))
                    .await?;
            }
        }
        self.line(&format!(
            "* OK [UIDVALIDITY {}] stable",
            mailbox.uidvalidity
        ))
        .await?;
        self.line(&format!("* OK [UIDNEXT {}] next", mailbox.uid_next))
            .await?;
        // Sent whether or not CONDSTORE is on: a client that does not know
        // the code ignores it, and the mailbox is read before its messages,
        // so the value never claims a change the client was not shown.
        self.line(&format!(
            "* OK [HIGHESTMODSEQ {}] highest",
            condstore::modseq(mailbox.highest_modseq)
        ))
        .await?;
        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        let uidvalidity = mailbox.uidvalidity;
        self.selected = Some(Selected {
            mailbox,
            read_only,
            rows,
            keywords,
            recent,
            saved: Vec::new(),
        });
        if let Some(q) = qresync
            && q.uidvalidity == uidvalidity
        {
            self.resync(q).await?;
        }
        self.line(&format!("{tag} OK [{mode}] SELECT completed"))
            .await
    }

    /// QRESYNC's part of SELECT (RFC 7162 3.2.5): what left the mailbox and
    /// what changed since the client's mod-sequence. With a different
    /// UIDVALIDITY the client must start over, so nothing is sent.
    async fn resync(&mut self, q: QResync) -> anyhow::Result<()> {
        let since = condstore::to_seq(q.modseq);
        self.vanished_earlier(q.known_uids.as_ref(), since).await?;
        let Some(selected) = self.selected.as_ref() else {
            return Ok(());
        };
        let lines: Vec<String> = selected
            .rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.modseq > since)
            .map(|(i, row)| self.flag_fetch(i, row, true, true))
            .collect();
        for line in lines {
            self.line(&line).await?;
        }
        Ok(())
    }

    /// Whether the message is `\\Recent` in this session.
    pub(crate) fn is_recent(&self, uid: u32) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|selected| selected.recent.contains(&uid))
    }

    /// Which of `rows` above UID `known` are `\\Recent` for this session.
    /// A read-write session claims them, so no later session is shown them
    /// as recent; a read-only one only looks. The claim stops at the
    /// largest UID in `rows`: a message that arrives meanwhile is left for
    /// whichever session reads it first.
    ///
    /// This runs at the end of commands that have already done their work
    /// (an APPEND has stored its message), so it never fails them: if the
    /// store cannot answer, the messages count as recent, which is what
    /// RFC 3501 2.3.2 asks for when a session cannot tell whether it is
    /// the first to see them.
    async fn recent_among(
        &self,
        account: rp_core::AccountId,
        mailbox: rp_core::MailboxId,
        read_only: bool,
        rows: &[MessageRow],
        known: u32,
    ) -> BTreeSet<u32> {
        // IMAP4rev2 has no `\Recent` (RFC 9051 Appendix E): a session that
        // enabled it neither claims nor shows any, so the messages stay
        // recent for the next IMAP4rev1 session.
        let Some(largest) = rows
            .last()
            .map(|row| row.uid)
            .filter(|&uid| uid > known && !self.rev2)
        else {
            return BTreeSet::new();
        };
        let from = if read_only {
            self.mail.recent_from(account, mailbox).await.map(Some)
        } else {
            self.mail.claim_recent(account, mailbox, largest).await
        };
        let from = match from {
            Ok(Some(from)) => from,
            Ok(None) => return BTreeSet::new(),
            Err(error) => {
                tracing::warn!(peer = %self.peer, %error, "could not read the mailbox's recent mark");
                0
            }
        };
        rows.iter()
            .map(|row| row.uid)
            .filter(|&uid| uid > known && uid >= from)
            .collect()
    }

    /// Brings the session's view up to date, telling the client what changed.
    /// Removals go highest first so each sequence number is still correct
    /// when the client applies it.
    pub(crate) async fn sync(&mut self) -> anyhow::Result<()> {
        self.sync_with(true).await
    }

    /// `sync` for the end of FETCH and STORE, during which RFC 3501 7.4.1
    /// forbids EXPUNGE (and RFC 7162 3.2.10 VANISHED): the client may still
    /// be using the sequence numbers it sent. Messages that left stay in the
    /// view, so their sequence numbers hold, until a later command may
    /// report them. The UID forms of those commands may. SEARCH, which the
    /// same rule covers, does not sync at all: it answers from the view.
    pub(crate) async fn sync_keeping_expunged(&mut self) -> anyhow::Result<()> {
        self.sync_with(false).await
    }

    async fn sync_with(&mut self, expunge: bool) -> anyhow::Result<()> {
        let account = self.account.as_ref().map(|a| a.id);
        let (Some(account), Some(selected)) = (account, self.selected.as_ref()) else {
            return Ok(());
        };
        let (mailbox, read_only) = (selected.mailbox.id, selected.read_only);
        let fresh = self.mail.messages(account, mailbox).await?;
        // New messages have UIDs above every one in the view.
        let largest = selected.largest_uid();
        let held_back = if expunge || !self.condstore {
            None
        } else {
            self.held_back_checkpoint(account, mailbox, &fresh).await?
        };
        let newly_recent = self
            .recent_among(account, mailbox, read_only, &fresh, largest)
            .await;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };
        let was_recent = selected.recent.len();

        let by_uid: HashMap<u32, &MessageRow> = fresh.iter().map(|r| (r.uid, r)).collect();
        let mut lines: Vec<String> = selected.announce(&fresh).into_iter().collect();
        if !expunge {
            // Nothing is removed from the view.
        } else if self.qresync {
            // RFC 7162 3.2.10: one VANISHED instead of EXPUNGEs.
            let gone: Vec<u32> = selected
                .rows
                .iter()
                .map(|row| row.uid)
                .filter(|uid| !by_uid.contains_key(uid))
                .collect();
            if !gone.is_empty() {
                lines.push(format!("* VANISHED {}", condstore::uid_ranges(&gone)));
            }
        } else {
            for (i, row) in selected.rows.iter().enumerate().rev() {
                if !by_uid.contains_key(&row.uid) {
                    lines.push(format!("* {} EXPUNGE", i + 1));
                }
            }
        }
        if expunge {
            selected.rows.retain(|row| by_uid.contains_key(&row.uid));
            selected.recent.retain(|uid| by_uid.contains_key(uid));
        }

        let mut changed = Vec::new();
        for (i, row) in selected.rows.iter_mut().enumerate() {
            let Some(current) = by_uid.get(&row.uid) else {
                continue;
            };
            if current.modseq != row.modseq {
                *row = (*current).clone();
                changed.push((i, row.clone()));
            }
        }

        let known = selected.rows.len();
        selected
            .rows
            .extend(fresh.iter().filter(|row| row.uid > largest).cloned());
        selected.recent.extend(newly_recent);
        let (total, recent) = (selected.rows.len(), selected.recent.len());
        let session = &*self;
        // These FETCHes are unsolicited, so they carry the UID (RFC 9051
        // 7.5.2). RFC 3501's grammar allows it in any FETCH, so rev1
        // clients get it too.
        lines.extend(
            changed
                .iter()
                .map(|(i, row)| session.flag_fetch(*i, row, true, true)),
        );
        if total != known {
            lines.push(format!("* {total} EXISTS"));
        }
        // With every EXISTS, and when an expunge took recent messages away;
        // never to an IMAP4rev2 client, which has no RECENT response.
        if (total != known || recent != was_recent) && !self.rev2 {
            lines.push(format!("* {recent} RECENT"));
        }
        if let Some(checkpoint) = held_back {
            lines.push(format!(
                "* OK [HIGHESTMODSEQ {checkpoint}] removals held back"
            ));
        }
        for line in lines {
            self.line(&line).await?;
        }
        Ok(())
    }

    /// While the view holds back removals (FETCH and STORE by sequence
    /// number, above), a HIGHESTMODSEQ below the first of them, or `None`
    /// if there are none. The MODSEQ of a FETCH sent meanwhile may pass a
    /// held-back removal, and a client takes the highest such MODSEQ as its
    /// HIGHESTMODSEQ at the tagged reply unless the server sends that code
    /// (RFC 7162 6), so the server must send one "with a lower value than
    /// the EXPUNGE's mod-sequence" (3.2): resynchronizing from it, the
    /// client still hears of the removal. Every change below the first
    /// removal was made before it, so `fresh`, which lacks the removal, has
    /// it, and this command reports it. With a removal whose tombstone is
    /// gone the value is 1, below any purged tombstone, which makes QRESYNC
    /// answer with every UID that is missing.
    async fn held_back_checkpoint(
        &self,
        account: rp_core::AccountId,
        mailbox: rp_core::MailboxId,
        fresh: &[MessageRow],
    ) -> anyhow::Result<Option<rp_core::Seq>> {
        let Some(selected) = self.selected.as_ref() else {
            return Ok(None);
        };
        let present: HashSet<u32> = fresh.iter().map(|row| row.uid).collect();
        let gone: Vec<u32> = selected
            .rows
            .iter()
            .map(|row| row.uid)
            .filter(|uid| !present.contains(uid))
            .collect();
        if gone.is_empty() {
            return Ok(None);
        }
        let first = self.mail.first_removal(account, mailbox, gone).await?;
        Ok(Some(condstore::modseq(
            first.map_or(0, |modseq| modseq.saturating_sub(1)),
        )))
    }

    async fn close(&mut self, tag: String) -> anyhow::Result<()> {
        let Some(selected) = self.selected.take() else {
            return self.no_selected(&tag).await;
        };
        if !selected.read_only {
            let account = self.account()?;
            self.mail
                .expunge(account.id, selected.mailbox.id, None)
                .await?;
        }
        self.ok(&tag, "CLOSE").await
    }

    async fn expunge(&mut self, tag: String, uids: Option<NumSet>) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return self.no_selected(&tag).await;
        };
        if selected.read_only {
            return self.line(&format!("{tag} NO mailbox is read-only")).await;
        }
        let only = uids.map(|set| {
            selected
                .matching(&set, true)
                .into_iter()
                .map(|i| selected.rows[i].uid)
                .collect()
        });
        let mailbox = selected.mailbox.id;
        self.mail.expunge(account.id, mailbox, only).await?;
        // Read before the view catches up: a removal made after the sync
        // below has read the mailbox must not be covered by a value the
        // client is told while it has not heard of that removal (RFC 7162
        // 3.2). Whatever comes in between is reported with a higher MODSEQ,
        // which the client then fetches again at worst.
        let code = self.highest_code().await?;
        self.sync().await?;
        self.line(&format!("{tag} OK {code}EXPUNGE completed"))
            .await
    }

    async fn status(
        &mut self,
        tag: String,
        name: String,
        items: Vec<StatusItem>,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        if items.contains(&StatusItem::HighestModSeq) {
            self.enable_condstore().await?;
        }
        // RECENT, DELETED, SIZE and DELETED-STORAGE are counted together
        // with the other counters, so the answer describes one state of
        // the mailbox.
        let wanted = counts_wanted(&items);
        let (current, counts) = if wanted.any() {
            match self
                .mail
                .mailbox_counts(account.id, mailbox.id, wanted)
                .await
            {
                Ok(found) => found,
                // Deleted since it was looked up.
                Err(error) if error.is_gone() => {
                    return self
                        .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                        .await;
                }
                // Only this command fails; the session goes on.
                Err(error) => {
                    tracing::error!(peer = %self.peer, %error, "STATUS could not count messages");
                    return self
                        .line(&format!("{tag} NO [UNAVAILABLE] try again later"))
                        .await;
                }
            }
        } else {
            (mailbox.clone(), MailboxCounts::default())
        };
        // Under the name it was looked up by: a RENAME in another session
        // between the two reads must not change the answer's name.
        self.send(&status_line(
            &mailbox.name,
            &current,
            &counts,
            &items,
            self.rev2,
        ))
        .await?;
        self.ok(&tag, "STATUS").await
    }

    async fn append(
        &mut self,
        tag: String,
        name: String,
        flags: Flags,
        date: Option<i64>,
        message: Vec<u8>,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [TRYCREATE] no such mailbox"))
                .await;
        };
        let Some(change) = flag_update(FlagOp::Add, flags) else {
            return self.line(&format!("{tag} {KEYWORD_TOO_LONG}")).await;
        };
        if change.keywords.len() > rp_mail::MAX_KEYWORDS {
            let text = refusal_text(Refusal::TooManyKeywords);
            return self.line(&format!("{tag} {text}")).await;
        }
        let raw = Arc::new(message);
        let delivered = match self
            .mail
            .append(&account, mailbox.id, raw, change.sys_flags, date)
            .await
        {
            Ok(delivered) => delivered,
            Err(error) => return self.refused_target(&tag, error).await,
        };
        // `\Deleted` is per mailbox and keywords have their own table, so
        // both are set after the message exists.
        if change.deleted || !change.keywords.is_empty() {
            let rest = FlagUpdate {
                sys_flags: 0,
                ..change
            };
            self.mail
                .update_flags(account.id, mailbox.id, vec![delivered.uid], rest)
                .await?;
        }
        self.sync().await?;
        self.line(&format!(
            "{tag} OK [APPENDUID {} {}] APPEND completed",
            mailbox.uidvalidity, delivered.uid
        ))
        .await
    }

    async fn store(&mut self, tag: String, request: StoreRequest) -> anyhow::Result<()> {
        let StoreRequest {
            set,
            kind,
            flags,
            silent,
            uid,
            unchanged_since,
        } = request;
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return self.no_selected(&tag).await;
        };
        if selected.read_only {
            return self.line(&format!("{tag} NO mailbox is read-only")).await;
        }
        let indexes = selected.matching(&set, uid);
        let uids: Vec<u32> = indexes.iter().map(|&i| selected.rows[i].uid).collect();
        let mailbox = selected.mailbox.id;
        let op = match kind {
            StoreKind::Add => FlagOp::Add,
            StoreKind::Remove => FlagOp::Remove,
            StoreKind::Replace => FlagOp::Replace,
        };
        let Some(change) = flag_update(op, flags) else {
            return self.line(&format!("{tag} {KEYWORD_TOO_LONG}")).await;
        };
        // Kept to tell another session's changes from this one's (below).
        let asked = change.clone();
        if unchanged_since.is_some() {
            self.enable_condstore().await?;
        }
        let result = match unchanged_since {
            None => self
                .mail
                .update_flags(account.id, mailbox, uids, change)
                .await
                .map(|changed| (changed, Vec::new())),
            Some(since) => self
                .mail
                .update_flags_unchanged_since(
                    account.id,
                    mailbox,
                    uids,
                    change,
                    condstore::to_seq(since),
                )
                .await
                .map(|result| (result.changed, result.modified)),
        };
        let (changed, modified) = match result {
            Ok(result) => result,
            Err(error) => return self.refused(&tag, error).await,
        };

        let fresh = self.mail.messages(account.id, mailbox).await?;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };
        let mut lines: Vec<String> = selected.announce(&fresh).into_iter().collect();
        let mut updated = Vec::new();
        for index in indexes {
            let row = &mut selected.rows[index];
            if modified.contains(&row.uid) {
                continue;
            }
            let Some(current) = fresh.iter().find(|r| r.uid == row.uid) else {
                continue;
            };
            // The view takes in the message as it is now, so whatever the
            // client is not told here it never hears of.
            let elsewhere = silent && changed_elsewhere(row, &asked, current);
            // Also when the flags are what the client works out: another
            // session may have made this STORE's change first, and only
            // the MODSEQ tells of it.
            let moved = current.modseq != row.modseq;
            *row = current.clone();
            updated.push((index, row.clone(), elsewhere, moved));
        }
        // RFC 7162 3.1.3: under CONDSTORE a message this STORE changed is
        // reported even with .SILENT, so the client learns its new
        // mod-sequence.
        let changed: Vec<u32> = changed.iter().map(|row| row.uid).collect();
        for (index, row, elsewhere, moved) in &updated {
            if !silent {
                lines.push(self.flag_fetch(*index, row, true, uid));
            } else if *elsewhere {
                // RFC 9051 6.4.6: "Regardless of whether or not the
                // ".SILENT" suffix was used, the server SHOULD send an
                // untagged FETCH response if a change to a message's flags
                // from an external source is observed." The client asked
                // for no answer, so this one is unsolicited and carries the
                // UID (7.5.2).
                lines.push(self.flag_fetch(*index, row, true, true));
            } else if self.condstore && changed.contains(&row.uid) {
                lines.push(self.flag_fetch(*index, row, false, uid));
            } else if self.condstore && *moved {
                // RFC 7162 3.1: the client keeps each message's MODSEQ and
                // takes the highest it has seen as its HIGHESTMODSEQ (6),
                // so it must hear of another session's change even when
                // the flags came out as it works them out. The MODSEQ
                // alone says it, with no flags that this STORE's own
                // change would show; unsolicited, it carries the UID.
                lines.push(self.flag_fetch(*index, row, false, true));
            }
        }
        for line in lines {
            self.line(&line).await?;
        }
        if uid {
            self.sync().await?;
        } else {
            self.sync_keeping_expunged().await?;
        }
        if modified.is_empty() {
            return self.ok(&tag, "STORE").await;
        }
        let set = if uid {
            condstore::uid_ranges(&modified)
        } else {
            let Some(selected) = self.selected.as_ref() else {
                return self.ok(&tag, "STORE").await;
            };
            let mut numbers: Vec<u32> = selected
                .rows
                .iter()
                .enumerate()
                .filter(|(_, row)| modified.contains(&row.uid))
                .map(|(i, _)| i as u32 + 1)
                .collect();
            numbers.sort_unstable();
            condstore::uid_ranges(&numbers)
        };
        if set.is_empty() {
            // Every refused message was expunged meanwhile.
            return self.ok(&tag, "STORE").await;
        }
        self.line(&format!(
            "{tag} OK [MODIFIED {set}] conditional STORE failed for some messages"
        ))
        .await
    }
}

/// A STORE command's arguments.
struct StoreRequest {
    set: NumSet,
    kind: StoreKind,
    flags: Flags,
    silent: bool,
    uid: bool,
    unchanged_since: Option<u64>,
}

/// A STORE or APPEND flag list as the store takes it. Keywords that name a
/// system flag (`$seen` and the like) become that flag, so IMAP and JMAP see
/// one state. `None` if a keyword is not valid.
fn flag_update(op: FlagOp, flags: Flags) -> Option<FlagUpdate> {
    let keywords = flags
        .keywords
        .iter()
        .map(|k| rp_mail::keyword::normalize(k))
        .collect::<Option<Vec<_>>>()?;
    let set = rp_mail::keyword::split(keywords);
    Some(FlagUpdate {
        op,
        sys_flags: flags.sys | set.sys_flags,
        deleted: flags.deleted,
        keywords: set.keywords,
    })
}

/// Whether `current` has other flags than a client that knew `view` and
/// sent `change` with .SILENT works out for itself, applying the change as
/// the store does: if so, another session changed them too. Keywords are
/// compared as sets, as the store sorts them by the database's collation.
fn changed_elsewhere(view: &MessageRow, change: &FlagUpdate, current: &MessageRow) -> bool {
    let mut keywords: BTreeSet<&str> = view.keywords.iter().map(String::as_str).collect();
    let given = change.keywords.iter().map(String::as_str);
    let (sys, deleted) = match change.op {
        FlagOp::Add => {
            keywords.extend(given);
            (
                view.sys_flags | change.sys_flags,
                view.deleted || change.deleted,
            )
        }
        FlagOp::Remove => {
            for keyword in given {
                keywords.remove(keyword);
            }
            (
                view.sys_flags & !change.sys_flags,
                view.deleted && !change.deleted,
            )
        }
        FlagOp::Replace => {
            keywords = given.collect();
            (change.sys_flags, change.deleted)
        }
    };
    let now: BTreeSet<&str> = current.keywords.iter().map(String::as_str).collect();
    (sys, deleted, keywords) != (current.sys_flags, current.deleted, now)
}

/// The counts STATUS `items` need beyond those kept on the mailbox.
pub(crate) fn counts_wanted(items: &[StatusItem]) -> CountsWanted {
    CountsWanted {
        recent: items.contains(&StatusItem::Recent),
        deleted: items.contains(&StatusItem::Deleted),
        size: items.contains(&StatusItem::Size),
        deleted_storage: items.contains(&StatusItem::DeletedStorage),
    }
}

/// The `* STATUS` line, with its CRLF, for `mailbox` under the name
/// `name`, as STATUS and LIST's STATUS return option (RFC 5819) send it.
/// `counts` has what [`counts_wanted`] asks for `items`.
pub(crate) fn status_line(
    name: &str,
    mailbox: &Mailbox,
    counts: &MailboxCounts,
    items: &[StatusItem],
    utf8: bool,
) -> Vec<u8> {
    let values: Vec<String> = items
        .iter()
        .map(|item| match item {
            StatusItem::Messages => format!("MESSAGES {}", mailbox.total),
            StatusItem::Recent => format!("RECENT {}", counts.recent),
            StatusItem::Deleted => format!("DELETED {}", counts.deleted),
            StatusItem::Size => format!("SIZE {}", counts.size),
            StatusItem::DeletedStorage => format!("DELETED-STORAGE {}", counts.deleted_storage),
            StatusItem::UidNext => format!("UIDNEXT {}", mailbox.uid_next),
            StatusItem::UidValidity => format!("UIDVALIDITY {}", mailbox.uidvalidity),
            StatusItem::Unseen => format!("UNSEEN {}", mailbox.unseen),
            StatusItem::HighestModSeq => format!(
                "HIGHESTMODSEQ {}",
                condstore::modseq(mailbox.highest_modseq)
            ),
        })
        .collect();
    let mut out = b"* STATUS ".to_vec();
    encode::mailbox(&mut out, name, utf8);
    out.extend_from_slice(format!(" ({})\r\n", values.join(" ")).as_bytes());
    out
}

/// An IMAP mailbox pattern (RFC 9051 6.3.9): `*` matches anything, `%`
/// anything but the hierarchy delimiter. It runs as a set of positions in
/// the pattern, one bit each, advanced a whole word at a time for every
/// byte of the name: the cost is the name's length times the pattern's in
/// 64-bit words, whatever the pattern, where trying every split of the
/// name at each wildcard would be exponential.
pub(crate) struct Wildcard {
    /// Pattern bytes; a run of wildcards is one (`*` if it has one).
    len: usize,
    /// Bytes that are not wildcards, each needing one byte of the name.
    literals: usize,
    words: usize,
    star: Vec<u64>,
    percent: Vec<u64>,
    /// For each byte value: the positions that hold it.
    by_byte: Vec<Option<Vec<u64>>>,
}

impl Wildcard {
    /// Longest pattern, wildcard runs counted as one, that can match: the
    /// masks take memory in proportion to it, and patterns are read before
    /// login. A longer one matches nothing, which RFC 5258 section 3 allows
    /// ("If a server doesn't accept a particular pattern, it MUST silently
    /// ignore it").
    pub(crate) const MAX_LEN: usize = 4096;

    pub(crate) fn new(pattern: &[u8]) -> Self {
        let mut bytes: Vec<u8> = Vec::new();
        for &b in pattern {
            let full = bytes.len() == Self::MAX_LEN;
            match (b, bytes.last_mut()) {
                (b'*' | b'%', Some(last @ (b'*' | b'%'))) => {
                    if b == b'*' {
                        *last = b'*';
                    }
                }
                _ if full => return Self::nothing(),
                _ => bytes.push(b),
            }
        }
        // Positions 0..=len, the last one meaning "all of the pattern".
        let words = bytes.len() / 64 + 1;
        let mut star = vec![0; words];
        let mut percent = vec![0; words];
        let mut by_byte: Vec<Option<Vec<u64>>> = vec![None; 256];
        let mut literals = 0;
        for (i, &b) in bytes.iter().enumerate() {
            let set = |mask: &mut Vec<u64>| mask[i / 64] |= 1 << (i % 64);
            match b {
                b'*' => set(&mut star),
                b'%' => set(&mut percent),
                _ => {
                    literals += 1;
                    set(by_byte[usize::from(b)].get_or_insert_with(|| vec![0; words]));
                }
            }
        }
        Self {
            len: bytes.len(),
            literals,
            words,
            star,
            percent,
            by_byte,
        }
    }

    /// A pattern that matches no name.
    fn nothing() -> Self {
        Self {
            len: 0,
            literals: usize::MAX,
            words: 1,
            star: vec![0],
            percent: vec![0],
            by_byte: vec![None; 256],
        }
    }

    pub(crate) fn matches(&self, name: &[u8]) -> bool {
        if self.literals > name.len() {
            return false;
        }
        let mut state = vec![0u64; self.words];
        state[0] = 1;
        self.skip_wildcards(&mut state);
        let mut next = vec![0u64; self.words];
        for &byte in name {
            let literal = self.by_byte[usize::from(byte)].as_deref();
            let mut carry = 0;
            for w in 0..self.words {
                // A wildcard takes the byte and stays; `%` not the
                // delimiter. A literal equal to the byte moves on one.
                let mut stay = state[w] & self.star[w];
                if byte != DELIMITER as u8 {
                    stay |= state[w] & self.percent[w];
                }
                let moved = literal.map_or(0, |mask| state[w] & mask[w]);
                next[w] = stay | (moved << 1) | carry;
                carry = moved >> 63;
            }
            std::mem::swap(&mut state, &mut next);
            self.skip_wildcards(&mut state);
            if state.iter().all(|&w| w == 0) {
                return false;
            }
        }
        state[self.len / 64] & (1 << (self.len % 64)) != 0
    }

    /// A wildcard may take no bytes: from its position, the next one is
    /// reached too. Wildcards never follow each other, so once is enough.
    fn skip_wildcards(&self, state: &mut [u64]) {
        let mut carry = 0;
        for (w, word) in state.iter_mut().enumerate() {
            let wild = *word & (self.star[w] | self.percent[w]);
            *word |= (wild << 1) | carry;
            carry = wild >> 63;
        }
    }
}

/// One pattern against one name; see [`Wildcard`].
#[cfg(test)]
fn wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    Wildcard::new(pattern).matches(name)
}

/// Decodes a base64 SASL response; exposed for tests.
pub fn sasl_plain(user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{password}"))
}

#[cfg(test)]
mod tests;
