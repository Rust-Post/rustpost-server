//! IMAP server. The session loop is ours; parsing and encoding live in
//! `rp-imap-wire`, and all data access goes through `rp-mail`.

mod fetch;
mod logging;
mod organize;
mod search;

use anyhow::Context;
use base64::Engine;
use rp_bus::Subscription;
use rp_core::flags;
use rp_imap_wire::decode::{Decoder, Event};
use rp_imap_wire::{Command, Flags, NumSet, StatusItem, StoreKind, Tagged, encode};
use rp_mail::{Account, FlagOp, FlagUpdate, Mail, MailError, Mailbox, MessageRow, Refusal};
use rp_net::Stream;
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsAcceptor;

const DELIMITER: char = rp_mail::DELIMITER;
const MAX_AUTH_FAILURES: u32 = 3;
const SYSTEM_FLAGS: &str = "\\Answered \\Flagged \\Deleted \\Seen \\Draft";

#[derive(Clone)]
pub struct Config {
    pub max_message_size: u32,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    /// How often an idling session looks for changes even without a
    /// notice from the bus, in case one was lost.
    pub idle_poll: Duration,
    pub tls: Option<TlsAcceptor>,
    /// Allows passwords on unencrypted connections. Only for tests on
    /// loopback: this exposes credentials on any real network.
    pub allow_plaintext_auth: bool,
}

impl Config {
    pub fn new() -> Self {
        Self {
            max_message_size: 25 * 1024 * 1024,
            max_connections: 2048,
            idle_timeout: Duration::from_secs(30 * 60),
            idle_poll: Duration::from_secs(30),
            tls: None,
            allow_plaintext_auth: false,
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
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let (mut tcp, peer) = listener.accept().await.context("accepting IMAP")?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            let _ = tcp.write_all(b"* BYE too many connections\r\n").await;
            continue;
        };
        let (mail, config) = (mail.clone(), config.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = Stream::Plain(tcp);
            if implicit_tls {
                let Some(acceptor) = config.tls.clone() else {
                    return;
                };
                stream = match stream.upgrade(&acceptor).await {
                    Ok(stream) => stream,
                    Err(error) => {
                        tracing::debug!(%peer, %error, "imap tls handshake failed");
                        return;
                    }
                };
            }
            let mut session = Session::new(stream, peer, mail, config);
            if let Err(error) = session.run().await {
                tracing::debug!(%peer, %error, "imap session ended with error");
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

    pub fn matching(&self, set: &NumSet, by_uid: bool) -> Vec<usize> {
        let largest = if by_uid {
            self.largest_uid()
        } else {
            self.rows.len() as u32
        };
        self.rows
            .iter()
            .enumerate()
            .filter(|(i, row)| {
                let value = if by_uid { row.uid } else { *i as u32 + 1 };
                set.contains(value, largest)
            })
            .map(|(i, _)| i)
            .collect()
    }
}

pub(crate) fn row_flags(row: &MessageRow) -> Flags {
    Flags {
        sys: row.sys_flags,
        deleted: row.deleted,
        keywords: row.keywords.clone(),
    }
}

/// The text of a NO for a change the mail model refused (RFC 5530 codes).
pub(crate) fn refusal_text(why: Refusal) -> &'static str {
    match why {
        Refusal::NameTaken => "NO [ALREADYEXISTS] mailbox already exists",
        Refusal::InvalidName => "NO [CANNOT] invalid mailbox name",
        Refusal::RoleMailbox => "NO [CANNOT] special-use mailboxes cannot be renamed or deleted",
        Refusal::HasChild => "NO [CANNOT] mailbox has children",
        Refusal::HasEmail => "NO [CANNOT] mailbox is not empty",
        Refusal::ParentCycle => "NO [CANNOT] a mailbox cannot move under itself",
        Refusal::NoMailbox | Refusal::NoMailboxes => "NO [NONEXISTENT] no such mailbox",
        Refusal::TooManyKeywords => "NO [LIMIT] too many keywords on one message",
    }
}

/// An IDLE in progress: the tag to complete and the account's notices.
struct Idling {
    tag: String,
    events: Subscription,
}

enum Wake {
    Input(std::io::Result<usize>),
    Notice(bool),
    Tick,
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
        }
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.log_sent(bytes);
        let stream = self.stream()?;
        stream.write_all(bytes).await?;
        Ok(())
    }

    async fn line(&mut self, text: &str) -> anyhow::Result<()> {
        // One write per line: after "OK Begin TLS" the client starts TLS at
        // once and must not receive the CRLF as a separate segment.
        let mut line = Vec::with_capacity(text.len() + 2);
        line.extend_from_slice(text.as_bytes());
        line.extend_from_slice(b"\r\n");
        self.log_sent(&line);
        self.stream()?.write_all(&line).await?;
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
        self.stream()?.flush().await?;
        Ok(())
    }

    fn can_authenticate(&mut self) -> anyhow::Result<bool> {
        let is_tls = self.stream()?.is_tls();
        Ok(is_tls || self.config.allow_plaintext_auth)
    }

    fn capabilities(&mut self) -> anyhow::Result<String> {
        let mut list =
            String::from("IMAP4rev1 CHILDREN ID IDLE MOVE NAMESPACE SPECIAL-USE UIDPLUS UNSELECT");
        if self.config.tls.is_some() && !self.stream()?.is_tls() {
            list.push_str(" STARTTLS");
        }
        list.push_str(if self.can_authenticate()? {
            " AUTH=PLAIN SASL-IR"
        } else {
            " LOGINDISABLED"
        });
        Ok(list)
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let greeting = format!("* OK [CAPABILITY {}] RustPost ready", self.capabilities()?);
        self.line(&greeting).await?;
        self.flush().await?;

        let idle = self.config.idle_timeout;
        let mut chunk = vec![0; 64 * 1024];
        let mut last_input = Instant::now();
        loop {
            while let Some(event) = self.decoder.next_event() {
                let flow = self.handle_event(event).await?;
                self.flush().await?;
                if matches!(flow, Flow::Close) {
                    let _ = self.stream()?.shutdown().await;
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
                        self.flush().await?;
                        continue;
                    }
                    Wake::Tick if last_input.elapsed() >= idle => {
                        self.line("* BYE idle timeout").await?;
                        self.flush().await?;
                        return Ok(());
                    }
                    Wake::Tick => {
                        self.sync().await?;
                        self.flush().await?;
                        continue;
                    }
                }
            } else {
                let read = timeout(idle, self.stream()?.read(&mut chunk)).await;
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

    /// Waits for client input, a notice that the account changed, or the
    /// poll interval, whichever comes first.
    async fn wait_while_idle(&mut self, chunk: &mut [u8]) -> anyhow::Result<Wake> {
        let poll = self.config.idle_poll;
        let stream = self.stream.as_mut().context("connection is gone")?;
        let idling = self.idle.as_mut().context("not idling")?;
        Ok(tokio::select! {
            read = stream.read(chunk) => Wake::Input(read),
            alive = idling.events.changed() => Wake::Notice(alive),
            _ = tokio::time::sleep(poll) => Wake::Tick,
        })
    }

    /// IDLE (RFC 2177): from here until DONE, changes to the account are
    /// pushed to the client as they happen.
    async fn idle(&mut self, tag: String) -> anyhow::Result<()> {
        let account = self.account()?;
        // Watch before looking, so a change between the two still wakes us.
        let events = self.mail.subscribe(account.id);
        self.line("+ idling").await?;
        self.sync().await?;
        self.idle = Some(Idling { tag, events });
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
            Event::Malformed => {
                tracing::debug!(peer = %self.peer, command = "<malformed>", "imap command");
                self.line("* BAD invalid command").await?;
            }
            Event::TooLarge => {
                self.line("* BYE message too large").await?;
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
                | Command::Search { .. },
            ) => {
                self.line(&format!("{tag} NO authenticate first")).await?;
                return Ok(Flow::Continue);
            }
            (Some(_), Command::Login { .. } | Command::Authenticate { .. }) => {
                self.line(&format!("{tag} BAD already authenticated"))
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
            Command::Select { mailbox, read_only } => self.select(tag, mailbox, read_only).await?,
            Command::Unselect => {
                self.selected = None;
                self.ok(&tag, "UNSELECT").await?;
            }
            Command::Close => self.close(tag).await?,
            Command::Expunge { uids } => self.expunge(tag, uids).await?,
            Command::List {
                reference,
                pattern,
                lsub,
            } => {
                self.list(tag, reference, pattern, lsub).await?;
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
            Command::Fetch { set, items, uid } => self.fetch(tag, set, items, uid).await?,
            Command::Store {
                set,
                kind,
                flags,
                silent,
                uid,
            } => {
                self.store(tag, set, kind, flags, silent, uid).await?;
            }
            Command::Search { charset, keys, uid } => {
                self.search(tag, charset, keys, uid).await?;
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
            Command::Copy { set, mailbox, uid } => self.copy(tag, set, mailbox, uid, false).await?,
            Command::Move { set, mailbox, uid } => self.copy(tag, set, mailbox, uid, true).await?,
            Command::Create { mailbox } => self.create(tag, mailbox).await?,
            Command::Delete { mailbox } => self.delete(tag, mailbox).await?,
            Command::Rename { from, to } => self.rename(tag, from, to).await?,
            Command::Idle => self.idle(tag).await?,
            Command::Unsupported => {
                self.line(&format!("{tag} NO command not supported yet"))
                    .await?;
            }
        }
        Ok(Flow::Continue)
    }

    pub(crate) async fn ok(&mut self, tag: &str, what: &str) -> anyhow::Result<()> {
        self.line(&format!("{tag} OK {what} completed")).await
    }

    /// Answers NO for a refused change; anything else is a real failure.
    pub(crate) async fn refused(&mut self, tag: &str, error: MailError) -> anyhow::Result<()> {
        match error.refusal() {
            Some(why) => self.line(&format!("{tag} {}", refusal_text(why))).await,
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
        // is what stops STARTTLS command injection.
        self.decoder = Decoder::new(self.config.max_message_size);
        let stream = self.stream.take().context("connection is gone")?;
        self.stream = Some(stream.upgrade(&acceptor).await?);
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
        self.check_credentials(tag, user, password).await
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

    /// SASL PLAIN is `authzid NUL authcid NUL password`. Acting as another
    /// user is not supported, so authzid must be empty or match.
    async fn finish_plain(&mut self, tag: String, data: &[u8]) -> anyhow::Result<Flow> {
        let parts: Vec<&[u8]> = data.split(|&b| b == 0).collect();
        let parsed = match parts.as_slice() {
            [authz, user, password] => match (
                std::str::from_utf8(authz),
                std::str::from_utf8(user),
                std::str::from_utf8(password),
            ) {
                (Ok(authz), Ok(user), Ok(password)) if authz.is_empty() || authz == user => {
                    Some((user.to_owned(), password.to_owned()))
                }
                _ => None,
            },
            _ => None,
        };
        match parsed {
            Some((user, password)) => self.check_credentials(tag, user, password).await,
            None => {
                self.line(&format!(
                    "{tag} NO [AUTHENTICATIONFAILED] invalid credentials"
                ))
                .await?;
                Ok(Flow::Continue)
            }
        }
    }

    async fn check_credentials(
        &mut self,
        tag: String,
        user: String,
        password: String,
    ) -> anyhow::Result<Flow> {
        match self.mail.authenticate(&user, password).await {
            Ok(Some(account)) => {
                tracing::info!(peer = %self.peer, account = %account.id, "imap login");
                self.account = Some(account);
                let list = self.capabilities()?;
                self.line(&format!("{tag} OK [CAPABILITY {list}] logged in"))
                    .await?;
                Ok(Flow::Continue)
            }
            Ok(None) => {
                let login: String = user
                    .chars()
                    .take(128)
                    .flat_map(char::escape_debug)
                    .collect();
                tracing::info!(peer = %self.peer, %login, "imap login failed");
                self.auth_failures += 1;
                self.line(&format!(
                    "{tag} NO [AUTHENTICATIONFAILED] invalid credentials"
                ))
                .await?;
                if self.auth_failures >= MAX_AUTH_FAILURES {
                    self.line("* BYE too many failed logins").await?;
                    return Ok(Flow::Close);
                }
                Ok(Flow::Continue)
            }
            Err(error) => {
                tracing::error!(%error, "authentication failed");
                self.line(&format!("{tag} NO [UNAVAILABLE] try again later"))
                    .await?;
                Ok(Flow::Continue)
            }
        }
    }

    pub(crate) fn account(&self) -> anyhow::Result<Account> {
        self.account.clone().context("not authenticated")
    }

    async fn select(&mut self, tag: String, name: String, read_only: bool) -> anyhow::Result<()> {
        self.selected = None;
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox_by_path(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [NONEXISTENT] no such mailbox"))
                .await;
        };
        let rows = self.mail.messages(account.id, mailbox.id).await?;
        let keywords = keywords_of(&rows);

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
        self.line(&format!("* {} EXISTS", rows.len())).await?;
        self.line("* 0 RECENT").await?;
        if let Some(first) = rows.iter().position(|r| r.sys_flags & flags::SEEN == 0) {
            self.line(&format!("* OK [UNSEEN {}] first unseen", first + 1))
                .await?;
        }
        self.line(&format!(
            "* OK [UIDVALIDITY {}] stable",
            mailbox.uidvalidity
        ))
        .await?;
        self.line(&format!("* OK [UIDNEXT {}] next", mailbox.uid_next))
            .await?;
        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        self.selected = Some(Selected {
            mailbox,
            read_only,
            rows,
            keywords,
        });
        self.line(&format!("{tag} OK [{mode}] SELECT completed"))
            .await
    }

    /// Brings the session's view up to date, telling the client what changed.
    /// Removals go highest first so each sequence number is still correct
    /// when the client applies it.
    pub(crate) async fn sync(&mut self) -> anyhow::Result<()> {
        let account = self.account.as_ref().map(|a| a.id);
        let (Some(account), Some(selected)) = (account, self.selected.as_ref()) else {
            return Ok(());
        };
        let mailbox = selected.mailbox.id;
        let fresh = self.mail.messages(account, mailbox).await?;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };

        let by_uid: HashMap<u32, &MessageRow> = fresh.iter().map(|r| (r.uid, r)).collect();
        let mut lines: Vec<String> = selected.announce(&fresh).into_iter().collect();
        for (i, row) in selected.rows.iter().enumerate().rev() {
            if !by_uid.contains_key(&row.uid) {
                lines.push(format!("* {} EXPUNGE", i + 1));
            }
        }
        selected.rows.retain(|row| by_uid.contains_key(&row.uid));

        for (i, row) in selected.rows.iter_mut().enumerate() {
            let Some(current) = by_uid.get(&row.uid) else {
                continue;
            };
            if current.modseq != row.modseq {
                *row = (*current).clone();
                let list = encode::flag_list(&row_flags(row));
                lines.push(format!("* {} FETCH (FLAGS {list})", i + 1));
            }
        }

        let known = selected.rows.len();
        selected.rows = fresh;
        if selected.rows.len() != known {
            lines.push(format!("* {} EXISTS", selected.rows.len()));
            lines.push("* 0 RECENT".to_owned());
        }
        for line in lines {
            self.line(&line).await?;
        }
        Ok(())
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
        self.sync().await?;
        self.ok(&tag, "EXPUNGE").await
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
        let values: Vec<String> = items
            .iter()
            .map(|item| match item {
                StatusItem::Messages => format!("MESSAGES {}", mailbox.total),
                StatusItem::Recent => "RECENT 0".to_owned(),
                StatusItem::UidNext => format!("UIDNEXT {}", mailbox.uid_next),
                StatusItem::UidValidity => format!("UIDVALIDITY {}", mailbox.uidvalidity),
                StatusItem::Unseen => format!("UNSEEN {}", mailbox.unseen),
            })
            .collect();
        let mut out = b"* STATUS ".to_vec();
        encode::mailbox(&mut out, &mailbox.name);
        out.extend_from_slice(format!(" ({})\r\n", values.join(" ")).as_bytes());
        self.send(&out).await?;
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
            return self.line(&format!("{tag} BAD invalid keyword")).await;
        };
        if change.keywords.len() > rp_mail::MAX_KEYWORDS {
            let text = refusal_text(Refusal::TooManyKeywords);
            return self.line(&format!("{tag} {text}")).await;
        }
        let raw = Arc::new(message);
        let delivered = self
            .mail
            .append(&account, mailbox.id, raw, change.sys_flags, date)
            .await?;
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

    async fn store(
        &mut self,
        tag: String,
        set: NumSet,
        kind: StoreKind,
        flags: Flags,
        silent: bool,
        uid: bool,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return self.no_selected(&tag).await;
        };
        if selected.read_only {
            return self.line(&format!("{tag} NO mailbox is read-only")).await;
        }
        let indexes = selected.matching(&set, uid);
        let uids: Vec<u32> = indexes.iter().map(|&i| selected.rows[i].uid).collect();
        let op = match kind {
            StoreKind::Add => FlagOp::Add,
            StoreKind::Remove => FlagOp::Remove,
            StoreKind::Replace => FlagOp::Replace,
        };
        let Some(change) = flag_update(op, flags) else {
            return self.line(&format!("{tag} BAD invalid keyword")).await;
        };
        let mailbox = selected.mailbox.id;
        if let Err(error) = self
            .mail
            .update_flags(account.id, mailbox, uids, change)
            .await
        {
            return self.refused(&tag, error).await;
        }

        let fresh = self.mail.messages(account.id, mailbox).await?;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };
        let mut lines: Vec<String> = selected.announce(&fresh).into_iter().collect();
        for index in indexes {
            let row = &mut selected.rows[index];
            let Some(current) = fresh.iter().find(|r| r.uid == row.uid) else {
                continue;
            };
            *row = current.clone();
            if !silent {
                let list = encode::flag_list(&row_flags(row));
                let uid_item = if uid {
                    format!(" UID {}", row.uid)
                } else {
                    String::new()
                };
                lines.push(format!("* {} FETCH (FLAGS {list}{uid_item})", index + 1));
            }
        }
        for line in lines {
            self.line(&line).await?;
        }
        self.sync().await?;
        self.ok(&tag, "STORE").await
    }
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

/// IMAP mailbox patterns: `*` matches anything, `%` stops at the delimiter.
fn wildcard_match(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|i| wildcard_match(rest, &name[i..])),
        Some((b'%', rest)) => {
            let stop = name
                .iter()
                .position(|&b| b == DELIMITER as u8)
                .unwrap_or(name.len());
            (0..=stop).any(|i| wildcard_match(rest, &name[i..]))
        }
        Some((c, rest)) => name.first() == Some(c) && wildcard_match(rest, &name[1..]),
    }
}

/// Decodes a base64 SASL response; exposed for tests.
pub fn sasl_plain(user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{password}"))
}

#[cfg(test)]
mod tests;
