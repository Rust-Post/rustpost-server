//! IMAP server. The session loop is ours; parsing and encoding live in
//! `rm-imap-wire`, and all data access goes through `rm-mail`.

mod fetch;
mod search;

use anyhow::Context;
use base64::Engine;
use rm_core::flags;
use rm_imap_wire::decode::{Decoder, Event};
use rm_imap_wire::{Command, Flags, NumSet, StatusItem, StoreKind, Tagged, encode};
use rm_mail::{Account, FlagChange, FlagOp, Mail, Mailbox, MessageRow};
use rm_net::Stream;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const DELIMITER: char = '/';
const MAX_AUTH_FAILURES: u32 = 3;
const FLAGS: &str = "(\\Answered \\Flagged \\Deleted \\Seen \\Draft)";

#[derive(Clone)]
pub struct Config {
    pub max_message_size: u32,
    pub max_connections: usize,
    pub idle_timeout: Duration,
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
}

impl Selected {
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
    }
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
        }
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    pub(crate) async fn send(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        let stream = self.stream()?;
        stream.write_all(bytes).await?;
        Ok(())
    }

    async fn line(&mut self, text: &str) -> anyhow::Result<()> {
        let stream = self.stream()?;
        stream.write_all(text.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        Ok(())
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
        let mut list = String::from("IMAP4rev1 ID NAMESPACE UNSELECT SPECIAL-USE");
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
        let greeting = format!("* OK [CAPABILITY {}] RustMail ready", self.capabilities()?);
        self.line(&greeting).await?;
        self.flush().await?;

        let idle = self.config.idle_timeout;
        let mut chunk = vec![0; 64 * 1024];
        loop {
            while let Some(event) = self.decoder.next_event() {
                let flow = self.handle_event(event).await?;
                self.flush().await?;
                if matches!(flow, Flow::Close) {
                    let _ = self.stream()?.shutdown().await;
                    return Ok(());
                }
            }
            let read = timeout(idle, self.stream()?.read(&mut chunk)).await;
            let n = match read {
                Ok(result) => result?,
                Err(_) => {
                    self.line("* BYE idle timeout").await?;
                    self.flush().await?;
                    return Ok(());
                }
            };
            if n == 0 {
                return Ok(());
            }
            self.decoder.push(&chunk[..n]);
        }
    }

    async fn handle_event(&mut self, event: Event) -> anyhow::Result<Flow> {
        match event {
            Event::Command(Tagged { tag, command }) => return self.handle(tag, command).await,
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
            Event::Bad { tag } => self.line(&format!("{tag} BAD invalid command")).await?,
            Event::Malformed => self.line("* BAD invalid command").await?,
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
                | Command::Subscribe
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
            Command::Search { keys, uid } => self.search(tag, keys, uid).await?,
            Command::Id => {
                self.line("* ID (\"name\" \"RustMail\")").await?;
                self.ok(&tag, "ID").await?;
            }
            Command::Namespace => {
                let namespace = format!("* NAMESPACE ((\"\" \"{DELIMITER}\")) NIL NIL");
                self.line(&namespace).await?;
                self.ok(&tag, "NAMESPACE").await?;
            }
            // Every mailbox counts as subscribed for now.
            Command::Subscribe => self.ok(&tag, "done").await?,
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
                tracing::info!(peer = %self.peer, "imap login failed");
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
        let Some(mailbox) = self.mail.mailbox(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [TRYCREATE] no such mailbox"))
                .await;
        };
        let rows = self.mail.messages(account.id, mailbox.id).await?;

        self.line(&format!("* FLAGS {FLAGS}")).await?;
        self.line(&format!("* OK [PERMANENTFLAGS {FLAGS}] limited"))
            .await?;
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
        let mut lines = Vec::new();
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
                let list = encode::flag_list(row_flags(row));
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

    async fn list(
        &mut self,
        tag: String,
        reference: String,
        pattern: String,
        lsub: bool,
    ) -> anyhow::Result<()> {
        let command = if lsub { "LSUB" } else { "LIST" };
        if pattern.is_empty() && !lsub {
            self.line(&format!("* LIST (\\Noselect) \"{DELIMITER}\" \"\""))
                .await?;
            return self.ok(&tag, "LIST").await;
        }
        let account = self.account()?;
        let full = format!("{reference}{pattern}");
        for mailbox in self.mail.mailboxes(account.id).await? {
            if !wildcard_match(full.as_bytes(), mailbox.name.as_bytes()) {
                continue;
            }
            let special = match mailbox.role.as_deref() {
                Some("archive") => " \\Archive",
                Some("drafts") => " \\Drafts",
                Some("junk") => " \\Junk",
                Some("sent") => " \\Sent",
                Some("trash") => " \\Trash",
                _ => "",
            };
            let mut out =
                format!("* {command} (\\HasNoChildren{special}) \"{DELIMITER}\" ").into_bytes();
            encode::string(&mut out, &mailbox.name);
            out.extend_from_slice(b"\r\n");
            self.send(&out).await?;
        }
        self.ok(&tag, command).await
    }

    async fn status(
        &mut self,
        tag: String,
        name: String,
        items: Vec<StatusItem>,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(mailbox) = self.mail.mailbox(account.id, &name).await? else {
            return self.line(&format!("{tag} NO no such mailbox")).await;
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
        encode::string(&mut out, &mailbox.name);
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
        let Some(mailbox) = self.mail.mailbox(account.id, &name).await? else {
            return self
                .line(&format!("{tag} NO [TRYCREATE] no such mailbox"))
                .await;
        };
        let raw = Arc::new(message);
        let delivered = self
            .mail
            .append(&account, mailbox.id, raw, flags.sys, date)
            .await?;
        if flags.deleted {
            let change = FlagChange {
                op: FlagOp::Add,
                sys_flags: 0,
                deleted: true,
            };
            self.mail
                .store_flags(account.id, mailbox.id, vec![delivered.uid], change)
                .await?;
        }
        self.sync().await?;
        self.ok(&tag, "APPEND").await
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
        let change = FlagChange {
            op: match kind {
                StoreKind::Add => FlagOp::Add,
                StoreKind::Remove => FlagOp::Remove,
                StoreKind::Replace => FlagOp::Replace,
            },
            sys_flags: flags.sys,
            deleted: flags.deleted,
        };
        let mailbox = selected.mailbox.id;
        self.mail
            .store_flags(account.id, mailbox, uids.clone(), change)
            .await?;

        let fresh = self.mail.messages(account.id, mailbox).await?;
        let Some(selected) = self.selected.as_mut() else {
            return Ok(());
        };
        let mut lines = Vec::new();
        for index in indexes {
            let row = &mut selected.rows[index];
            let Some(current) = fresh.iter().find(|r| r.uid == row.uid) else {
                continue;
            };
            *row = current.clone();
            if !silent {
                let list = encode::flag_list(row_flags(row));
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
