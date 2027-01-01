//! SMTP: inbound on port 25 and authenticated submission on 587 and 465.
//!
//! Inbound, a 250 after DATA means the message is durable: the session
//! answers only once blob and metadata have both committed. Submission
//! hands the message to [`Mail::submit`], which queues it durably before
//! the 250; the queue then delivers local and remote recipients alike.
//!
//! Inbound mail passes through the [`rp_antispam::Filter`] when one is
//! configured: the client address is looked up in blocklists before the
//! first recipient is accepted, and the message is verified and scored
//! after DATA, before the reply, so mail that is refused is refused to the
//! sending server and never bounced later. Submission is never filtered.
//!
//! Blocked attachment types (docs/attachments.md) are checked inbound at
//! the end of DATA, after the spam filter, in the bytes that are stored
//! (rule 12), against the policy of every recipient's domain read again
//! then: a message the filter rejects is answered as spam, not for its
//! attachments. One transaction only holds recipients whose policies have
//! the same effect (rule 5), which [`TransactionPolicies`] decides.
//! Submission is checked by [`Mail::submit_from`] (rule 6).

use anyhow::Context;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_antispam::{Action, Checked, Client, Filter, Reason, Screening};
use rp_core::normalize_address;
use rp_mail::attachments::TransactionPolicies;
use rp_mail::sieve::{Inbound, InboundSource, SpamVerdict};
use rp_mail::spam::{PolicyFor, QuarantineNew, SpamRuntime};
use rp_mail::trace::{
    InboundOutcome, InboundTrace, RcptFate, TraceAuth, TraceClient, TraceTest, TraceVerdict,
};
use rp_mail::{Account, Mail, MailError, SubmitEnvelope, SubmitOrigin};
use rp_net::Stream;
use rp_net::access::{Access, Listener};
use rp_smtp_wire::{AuthMechanism, Command, DataDecoder, DataEvent, ParseError, parse_command};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_LINE: usize = 4096;
const READ_CHUNK: usize = 16 * 1024;
/// Failed logins before a submission session is closed.
const MAX_AUTH_FAILURES: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Port 25: mail for local users only, no authentication.
    Inbound,
    /// Ports 587 and 465 (RFC 6409, RFC 8314): authenticated users send to
    /// anyone. AUTH is only offered over TLS.
    Submission,
}

#[derive(Clone)]
pub struct Config {
    pub hostname: String,
    pub mode: Mode,
    /// TLS from the first byte (port 465) instead of STARTTLS.
    pub implicit_tls: bool,
    pub max_message_size: usize,
    pub max_recipients: usize,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    /// Failed logins, counted across connections and protocols, and the
    /// share of `max_connections` one client network may hold.
    pub access: Access,
    pub tls: Option<TlsAcceptor>,
    /// Sender verification and spam filtering for inbound mail. `None`,
    /// or a filter whose policy is switched off, accepts everything
    /// addressed to a local user.
    pub filter: Option<Arc<Filter>>,
    /// The content filter (docs/spam-engine.md), run after the inbound
    /// filter while that one is on. `None`: the inbound filter's verdict
    /// alone decides, as before the content filter existed.
    pub spam: Option<Arc<SpamRuntime>>,
}

impl Config {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            mode: Mode::Inbound,
            implicit_tls: false,
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            max_connections: 512,
            idle_timeout: Duration::from_secs(300),
            access: Access::default(),
            tls: None,
            filter: None,
            spam: None,
        }
    }

    /// Submission with STARTTLS (port 587); set `implicit_tls` for 465.
    pub fn submission(hostname: impl Into<String>, tls: TlsAcceptor) -> Self {
        Self {
            mode: Mode::Submission,
            tls: Some(tls),
            ..Self::new(hostname)
        }
    }
}

/// The most containers (multiparts and attached messages) a message may
/// have one inside another. Real mail stays far below: what nests most is a
/// chain of messages forwarded as attachments. Mail that does not come by
/// SMTP (IMAP APPEND, JMAP import) is not refused, so that a mailbox can be
/// migrated whole.
const MAX_MIME_DEPTH: usize = 32;
const TOO_DEEP: &str = "550 5.6.0 message nested too deeply";

/// Whether a message is past [`MAX_MIME_DEPTH`], or past what the parser
/// reads, where the depth cannot be known. Parsing a large hostile message
/// can take a second, so it runs off the async workers.
///
/// `raw` must be the bytes that are stored or sent, not those received: the
/// fields we add and remove on the way can change where a parser sees the
/// header end, and so what is structure and what is text.
async fn nested_too_deeply(raw: Arc<Vec<u8>>) -> Result<bool, tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || {
        rp_mime::container_depth(&raw).is_none_or(|depth| depth > MAX_MIME_DEPTH)
    })
    .await
}

/// Accepts connections until the listener fails.
pub async fn serve(listener: TcpListener, mail: Mail, config: Config) -> anyhow::Result<()> {
    if config.implicit_tls && config.tls.is_none() {
        anyhow::bail!("implicit TLS needs a certificate");
    }
    let slots = config.access.slots(
        {
            // Port 25 and the submission ports have shares of their own.
            match config.mode {
                Mode::Inbound => Listener::Smtp,
                Mode::Submission => Listener::Submission,
            }
        },
        config.max_connections,
    );
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting SMTP")?;
        let slot = match slots.admit(peer.ip()) {
            Ok(slot) => slot,
            Err(full) => {
                tracing::debug!(%peer, ?full, "smtp connection refused: no slot");
                // Said only where it can be read (not before TLS), and
                // without holding up the accept loop.
                if !config.implicit_tls {
                    let _ = tcp.try_write(b"421 4.3.2 too many connections\r\n");
                }
                continue;
            }
        };
        let (mail, config) = (mail.clone(), config.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let mut stream = Stream::Plain(tcp);
            if let (true, Some(acceptor)) = (config.implicit_tls, config.tls.as_ref()) {
                match timeout(config.idle_timeout, stream.upgrade(acceptor)).await {
                    Ok(Ok(tls)) => stream = tls,
                    _ => {
                        tracing::debug!(%peer, "TLS handshake failed");
                        return;
                    }
                }
            }
            let mut session = Session::new(stream, peer, mail, config);
            if let Err(error) = session.run().await {
                tracing::debug!(%peer, %error, "smtp session ended with error");
            }
        });
    }
}

struct Envelope {
    from: String,
    /// Inbound: the local accounts to deliver to.
    recipients: Vec<Account>,
    /// Inbound: the address each of `recipients` was first named by.
    addresses: Vec<String>,
    /// Submission: the addresses as given.
    rcpt_to: Vec<String>,
    /// Inbound: the attachment policies of the recipients (rule 5).
    policies: TransactionPolicies,
    /// The `SIZE=` of MAIL FROM, 0 when not given.
    declared_size: usize,
}

/// RFC 3463 X.2.2 is "a persistent transient failure": the user can make
/// room (docs/quota.md 4).
const MAILBOX_FULL: &str = "452 4.2.2 mailbox full";

struct Session {
    stream: Option<Stream>,
    peer: SocketAddr,
    mail: Mail,
    config: Config,
    buf: Vec<u8>,
    helo: Option<String>,
    envelope: Option<Envelope>,
    /// Submission: who logged in.
    account: Option<Account>,
    auth_failures: u32,
    /// Inbound: what the filter knows about the client address, once
    /// looked up.
    screening: Option<Arc<Screening>>,
}

enum Flow {
    Continue,
    Close,
}

impl Session {
    fn new(stream: Stream, peer: SocketAddr, mail: Mail, config: Config) -> Self {
        Self {
            stream: Some(stream),
            peer,
            mail,
            config,
            buf: Vec::new(),
            helo: None,
            envelope: None,
            account: None,
            auth_failures: 0,
            screening: None,
        }
    }

    /// The client's address; an IPv4 client on an IPv6 socket as IPv4.
    fn client_ip(&self) -> IpAddr {
        self.peer.ip().to_canonical()
    }

    /// The inbound filter, while its policy has it switched on. Asked at
    /// every use, so a change of settings applies to the next command.
    fn filter(&self) -> Option<Arc<Filter>> {
        self.config.filter.clone().filter(|f| f.enabled())
    }

    /// The administrator's entry for this client and the blocklists it is
    /// on. Looked up once per connection, and only while a filter is on.
    async fn screening(&mut self) -> Option<Arc<Screening>> {
        let filter = self.filter()?;
        if self.screening.is_none() {
            self.screening = Some(Arc::new(filter.screen(self.client_ip()).await));
        }
        self.screening.clone()
    }

    fn submission(&self) -> bool {
        self.config.mode == Mode::Submission
    }

    /// This session, for the message trace.
    fn trace_client(&self) -> TraceClient {
        TraceClient {
            ip: self.client_ip(),
            helo: self.helo.clone().unwrap_or_default(),
            tls: self.stream.as_ref().is_some_and(Stream::is_tls),
        }
    }

    /// Answers a recipient with a refusal and records it in the trace.
    async fn refuse_recipient(&mut self, to: &str, reason: &str, text: &str) -> anyhow::Result<()> {
        let from = self.envelope.as_ref().map(|e| e.from.clone());
        self.mail.trace_refused_recipient(
            &self.trace_client(),
            from.as_deref().unwrap_or_default(),
            to,
            None,
            reason,
            text,
        );
        self.reply(text).await
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    async fn reply(&mut self, text: &str) -> anyhow::Result<()> {
        // One write per reply: a client that starts TLS right after reading
        // "220 ready for TLS" must not find the CRLF arriving on its own
        // afterwards (openssl s_client -starttls fails exactly that way).
        let mut line = Vec::with_capacity(text.len() + 2);
        line.extend_from_slice(text.as_bytes());
        line.extend_from_slice(b"\r\n");
        tracing::debug!(peer = %self.peer, code = %reply_code(text), "smtp reply");
        let limit = Some(self.config.idle_timeout);
        let stream = self.stream()?;
        rp_net::within(limit, async {
            stream.write_all(&line).await?;
            stream.flush().await
        })
        .await?;
        Ok(())
    }

    /// Reads more bytes into the buffer. Returns false on EOF.
    async fn fill(&mut self) -> anyhow::Result<bool> {
        let idle = self.config.idle_timeout;
        let mut chunk = vec![0; READ_CHUNK];
        let n = timeout(idle, self.stream()?.read(&mut chunk))
            .await
            .context("idle timeout")??;
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(n > 0)
    }

    async fn read_line(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
        loop {
            if let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                return Ok(Some(self.buf.drain(..=end).collect()));
            }
            if self.buf.len() > MAX_LINE {
                self.reply("500 5.5.2 line too long").await?;
                return Ok(None);
            }
            if !self.fill().await? {
                return Ok(None);
            }
        }
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let greeting = format!("220 {} ESMTP RustPost", self.config.hostname);
        self.reply(&greeting).await?;
        while let Some(line) = self.read_line().await? {
            let parsed = parse_command(&line);
            if tracing::enabled!(tracing::Level::DEBUG) {
                let (verb, args) = match &parsed {
                    Ok(command) => command_summary(command),
                    // The line may be anything, even message text a client
                    // pipelined after a refused DATA: only its size is told.
                    Err(_) => ("<unrecognized>", format!("{} bytes", line.len())),
                };
                tracing::debug!(peer = %self.peer, verb, %args, "smtp command");
            }
            let flow = match parsed {
                Ok(command) => self.handle(command).await?,
                Err(ParseError::Unknown) => {
                    self.reply("500 5.5.1 command not recognized").await?;
                    Flow::Continue
                }
                Err(ParseError::Syntax(detail)) => {
                    tracing::debug!(peer = %self.peer, %detail, "smtp syntax error");
                    self.reply("501 5.5.4 syntax error").await?;
                    Flow::Continue
                }
            };
            if matches!(flow, Flow::Close) {
                break;
            }
        }
        if let Some(stream) = self.stream.as_mut() {
            let _ = rp_net::within(Some(self.config.idle_timeout), stream.shutdown()).await;
        }
        Ok(())
    }

    async fn handle(&mut self, command: Command) -> anyhow::Result<Flow> {
        match command {
            Command::Ehlo(host) => {
                self.helo = Some(host);
                self.envelope = None;
                let text = self.ehlo_reply()?;
                self.reply(&text).await?;
            }
            Command::Helo(host) => {
                self.helo = Some(host);
                self.envelope = None;
                let text = format!("250 {}", self.config.hostname);
                self.reply(&text).await?;
            }
            Command::Mail { from, size } => self.mail_from(from, size).await?,
            Command::Rcpt { to } => self.rcpt_to(to).await?,
            Command::Data => return self.data().await,
            Command::Rset => {
                self.envelope = None;
                self.reply("250 2.0.0 OK").await?;
            }
            Command::Noop => self.reply("250 2.0.0 OK").await?,
            Command::Quit => {
                self.reply("221 2.0.0 bye").await?;
                return Ok(Flow::Close);
            }
            Command::StartTls => return self.start_tls().await,
            Command::Auth { mechanism, initial } if self.submission() => {
                return self.auth(mechanism, initial).await;
            }
            Command::Auth { .. } => {
                // Port 25 takes no logins.
                self.reply("502 5.5.1 command not implemented").await?;
            }
            Command::NotImplemented(name) => {
                tracing::debug!(%name, "unsupported smtp command");
                self.reply("502 5.5.1 command not implemented").await?;
            }
        }
        Ok(Flow::Continue)
    }

    fn ehlo_reply(&mut self) -> anyhow::Result<String> {
        let tls_available = self.config.tls.is_some() && !self.stream()?.is_tls();
        let mut lines = vec![
            self.config.hostname.clone(),
            "PIPELINING".to_owned(),
            format!("SIZE {}", self.config.max_message_size),
            "8BITMIME".to_owned(),
            "ENHANCEDSTATUSCODES".to_owned(),
        ];
        if tls_available {
            lines.push("STARTTLS".to_owned());
        }
        // Not advertised before TLS, so no client is tempted to send a
        // password in the clear.
        if self.submission() && self.stream()?.is_tls() && self.account.is_none() {
            lines.push("AUTH PLAIN LOGIN".to_owned());
        }
        let last = lines.len() - 1;
        Ok(lines
            .iter()
            .enumerate()
            .map(|(i, line)| format!("250{}{line}", if i == last { ' ' } else { '-' }))
            .collect::<Vec<_>>()
            .join("\r\n"))
    }

    async fn mail_from(&mut self, from: String, size: usize) -> anyhow::Result<()> {
        if self.helo.is_none() {
            return self.reply("503 5.5.1 send EHLO first").await;
        }
        if self.envelope.is_some() {
            return self.reply("503 5.5.1 sender already given").await;
        }
        if size > self.config.max_message_size {
            return self.reply("552 5.3.4 message too large").await;
        }
        if self.submission() {
            let Some(account) = self.account.clone() else {
                return self.reply("530 5.7.0 authentication required").await;
            };
            // The envelope sender must be one of the user's addresses.
            let owner = match self.mail.lookup_recipient(&normalize_address(&from)).await {
                Ok(owner) => owner,
                Err(error) => {
                    tracing::error!(%error, "sender lookup failed");
                    return self.reply("451 4.3.0 temporary failure").await;
                }
            };
            if from.is_empty() || owner.is_none_or(|o| o.id != account.id) {
                tracing::info!(peer = %self.peer, login = %account.login, %from,
                    "refused sender not owned by the user");
                return self
                    .reply("553 5.7.1 sender address not owned by you")
                    .await;
            }
        }
        self.envelope = Some(Envelope {
            from,
            recipients: Vec::new(),
            addresses: Vec::new(),
            rcpt_to: Vec::new(),
            policies: TransactionPolicies::default(),
            declared_size: size,
        });
        self.reply("250 2.1.0 OK").await
    }

    async fn rcpt_to(&mut self, to: String) -> anyhow::Result<()> {
        let Some(count) = self
            .envelope
            .as_ref()
            .map(|e| e.recipients.len().max(e.rcpt_to.len()))
        else {
            return self.reply("503 5.5.1 send MAIL first").await;
        };
        if count >= self.config.max_recipients {
            return self.reply("452 4.5.3 too many recipients").await;
        }
        if self.submission() {
            return self.submission_rcpt(to).await;
        }
        if let Some(screening) = self.screening().await
            && let Some(text) = screening.refusal()
        {
            tracing::info!(peer = %self.peer, reply = %text, "refused client");
            let reason = if screening.rule.is_some() {
                "blocked"
            } else {
                "dnsbl"
            };
            return self.refuse_recipient(&to, reason, &text).await;
        }
        let address = normalize_address(&to);
        let local = match self.mail.is_local_domain(&address).await {
            Ok(local) => local,
            Err(error) => {
                tracing::error!(%error, "recipient domain lookup failed");
                return self.reply("451 4.3.0 temporary failure").await;
            }
        };
        if !local {
            return self
                .refuse_recipient(&to, "relay_denied", "550 5.7.1 relaying denied")
                .await;
        }
        match self.mail.lookup_recipient(&address).await {
            Ok(Some(account)) => {
                let (known, declared) = self.envelope.as_ref().map_or((false, 0), |e| {
                    let known = e.recipients.iter().any(|a| a.id == account.id);
                    (known, e.declared_size)
                });
                // An account with no room for the declared size, or for
                // one octet, waits (docs/quota.md 1, rule 4). The quota is
                // read here and not kept: what DATA stores is decided again
                // there, and past this point the message is never lost.
                // It comes before the attachment policy, which a recipient
                // admitted records for the whole transaction: one refused
                // for room must not set the policy the others must share
                // (docs/attachments.md rule 5).
                if !known {
                    match self.mail.quota(account.id).await {
                        Ok(quota) if !quota.fits(declared.max(1) as u64) => {
                            return self
                                .refuse_recipient(&to, "mailbox_full", MAILBOX_FULL)
                                .await;
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::error!(%error, "quota lookup failed");
                            return self.reply("451 4.3.0 temporary failure").await;
                        }
                    }
                }
                // The policy of the domain as written, not the account's
                // (rule 5); one that differs waits for another transaction.
                let domain = rp_core::domain_of(&address).unwrap_or_default();
                let policy = match self.mail.attachment_policy_of(domain).await {
                    Ok(policy) => policy,
                    Err(error) => {
                        tracing::error!(%error, "attachment policy lookup failed");
                        return self.reply("451 4.3.0 temporary failure").await;
                    }
                };
                let admitted = self
                    .envelope
                    .as_mut()
                    .is_some_and(|e| e.policies.admit(domain, &policy));
                if !admitted {
                    return self
                        .reply("452 4.5.3 send this recipient in another message")
                        .await;
                }
                if let Some(envelope) = self.envelope.as_mut() {
                    // Two aliases of one account get one copy.
                    if !envelope.recipients.iter().any(|a| a.id == account.id) {
                        envelope.recipients.push(account);
                        envelope.addresses.push(address);
                    }
                }
                self.reply("250 2.1.5 OK").await
            }
            Ok(None) => {
                self.refuse_recipient(&to, "unknown_recipient", "550 5.1.1 unknown recipient")
                    .await
            }
            Err(error) => {
                tracing::error!(%error, "recipient lookup failed");
                self.reply("451 4.3.0 temporary failure").await
            }
        }
    }

    async fn data(&mut self) -> anyhow::Result<Flow> {
        let ready = self
            .envelope
            .as_ref()
            .is_some_and(|e| !e.recipients.is_empty() || !e.rcpt_to.is_empty());
        if !ready {
            self.reply("503 5.5.1 send RCPT first").await?;
            return Ok(Flow::Continue);
        }
        self.reply("354 end data with <CRLF>.<CRLF>").await?;

        let mut decoder = DataDecoder::new(self.config.max_message_size);
        loop {
            let event = decoder.push(&self.buf);
            match event {
                DataEvent::NeedMore => {
                    self.buf.clear();
                    if !self.fill().await? {
                        return Ok(Flow::Close);
                    }
                }
                DataEvent::BareLineEnding => {
                    tracing::warn!(peer = %self.peer, "bare line ending in DATA");
                    self.reply("554 5.6.0 bare CR or LF is not allowed").await?;
                    return Ok(Flow::Close);
                }
                DataEvent::Complete {
                    consumed,
                    too_large,
                } => {
                    self.buf.drain(..consumed);
                    let envelope = self.envelope.take();
                    if too_large {
                        self.reply("552 5.3.4 message too large").await?;
                    } else if let Some(envelope) = envelope {
                        self.finish_message(envelope, decoder.into_message())
                            .await?;
                    }
                    return Ok(Flow::Continue);
                }
            }
        }
    }

    async fn finish_message(&mut self, envelope: Envelope, body: Vec<u8>) -> anyhow::Result<()> {
        if self.submission() {
            return self.finish_submission(envelope, body).await;
        }
        let trace_id = rp_mail::trace::new_trace_id();
        let Some(filter) = self.filter() else {
            let raw = Arc::new(self.with_trace_headers(&envelope.from, "", &body)?);
            let deliveries = envelope
                .recipients
                .iter()
                .map(|_| Delivery::stored(raw.clone(), None, false))
                .collect();
            return self
                .deliver_all(&envelope, &body, &trace_id, None, deliveries, None)
                .await;
        };
        let checked = self.filtered(&filter, &envelope.from, &body).await;
        let verdict = trace_verdict(&filter, &checked.verdict);
        if checked.verdict.action == Action::Reject {
            let (reason, text) = match checked.verdict.reason {
                Some(Reason::DmarcReject) => (
                    "dmarc",
                    format!(
                        "550 5.7.1 rejected by the DMARC policy of {}",
                        header_safe(&checked.verdict.auth.dmarc.domain)
                    ),
                ),
                Some(Reason::Blocked) => (
                    "blocked",
                    "550 5.7.1 sender is blocked by this server".to_owned(),
                ),
                Some(Reason::Dnsbl) => (
                    "dnsbl",
                    format!(
                        "550 5.7.1 sender is listed in {}",
                        header_safe(checked.verdict.dnsbl.as_deref().unwrap_or("a blocklist"))
                    ),
                ),
                _ => ("spam", "550 5.7.1 message refused as spam".to_owned()),
            };
            let outcome = InboundOutcome::Rejected {
                reason,
                reply: text.clone(),
            };
            self.mail.trace_inbound(self.inbound_trace(
                &envelope,
                &body,
                &trace_id,
                Some(verdict),
                outcome,
                Vec::new(),
            ));
            return self.reply(&text).await;
        }
        match self.config.spam.clone() {
            Some(runtime) => {
                self.finish_with_engine(
                    envelope, body, trace_id, &filter, checked, verdict, &runtime,
                )
                .await
            }
            None => {
                let junk = checked.verdict.action == Action::Junk;
                let scoring = &filter.config().scoring;
                let spam = spam_verdict(
                    &checked.verdict,
                    scoring.junk_threshold,
                    scoring.reject_threshold,
                );
                let raw = Arc::new(self.with_trace_headers(
                    &envelope.from,
                    &checked.headers,
                    &checked.message,
                )?);
                let deliveries = envelope
                    .recipients
                    .iter()
                    .map(|_| Delivery::stored(raw.clone(), Some(spam.clone()), junk))
                    .collect();
                self.deliver_all(&envelope, &body, &trace_id, Some(verdict), deliveries, None)
                    .await
            }
        }
    }

    /// The content filter's part (docs/spam-engine.md 6): analyzes the
    /// message, decides per recipient, writes each recipient group's
    /// header fields, quarantines or delivers.
    #[allow(clippy::too_many_arguments)]
    async fn finish_with_engine(
        &mut self,
        envelope: Envelope,
        body: Vec<u8>,
        trace_id: String,
        filter: &Filter,
        checked: Checked,
        mut verdict: TraceVerdict,
        runtime: &SpamRuntime,
    ) -> anyhow::Result<()> {
        let started = std::time::Instant::now();
        let scoring = filter.policy().scoring.clone();
        let recipients: Vec<rp_spam::Recipient> = envelope
            .recipients
            .iter()
            .zip(&envelope.addresses)
            .map(|(account, rcpt)| rp_spam::Recipient {
                address: normalize_address(rcpt),
                domain: rp_core::domain_of(rcpt)
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                account: Some(account.id.to_string()),
                org: Some(account.org_id.to_string()),
            })
            .collect();
        let request = rp_spam::Request {
            raw: Arc::new(body.clone()),
            envelope: rp_spam::Envelope {
                client_ip: Some(self.client_ip()),
                helo: self.helo.clone().unwrap_or_default(),
                mail_from: envelope.from.clone(),
                recipients: recipients.clone(),
                queue_id: trace_id.clone(),
                hostname: self.config.hostname.clone(),
            },
            auth: checked.verdict.auth.clone(),
            authenticated_domain: None,
            local_domains: runtime.local_domains(),
            purpose: rp_spam::Purpose::Delivery,
        };
        let analysis = runtime.engine.analyze(request).await;
        let settings = analysis.settings.clone();
        let policy_for: Vec<PolicyFor> = envelope
            .recipients
            .iter()
            .zip(&recipients)
            .map(|(account, r)| PolicyFor {
                account: Some(account.id),
                domain: r.domain.clone(),
            })
            .collect();
        let policies = self
            .mail
            .spam_policies(
                runtime,
                &settings,
                scoring.junk_threshold,
                scoring.reject_threshold,
                &policy_for,
            )
            .await;
        let evaluation = rp_spam::evaluate(&analysis, &checked.verdict, &policies);
        verdict.engine = Some(evaluation.trace(&analysis, &envelope.addresses));
        // The trace's score and action are the decision's: the highest
        // total and the strictest disposition over the recipients.
        if let Some(top) = evaluation
            .recipients
            .iter()
            .map(|r| r.decision.total)
            .reduce(f64::max)
        {
            verdict.score = top;
        }
        if let Some(worst) = (0..recipients.len())
            .map(|at| evaluation.disposition(at))
            .max()
        {
            verdict.action = match worst {
                rp_spam::Disposition::Inbox => "accept",
                rp_spam::Disposition::Junk => "junk",
                rp_spam::Disposition::Quarantine => "quarantine",
                rp_spam::Disposition::Reject => "reject",
            }
            .into();
        }
        let metrics = runtime.metrics();
        tracing::info!(
            peer = %self.peer,
            mode = settings.mode.as_str(),
            elapsed_ms = analysis.elapsed.as_millis() as u64,
            dispositions = %(0..recipients.len())
                .map(|at| evaluation.disposition(at).as_str())
                .collect::<Vec<_>>()
                .join(","),
            scores = %evaluation
                .recipients
                .iter()
                .map(|r| format!("{:.1}", r.decision.total))
                .collect::<Vec<_>>()
                .join(","),
            "content verdict"
        );
        if let Some(&at) = evaluation.disagreements().first() {
            metrics.disagreement();
            let result = &evaluation.recipients[at];
            if let Some(shadow) = &result.shadow {
                let (native, rspamd) = match shadow.side {
                    rp_spam::Side::Rspamd => (&result.decision, &shadow.decision),
                    _ => (&shadow.decision, &result.decision),
                };
                let primary = match settings.primary {
                    rp_spam::settings::Primary::Native => "native",
                    rp_spam::settings::Primary::Rspamd => "rspamd",
                };
                let strongest = |c: &rp_spam::ContentScore| {
                    c.counted()
                        .take(10)
                        .map(|s| serde_json::json!({ "rule": s.rule, "score": s.score }))
                        .collect::<Vec<_>>()
                };
                let (native_content, rspamd_content) = match shadow.side {
                    rp_spam::Side::Rspamd => (&result.content, &shadow.content),
                    _ => (&shadow.content, &result.content),
                };
                self.mail
                    .record_disagreement(rp_store::DisagreementRecord {
                        id: rp_mail::trace::new_trace_id(),
                        trace_id: Some(trace_id.clone()),
                        occurred_at: unix_now(),
                        sender: normalize_address(&envelope.from),
                        subject: Some(analysis.view.subject.chars().take(200).collect()),
                        native: native.disposition.as_str().into(),
                        rspamd: rspamd.disposition.as_str().into(),
                        native_score: native.total,
                        rspamd_score: rspamd.total,
                        primary: primary.into(),
                        detail: serde_json::json!({
                            "native": strongest(native_content),
                            "rspamd": strongest(rspamd_content),
                            "rcpt": envelope.addresses.get(at),
                        })
                        .to_string(),
                    })
                    .await;
            }
        }
        if evaluation.plan.tempfail {
            metrics.message("tempfail", started.elapsed());
            verdict.action = "tempfail".into();
            let text = "451 4.7.1 content filter unavailable, try again later";
            let outcome = InboundOutcome::Stored {
                junk: false,
                delivered: 0,
                reply: text.into(),
                fates: Vec::new(),
            };
            self.mail.trace_inbound(self.inbound_trace(
                &envelope,
                &body,
                &trace_id,
                Some(verdict),
                outcome,
                Vec::new(),
            ));
            return self.reply(text).await;
        }
        if evaluation.refused() {
            metrics.message(rp_spam::Disposition::Reject.as_str(), started.elapsed());
            let text = "550 5.7.1 message refused as spam";
            let outcome = InboundOutcome::Rejected {
                reason: "content",
                reply: text.into(),
            };
            self.mail.trace_inbound(self.inbound_trace(
                &envelope,
                &body,
                &trace_id,
                Some(verdict),
                outcome,
                Vec::new(),
            ));
            return self.reply(text).await;
        }
        let message = if settings.headers.strip_incoming {
            let (stripped, removed) = rp_spam::headers::strip_incoming(&checked.message);
            if removed > 0 {
                tracing::info!(peer = %self.peer, removed, "removed incoming spam header fields");
            }
            stripped
        } else {
            checked.message.clone()
        };
        let auth_tests: Vec<&str> = checked.verdict.tests.iter().map(|t| t.name()).collect();
        // One copy per set of header fields, within a memory budget; past
        // it, recipients with the same disposition share one copy.
        let mut copies: Vec<(String, rp_spam::Disposition, Arc<Vec<u8>>)> = Vec::new();
        let mut deliveries = Vec::with_capacity(recipients.len());
        let mut worst = rp_spam::Disposition::Inbox;
        for at in 0..recipients.len() {
            let Some(decision) = evaluation.effective(at) else {
                continue;
            };
            worst = worst.max(decision.disposition);
            let content = evaluation.recipients.get(at).map(|r| &r.content);
            let mut added = checked.authentication_results.clone();
            let allowed = checked
                .verdict
                .sender_rule
                .as_ref()
                .filter(|rule| rule.action == Action::Accept)
                .map(|rule| rule.kind);
            added.push_str(&rp_spam::headers::render(
                &decision,
                content,
                &auth_tests,
                allowed,
                &settings.headers,
            ));
            // The copy this recipient received, for its reports
            // (docs/spam-engine.md 5, "reputation").
            if let Some(field) = rp_spam::reputation::copy_field(&analysis, at) {
                added.push_str(&field);
            }
            let keys: Vec<(&str, rp_spam::Disposition)> =
                copies.iter().map(|(h, d, _)| (h.as_str(), *d)).collect();
            let raw = match choose_copy(&keys, &added, decision.disposition, message.len()) {
                Some(at) => copies[at].2.clone(),
                None => {
                    let raw =
                        Arc::new(self.with_trace_headers(&envelope.from, &added, &message)?);
                    copies.push((added, decision.disposition, raw.clone()));
                    raw
                }
            };
            let spam = spam_verdict(
                &engine_verdict(&checked.verdict, &decision),
                decision.policy.junk_threshold,
                decision.policy.reject_threshold,
            );
            deliveries.push(match decision.disposition {
                rp_spam::Disposition::Quarantine => Delivery {
                    raw,
                    verdict: Some(spam),
                    junk: true,
                    quarantine: Some((decision.total, decision.reason)),
                },
                disposition => {
                    Delivery::stored(raw, Some(spam), disposition != rp_spam::Disposition::Inbox)
                }
            });
        }
        let decided = Decided {
            metrics: metrics.clone(),
            disposition: worst.as_str(),
            started,
        };
        self.deliver_all(
            &envelope,
            &body,
            &trace_id,
            Some(verdict),
            deliveries,
            Some(decided),
        )
        .await
    }

    /// The trace of an inbound message.
    fn inbound_trace<'a>(
        &self,
        envelope: &'a Envelope,
        body: &'a [u8],
        trace_id: &str,
        verdict: Option<TraceVerdict>,
        outcome: InboundOutcome,
        filters: Vec<rp_mail::sieve::FilterTrace>,
    ) -> InboundTrace<'a> {
        InboundTrace {
            id: Some(trace_id.to_owned()),
            client: self.trace_client(),
            sender: &envelope.from,
            recipients: &envelope.addresses,
            org: envelope.recipients.first().map(|a| a.org_id),
            raw: body,
            verdict,
            outcome,
            filters,
        }
    }

    /// Quarantines and delivers, one entry of `deliveries` per recipient,
    /// and answers the client. With `per_rcpt` the trace records each
    /// recipient's own fate.
    async fn deliver_all(
        &mut self,
        envelope: &Envelope,
        body: &[u8],
        trace_id: &str,
        verdict: Option<TraceVerdict>,
        deliveries: Vec<Delivery>,
        decided: Option<Decided>,
    ) -> anyhow::Result<()> {
        // The content filter decided per recipient: the trace records each
        // recipient's own fate.
        let per_rcpt = decided.is_some();
        let message_junk = deliveries.iter().any(|d| d.junk);
        let stored = |delivered, reply: &str, fates: Vec<RcptFate>| InboundOutcome::Stored {
            junk: message_junk,
            delivered,
            reply: reply.to_owned(),
            fates: if per_rcpt { fates } else { Vec::new() },
        };
        fn inbound<'a>(from: &'a str, rcpt: &'a str, delivery: &'a Delivery) -> Inbound<'a> {
            Inbound {
                raw: delivery.raw.clone(),
                envelope_from: from,
                rcpt,
                source: InboundSource::Smtp,
                verdict: delivery.verdict.as_ref(),
                trace: None,
            }
        }
        // How deep the message nests, whatever the policies below are (they
        // can be off), and like them in the bytes that are stored.
        if let Some(first) = deliveries.first() {
            let outcome = match nested_too_deeply(first.raw.clone()).await {
                Ok(false) => None,
                Ok(true) => {
                    tracing::info!(peer = %self.peer, reply = TOO_DEEP, "refused for its structure");
                    let outcome = InboundOutcome::Rejected {
                        reason: "structure",
                        reply: TOO_DEEP.to_owned(),
                    };
                    Some((TOO_DEEP, outcome))
                }
                Err(error) => {
                    tracing::error!(%error, "structure check failed");
                    let text = "451 4.3.0 temporary failure";
                    let outcome = InboundOutcome::Deferred {
                        cause: "structure_check_failed",
                        reply: text.to_owned(),
                    };
                    Some((text, outcome))
                }
            };
            if let Some((text, outcome)) = outcome {
                self.mail.trace_inbound(self.inbound_trace(
                    envelope,
                    body,
                    trace_id,
                    verdict,
                    outcome,
                    Vec::new(),
                ));
                return self.reply(text).await;
            }
        }
        // Blocked attachment types, by every recipient's policy read now
        // (docs/attachments.md rule 5), in the bytes that are stored: the
        // filter's and the trace fields are part of them (rule 12). After
        // the content filter, so a message it refuses is answered as spam;
        // before quarantine, which would hold a message no recipient may
        // get. Every copy has the same parts; only their header fields
        // differ.
        if let Some(first) = deliveries.first() {
            let refusal = match self
                .mail
                .attachment_policies(&envelope.policies.domains())
                .await
            {
                Ok(policies) => {
                    self.mail
                        .attachment_refusal(first.raw.clone(), policies.into_values().collect())
                        .await
                }
                Err(error) => Err(error),
            };
            match refusal {
                Ok(None) => {}
                Ok(Some(refusal)) => {
                    let text = format!("550 5.7.1 {}", refusal.ascii_text());
                    tracing::info!(peer = %self.peer, reply = %text, "refused for an attachment");
                    let outcome = InboundOutcome::Rejected {
                        reason: "attachment",
                        reply: text.clone(),
                    };
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        outcome,
                        Vec::new(),
                    ));
                    return self.reply(&text).await;
                }
                Err(error) => {
                    tracing::error!(%error, "attachment check failed");
                    let text = "451 4.3.0 temporary failure";
                    let outcome = InboundOutcome::Deferred {
                        cause: "attachment_check_failed",
                        reply: text.to_owned(),
                    };
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        outcome,
                        Vec::new(),
                    ));
                    return self.reply(text).await;
                }
            }
        }
        // Plan every recipient first (reads only): if every filter refuses,
        // the message is refused at DATA (docs/sieve.md 3.3, 3.7).
        let mut plans = Vec::with_capacity(deliveries.len());
        for ((account, rcpt), delivery) in envelope
            .recipients
            .iter()
            .zip(&envelope.addresses)
            .zip(&deliveries)
        {
            if delivery.quarantine.is_some() {
                plans.push(None);
                continue;
            }
            match self
                .mail
                .plan_delivery(account, &inbound(&envelope.from, rcpt, delivery))
                .await
            {
                Ok(plan) => plans.push(Some(plan)),
                Err(error) => {
                    tracing::error!(%error, account = %account.id, "planning delivery failed");
                    let text = "451 4.3.0 temporary failure";
                    let fates = vec![RcptFate::Deferred; deliveries.len()];
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        stored(0, text, fates),
                        Vec::new(),
                    ));
                    return self.reply(text).await;
                }
            }
        }
        let planned: Vec<&rp_mail::sieve::DeliveryPlan> = plans.iter().flatten().collect();
        if planned.len() == plans.len()
            && let Some(first) = planned.first().and_then(|p| p.reject.clone())
            && planned.iter().all(|p| p.reject.is_some())
        {
            let text = format!("550 5.7.1 {}", first.smtp_text());
            tracing::info!(peer = %self.peer, reply = %text, "refused by the recipients' filters");
            let filters = planned
                .iter()
                .zip(&envelope.addresses)
                .map(|(plan, rcpt)| plan.refused_trace(rcpt))
                .collect();
            let outcome = InboundOutcome::Rejected {
                reason: "sieve",
                reply: text.clone(),
            };
            self.mail.trace_inbound(
                self.inbound_trace(envelope, body, trace_id, verdict, outcome, filters),
            );
            return self.reply(&text).await;
        }
        // When no recipient can take the message, because each one's
        // filters refuse it or would store it in a mailbox now too full
        // for it, the sender tries again later; when one can, every
        // recipient gets it (docs/quota.md 1, rules 4 and 6). A copy held
        // in quarantine is not in a mailbox: its recipient takes it.
        let mut full = false;
        let mut takes = false;
        for ((account, plan), delivery) in envelope.recipients.iter().zip(&plans).zip(&deliveries) {
            let Some(plan) = plan else {
                takes = true;
                continue;
            };
            if plan.reject.is_some() {
                continue;
            }
            if plan.targets.is_empty() {
                // Discarded or only redirected: nothing to store.
                takes = true;
                continue;
            }
            match self.mail.quota(account.id).await {
                Ok(quota) if quota.fits(delivery.raw.len() as u64) => takes = true,
                Ok(_) => full = true,
                Err(error) => {
                    tracing::error!(%error, account = %account.id, "quota lookup failed");
                    let text = "451 4.3.0 temporary failure";
                    let fates = vec![RcptFate::Deferred; deliveries.len()];
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        stored(0, text, fates),
                        Vec::new(),
                    ));
                    return self.reply(text).await;
                }
            }
        }
        if full && !takes {
            tracing::info!(peer = %self.peer, reply = MAILBOX_FULL, "no recipient has room");
            let outcome = InboundOutcome::Rejected {
                reason: "mailbox_full",
                reply: MAILBOX_FULL.to_owned(),
            };
            self.mail.trace_inbound(self.inbound_trace(
                envelope,
                body,
                trace_id,
                verdict,
                outcome,
                Vec::new(),
            ));
            return self.reply(MAILBOX_FULL).await;
        }
        // Quarantine first: if it fails nothing was delivered yet.
        let mut fates = vec![RcptFate::Deferred; deliveries.len()];
        let settings = self.config.spam.as_ref().map(|r| r.engine.settings().0);
        for (at, delivery) in deliveries.iter().enumerate() {
            let Some((score, reason)) = delivery.quarantine else {
                continue;
            };
            let (Some(account), Some(rcpt), Some(settings)) = (
                envelope.recipients.get(at),
                envelope.addresses.get(at),
                settings.as_ref(),
            ) else {
                continue;
            };
            let held = self
                .mail
                .quarantine_message(
                    settings,
                    QuarantineNew {
                        org: account.org_id,
                        account: account.id,
                        rcpt,
                        sender: &envelope.from,
                        subject: rp_mime::header_values(body, "Subject").into_iter().next(),
                        score,
                        reason,
                        trace_id: Some(trace_id.to_owned()),
                        raw: delivery.raw.clone(),
                    },
                )
                .await;
            match held {
                Ok(_) => fates[at] = RcptFate::Quarantined,
                Err(error) => {
                    tracing::error!(%error, account = %account.id, "quarantine failed");
                    let text = "451 4.3.0 temporary failure";
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        stored(0, text, fates),
                        Vec::new(),
                    ));
                    return self.reply(text).await;
                }
            }
        }
        let mut filters = Vec::with_capacity(plans.len());
        let mut done = 0;
        for (at, plan) in plans.into_iter().enumerate() {
            let Some(plan) = plan else { continue };
            let (account, rcpt, delivery) = (
                &envelope.recipients[at],
                &envelope.addresses[at],
                &deliveries[at],
            );
            // A retry after this may duplicate mail for earlier recipients.
            // That is the accepted cost of never losing a message.
            match self
                .mail
                .execute_delivery(account, &inbound(&envelope.from, rcpt, delivery), plan)
                .await
            {
                Ok(outcome) => {
                    // Categories for mail that did not go to Junk
                    // (docs/classify.md); a queue row, nothing more.
                    if !delivery.junk
                        && let Some(spam) = &self.config.spam
                    {
                        let emails: Vec<_> = outcome.stored.iter().map(|d| d.email_id).collect();
                        // Never holds the reply up for long: the
                        // categories are a nicety, the mail is stored.
                        let queued = self.mail.queue_for_categories(spam, account.id, &emails);
                        if tokio::time::timeout(CATEGORY_QUEUE_TIMEOUT, queued)
                            .await
                            .is_err()
                        {
                            tracing::warn!(account = %account.id, "queueing for categories timed out");
                        }
                    }
                    filters.push(outcome.trace);
                    fates[at] = RcptFate::Stored {
                        junk: delivery.junk,
                    };
                    done += 1;
                }
                Err(error) => {
                    tracing::error!(%error, account = %account.id, "delivery failed");
                    let text = "451 4.3.0 temporary failure";
                    self.mail.trace_inbound(self.inbound_trace(
                        envelope,
                        body,
                        trace_id,
                        verdict,
                        stored(done, text, fates),
                        filters,
                    ));
                    return self.reply(text).await;
                }
            }
        }
        tracing::info!(
            peer = %self.peer,
            recipients = envelope.recipients.len(),
            size = body.len(),
            junk = message_junk,
            "message accepted"
        );
        let text = "250 2.0.0 message accepted";
        // Counted only once the message is the server's: a 4xx is retried
        // and would count again.
        if let Some(decided) = decided {
            decided
                .metrics
                .message(decided.disposition, decided.started.elapsed());
        }
        self.mail.trace_inbound(self.inbound_trace(
            envelope,
            body,
            trace_id,
            verdict,
            stored(envelope.recipients.len(), text, fates),
            filters,
        ));
        self.reply(text).await
    }

    /// Runs the inbound filter and logs its verdict.
    async fn filtered(&mut self, filter: &Filter, from: &str, body: &[u8]) -> Checked {
        let screening = self.screening().await;
        let helo = self.helo.clone().unwrap_or_default();
        let client = Client {
            ip: self.client_ip(),
            helo: &helo,
            mail_from: from,
            screening: screening.as_deref(),
        };
        let checked = filter.check(&client, body).await;
        let verdict = &checked.verdict;
        tracing::info!(
            peer = %self.peer,
            from = %header_safe(from),
            action = verdict.action.as_str(),
            reason = verdict.reason.map(Reason::as_str),
            score = verdict.score,
            tests = %verdict.test_names(),
            spf = verdict.auth.spf.result.as_str(),
            dkim = verdict.auth.dkim_pass(),
            dmarc = verdict.auth.dmarc.result.as_str(),
            "inbound verdict"
        );
        checked
    }

    /// Puts the trace fields, then `added` (complete header fields of our
    /// own), in front of the message.
    fn with_trace_headers(
        &mut self,
        from: &str,
        added: &str,
        body: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let date = OffsetDateTime::now_utc().format(&Rfc2822)?;
        let protocol = if self.stream()?.is_tls() {
            "ESMTPS"
        } else {
            "ESMTP"
        };
        let helo = header_safe(self.helo.as_deref().unwrap_or("unknown"));
        let from = header_safe(from);
        let mut raw = format!(
            "Return-Path: <{from}>\r\nReceived: from {helo} ([{}])\r\n\tby {} with {protocol}; {date}\r\n",
            self.peer.ip(),
            self.config.hostname,
        )
        .into_bytes();
        raw.extend_from_slice(added.as_bytes());
        raw.extend_from_slice(body);
        Ok(raw)
    }

    async fn start_tls(&mut self) -> anyhow::Result<Flow> {
        let Some(acceptor) = self.config.tls.clone() else {
            self.reply("502 5.5.1 STARTTLS not available").await?;
            return Ok(Flow::Continue);
        };
        if self.stream()?.is_tls() {
            self.reply("503 5.5.1 already using TLS").await?;
            return Ok(Flow::Continue);
        }
        // Bytes sent before the handshake must not run inside the TLS
        // session: that is the STARTTLS command injection attack.
        if !self.buf.is_empty() {
            self.reply("554 5.5.1 pipelined data after STARTTLS")
                .await?;
            return Ok(Flow::Close);
        }
        self.reply("220 2.0.0 ready for TLS").await?;
        let stream = self.stream.take().context("connection is gone")?;
        let upgraded = timeout(self.config.idle_timeout, stream.upgrade(&acceptor))
            .await
            .context("TLS handshake timed out")??;
        self.stream = Some(upgraded);
        self.helo = None;
        self.envelope = None;
        self.account = None;
        Ok(Flow::Continue)
    }

    async fn submission_rcpt(&mut self, to: String) -> anyhow::Result<()> {
        let to = to.trim().to_owned();
        if !rp_mail::valid_address(&to) {
            return self.reply("553 5.1.3 invalid recipient address").await;
        }
        let address = normalize_address(&to);
        // Local recipients must exist; telling the user now beats a bounce.
        match self.mail.is_local_domain(&address).await {
            Ok(true) => match self.mail.lookup_recipient(&address).await {
                Ok(Some(_)) => {}
                Ok(None) => return self.reply("550 5.1.1 unknown recipient").await,
                Err(error) => {
                    tracing::error!(%error, "recipient lookup failed");
                    return self.reply("451 4.3.0 temporary failure").await;
                }
            },
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, "recipient domain lookup failed");
                return self.reply("451 4.3.0 temporary failure").await;
            }
        }
        if let Some(envelope) = self.envelope.as_mut()
            && !envelope.rcpt_to.iter().any(|r| r.eq_ignore_ascii_case(&to))
        {
            envelope.rcpt_to.push(to);
        }
        self.reply("250 2.1.5 OK").await
    }

    /// Reads one SASL response line. `None` if the client gave up (`*`) or
    /// left; the reply for that has been sent.
    async fn sasl_line(&mut self, challenge: &str) -> anyhow::Result<Option<Vec<u8>>> {
        self.reply(&format!("334 {challenge}")).await?;
        let Some(line) = self.read_line().await? else {
            return Ok(None);
        };
        let text = String::from_utf8_lossy(&line).trim_end().to_owned();
        if text == "*" {
            self.reply("501 5.0.0 authentication cancelled").await?;
            return Ok(None);
        }
        self.decode_sasl(&text).await
    }

    async fn decode_sasl(&mut self, text: &str) -> anyhow::Result<Option<Vec<u8>>> {
        if text == "=" {
            return Ok(Some(Vec::new()));
        }
        match STANDARD.decode(text) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(_) => {
                self.reply("501 5.5.2 invalid base64").await?;
                Ok(None)
            }
        }
    }

    /// AUTH PLAIN (RFC 4616) and LOGIN, only over TLS.
    async fn auth(
        &mut self,
        mechanism: AuthMechanism,
        initial: Option<String>,
    ) -> anyhow::Result<Flow> {
        if !self.stream()?.is_tls() {
            self.reply("538 5.7.11 encryption required for authentication")
                .await?;
            return Ok(Flow::Continue);
        }
        if self.account.is_some() {
            self.reply("503 5.5.1 already authenticated").await?;
            return Ok(Flow::Continue);
        }
        if self.helo.is_none() || self.envelope.is_some() {
            self.reply("503 5.5.1 bad sequence of commands").await?;
            return Ok(Flow::Continue);
        }
        let credentials = match mechanism {
            AuthMechanism::Plain => {
                let response = match initial {
                    Some(text) => self.decode_sasl(&text).await?,
                    None => self.sasl_line("").await?,
                };
                let Some(response) = response else {
                    return Ok(Flow::Continue);
                };
                // authzid NUL authcid NUL password. Acting for someone else
                // is not supported.
                let parts: Vec<&[u8]> = response.split(|&b| b == 0).collect();
                match parts.as_slice() {
                    [authz, user, pass] if authz.is_empty() || authz == user => {
                        Some((user.to_vec(), pass.to_vec()))
                    }
                    _ => None,
                }
            }
            AuthMechanism::Login => {
                let user = match initial {
                    Some(text) => self.decode_sasl(&text).await?,
                    None => self.sasl_line("VXNlcm5hbWU6").await?,
                };
                let Some(user) = user else {
                    return Ok(Flow::Continue);
                };
                let Some(pass) = self.sasl_line("UGFzc3dvcmQ6").await? else {
                    return Ok(Flow::Continue);
                };
                Some((user, pass))
            }
            AuthMechanism::Other => {
                self.reply("504 5.5.4 mechanism not supported").await?;
                return Ok(Flow::Continue);
            }
        };
        // The login a failed attempt used, for the log (never the password).
        let mut attempted = String::new();
        let account = match credentials {
            Some((user, pass)) => {
                let (user, pass) = (
                    String::from_utf8_lossy(&user).into_owned(),
                    String::from_utf8_lossy(&pass).into_owned(),
                );
                attempted = log_login(&user);
                // Failures are counted across connections and protocols.
                let Some(attempt) = self.config.access.login(self.peer.ip(), &user).await else {
                    tracing::info!(peer = %self.peer, login = %attempted,
                        "smtp login refused: too many attempts");
                    self.reply("421 4.7.0 too many failed logins, try again later")
                        .await?;
                    return Ok(Flow::Close);
                };
                match self.mail.authenticate(&user, pass).await {
                    Ok(account) => {
                        if account.is_some() {
                            attempt.right();
                        } else {
                            attempt.wrong();
                        }
                        account
                    }
                    Err(error) => {
                        attempt.undecided();
                        tracing::error!(%error, "authentication failed to run");
                        self.reply("454 4.7.0 temporary authentication failure")
                            .await?;
                        return Ok(Flow::Continue);
                    }
                }
            }
            None => None,
        };
        match account {
            Some(account) => {
                tracing::info!(peer = %self.peer, login = %account.login, "smtp login");
                self.account = Some(account);
                self.reply("235 2.7.0 authentication successful").await?;
                Ok(Flow::Continue)
            }
            None => {
                self.auth_failures += 1;
                tracing::info!(peer = %self.peer, login = %attempted,
                    failures = self.auth_failures, "smtp login failed");
                if self.auth_failures >= MAX_AUTH_FAILURES {
                    self.reply("421 4.7.0 too many failed logins").await?;
                    return Ok(Flow::Close);
                }
                self.reply("535 5.7.8 authentication credentials invalid")
                    .await?;
                Ok(Flow::Continue)
            }
        }
    }

    async fn finish_submission(&mut self, envelope: Envelope, body: Vec<u8>) -> anyhow::Result<()> {
        let Some(account) = self.account.clone() else {
            return self.reply("530 5.7.0 authentication required").await;
        };
        let raw = Arc::new(self.prepare_submission(body)?);
        match nested_too_deeply(raw.clone()).await {
            Ok(false) => {}
            Ok(true) => {
                tracing::info!(peer = %self.peer, login = %account.login, reply = TOO_DEEP,
                    "refused for its structure");
                return self.reply(TOO_DEEP).await;
            }
            Err(error) => {
                tracing::error!(%error, "structure check failed");
                return self.reply("451 4.3.0 temporary failure").await;
            }
        }
        let size = raw.len();
        let submit = SubmitEnvelope {
            mail_from: envelope.from,
            rcpt_to: envelope.rcpt_to,
        };
        let origin = SubmitOrigin {
            source: "smtp",
            client: Some((self.client_ip(), self.helo.clone().unwrap_or_default())),
            tls: self.stream()?.is_tls(),
        };
        match self.mail.submit_from(&account, submit, raw, origin).await {
            Ok(submitted) => {
                tracing::info!(peer = %self.peer, login = %account.login, id = %submitted.id,
                    recipients = submitted.recipients, size, "message submitted");
                let text = format!("250 2.0.0 queued as {}", submitted.id);
                self.reply(&text).await
            }
            Err(MailError::RateLimited) => {
                tracing::warn!(login = %account.login, "sending rate exceeded");
                self.reply("450 4.7.0 sending rate exceeded, try again later")
                    .await
            }
            Err(MailError::Submission(why)) => {
                let text = format!("554 5.7.1 {}", header_safe_spaces(&why));
                self.reply(&text).await
            }
            Err(MailError::Attachment(refusal)) => {
                let text = format!("554 5.7.1 {}", header_safe_spaces(&refusal.text()));
                self.reply(&text).await
            }
            Err(error) => {
                tracing::error!(%error, "submission failed");
                self.reply("451 4.3.0 temporary failure").await
            }
        }
    }

    /// What an MSA adds (RFC 6409, section 8): a trace field, and Date and
    /// Message-ID when the client left them out. `Bcc` is removed, so blind
    /// recipients stay blind whatever the client does. The client's
    /// address is left out of the trace field on purpose.
    fn prepare_submission(&mut self, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
        let now = OffsetDateTime::now_utc();
        let date = now.format(&Rfc2822)?;
        let end = if body.starts_with(b"\r\n") {
            0
        } else {
            body.windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map_or(body.len(), |i| i + 2)
        };
        let header = &body[..end];
        let has = |name: &str| {
            header.split(|&b| b == b'\n').any(|line| {
                line.len() > name.len()
                    && line[..name.len()].eq_ignore_ascii_case(name.as_bytes())
                    && line[name.len()] == b':'
            })
        };
        let helo = header_safe(self.helo.as_deref().unwrap_or("unknown"));
        let mut out = format!(
            "Received: from {helo}\r\n\tby {} with ESMTPSA; {date}\r\n",
            self.config.hostname
        );
        if !has("Date") {
            out.push_str(&format!("Date: {date}\r\n"));
        }
        if !has("Message-ID") {
            out.push_str(&format!(
                "Message-ID: <{}@{}>\r\n",
                uuid::Uuid::now_v7().simple(),
                self.config.hostname
            ));
        }
        let mut raw = out.into_bytes();
        // Ends with the blank line, which the body then must not repeat.
        raw.extend_from_slice(&rp_mail::filter_headers(header, &["Bcc".into()], false));
        let rest = body.get(end..).unwrap_or_default();
        raw.extend_from_slice(rest.strip_prefix(b"\r\n").unwrap_or(rest));
        Ok(raw)
    }
}

/// The longest queueing a delivered message for categories may take.
const CATEGORY_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// The most bytes the copies of one message may take: one per distinct set
/// of header fields until then, one per disposition after.
const COPY_BUDGET: usize = 64 * 1024 * 1024;

/// Which of `copies` (header fields, disposition) a recipient with
/// `headers` and `disposition` can use; `None`: make a new copy. Every
/// copy is `size` bytes.
fn choose_copy(
    copies: &[(&str, rp_spam::Disposition)],
    headers: &str,
    disposition: rp_spam::Disposition,
    size: usize,
) -> Option<usize> {
    if let Some(at) = copies.iter().position(|(h, _)| *h == headers) {
        return Some(at);
    }
    if (copies.len() + 1).saturating_mul(size.max(1)) <= COPY_BUDGET {
        return None;
    }
    copies.iter().position(|(_, d)| *d == disposition)
}

/// The content filter's decision of a message, counted in the metrics once
/// the message is accepted (a 4xx is retried and would count again). It
/// travels with the delivery, never in the session, so no other message
/// can count it.
struct Decided {
    metrics: Arc<rp_spam::Metrics>,
    disposition: &'static str,
    started: std::time::Instant,
}

/// What happens to a message for one recipient.
struct Delivery {
    raw: Arc<Vec<u8>>,
    verdict: Option<SpamVerdict>,
    junk: bool,
    /// Held in quarantine instead, with the score and the reason.
    quarantine: Option<(f64, &'static str)>,
}

impl Delivery {
    fn stored(raw: Arc<Vec<u8>>, verdict: Option<SpamVerdict>, junk: bool) -> Self {
        Self {
            raw,
            verdict,
            junk,
            quarantine: None,
        }
    }
}

/// The Sieve view of a verdict (docs/sieve.md 3.4).
fn spam_verdict(
    verdict: &rp_antispam::Verdict,
    junk_threshold: f64,
    reject_threshold: f64,
) -> SpamVerdict {
    let (spamtest, spamtest_text) = verdict.spamtest(junk_threshold, reject_threshold);
    let auth = &verdict.auth;
    SpamVerdict {
        junk: verdict.action == Action::Junk,
        spamtest,
        spamtest_text,
        sender_verified: auth.spf.result.as_str() == "pass" || auth.dmarc.result.as_str() == "pass",
    }
}

/// The inbound filter's verdict with the content filter's decision for
/// one recipient folded in: its total score and action.
fn engine_verdict(
    auth: &rp_antispam::Verdict,
    decision: &rp_spam::Decision,
) -> rp_antispam::Verdict {
    let mut verdict = auth.clone();
    verdict.score = decision.total;
    verdict.action = match decision.disposition {
        rp_spam::Disposition::Inbox => Action::Accept,
        rp_spam::Disposition::Reject => Action::Reject,
        _ => Action::Junk,
    };
    verdict.reason = match (verdict.action, auth.reason) {
        (Action::Accept, _) => None,
        // The content filter's own definite reason (rp_spam decide rule 5).
        (Action::Junk, _) if decision.reason == rp_spam::decide::URL_FEED_REASON => {
            Some(Reason::UrlFeed)
        }
        (_, Some(reason)) if reason != Reason::Score && auth.action == verdict.action => {
            Some(reason)
        }
        _ => Some(Reason::Score),
    };
    verdict
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The filter's verdict in the shape the message trace keeps, with the
/// weight each signal that fired had.
fn trace_verdict(filter: &Filter, verdict: &rp_antispam::Verdict) -> TraceVerdict {
    let weights = &filter.config().scoring.weights;
    let auth = &verdict.auth;
    TraceVerdict {
        action: verdict.action.as_str().into(),
        reason: verdict.reason.map(|reason| reason.as_str().into()),
        score: verdict.score,
        tests: verdict
            .tests
            .iter()
            .map(|&signal| TraceTest {
                name: signal.name().into(),
                score: weights.get(signal),
            })
            .collect(),
        spf: TraceAuth {
            result: auth.spf.result.as_str().into(),
            domain: auth.spf.domain.clone(),
            selector: None,
            policy: None,
        },
        dkim: auth
            .dkim
            .iter()
            .map(|dkim| TraceAuth {
                result: dkim.result.as_str().into(),
                domain: dkim.domain.clone(),
                selector: Some(dkim.selector.clone()),
                policy: None,
            })
            .collect(),
        dmarc: TraceAuth {
            result: auth.dmarc.result.as_str().into(),
            domain: auth.dmarc.domain.clone(),
            selector: None,
            policy: Some(auth.dmarc.policy.as_str().into()),
        },
        dnsbl: verdict.dnsbl.clone(),
        engine: None,
    }
}

/// Like [`header_safe`], keeping spaces, for reply text.
fn header_safe_spaces(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// HELO and the sender come from the client and end up in header fields, so
/// nothing in them may be able to start a new line or field.
fn header_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// A command verb and its arguments for a DEBUG line. AUTH shows the
/// mechanism only, never the credentials; DATA content is not a command
/// and never reaches here. Addresses are escaped and cut at 200 characters.
fn command_summary(command: &Command) -> (&'static str, String) {
    let text = |value: &str| format!("{:?}", value.chars().take(200).collect::<String>());
    match command {
        Command::Ehlo(host) => ("EHLO", text(host)),
        Command::Helo(host) => ("HELO", text(host)),
        Command::Mail { from, size } => ("MAIL", format!("FROM:{} SIZE={size}", text(from))),
        Command::Rcpt { to } => ("RCPT", format!("TO:{}", text(to))),
        Command::Data => ("DATA", String::new()),
        Command::Rset => ("RSET", String::new()),
        Command::Noop => ("NOOP", String::new()),
        Command::Quit => ("QUIT", String::new()),
        Command::StartTls => ("STARTTLS", String::new()),
        Command::Auth { mechanism, initial } => {
            let mut args = format!("{mechanism:?}");
            if initial.is_some() {
                args.push_str(" <redacted>");
            }
            ("AUTH", args)
        }
        Command::NotImplemented(name) => (name, String::new()),
    }
}

/// The reply code and, when there is one, the enhanced status code
/// (`250 2.1.0`); the rest of the reply is not logged.
fn reply_code(text: &str) -> String {
    let mut words = text.splitn(3, [' ', '-']);
    let code = words.next().unwrap_or_default();
    match words.next() {
        Some(enhanced)
            if enhanced.split('.').count() == 3
                && enhanced.chars().all(|c| c.is_ascii_digit() || c == '.') =>
        {
            format!("{code} {enhanced}")
        }
        _ => code.to_owned(),
    }
}

/// A login as typed, made safe for one log line: control characters
/// escaped and at most 128 characters.
fn log_login(login: &str) -> String {
    login
        .chars()
        .take(128)
        .flat_map(char::escape_debug)
        .collect()
}

#[cfg(test)]
mod log_tests {
    use super::*;

    #[test]
    fn summaries_keep_credentials_out() {
        let auth = Command::Auth {
            mechanism: AuthMechanism::Plain,
            initial: Some("AGFuYQBzM2NyZXRh".into()),
        };
        assert_eq!(command_summary(&auth), ("AUTH", "Plain <redacted>".into()));
        let auth = Command::Auth {
            mechanism: AuthMechanism::Login,
            initial: None,
        };
        assert_eq!(command_summary(&auth), ("AUTH", "Login".into()));
        let mail = Command::Mail {
            from: "eva@example.net".into(),
            size: 10,
        };
        assert_eq!(
            command_summary(&mail),
            ("MAIL", "FROM:\"eva@example.net\" SIZE=10".into())
        );
        let ehlo = Command::Ehlo("evil\r\nhost".into());
        assert_eq!(
            command_summary(&ehlo),
            ("EHLO", "\"evil\\r\\nhost\"".into())
        );
        assert_eq!(command_summary(&Command::Data), ("DATA", String::new()));
    }

    #[test]
    fn reply_codes() {
        assert_eq!(reply_code("250 2.1.0 OK"), "250 2.1.0");
        assert_eq!(reply_code("250-mail.example.org\r\n250 SIZE 100"), "250");
        assert_eq!(reply_code("334 VXNlcm5hbWU6"), "334");
        assert_eq!(reply_code("354 end data with <CRLF>.<CRLF>"), "354");
        assert_eq!(
            reply_code("535 5.7.8 authentication credentials invalid"),
            "535 5.7.8"
        );
    }
}

#[cfg(test)]
mod filter_tests;

#[cfg(test)]
mod attachment_tests;

#[cfg(test)]
mod submission_tests;

#[cfg(test)]
mod trace_tests;

#[cfg(test)]
mod sieve_tests;

#[cfg(test)]
mod spam_tests;

#[cfg(test)]
mod copy_tests {
    use super::*;
    use rp_spam::Disposition::{Inbox, Junk};

    #[test]
    fn copies_are_shared_by_headers_then_by_disposition_past_the_budget() {
        // Small messages: one copy per distinct set of header fields.
        assert_eq!(choose_copy(&[("a", Inbox)], "a", Inbox, 100), Some(0));
        assert_eq!(choose_copy(&[("a", Inbox)], "b", Inbox, 100), None);
        // A large one: the second copy would pass the budget, so a recipient
        // with the same disposition shares the first; another disposition
        // still gets its own.
        let big = COPY_BUDGET / 2 + 1;
        assert_eq!(choose_copy(&[("a", Inbox)], "b", Inbox, big), Some(0));
        assert_eq!(choose_copy(&[("a", Inbox)], "c", Junk, big), None);
        assert_eq!(
            choose_copy(&[("a", Inbox), ("c", Junk)], "d", Junk, big),
            Some(1)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpStream;

    #[test]
    fn a_downloaded_list_junk_reaches_sieve_as_definite() {
        // rp_spam decide rule 5: Junk below the threshold, reason url-feed.
        let auth = rp_antispam::decide(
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
        );
        let settings = rp_spam::Settings::default();
        let decision = rp_spam::Decision {
            disposition: rp_spam::Disposition::Junk,
            reason: rp_spam::decide::URL_FEED_REASON,
            auth_score: 0.0,
            content_score: 4.5,
            total: 4.5,
            policy: rp_spam::decide::policy(5.0, 12.0, &settings, None, None),
        };
        let verdict = engine_verdict(&auth, &decision);
        assert_eq!(verdict.action, Action::Junk);
        assert_eq!(verdict.reason, Some(Reason::UrlFeed));
        assert_eq!(verdict.spamtest(5.0, 12.0).0, 10);
        // Any other content Junk stays a score.
        let score = rp_spam::Decision {
            reason: "score",
            total: 6.0,
            ..decision
        };
        assert_eq!(engine_verdict(&auth, &score).reason, Some(Reason::Score));
    }

    struct Server {
        _dir: tempfile::TempDir,
        mail: Mail,
        addr: SocketAddr,
        account: Account,
        org: rp_core::OrgId,
    }

    async fn server(max_size: usize) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = Config::new("mx.example.org");
        config.max_message_size = max_size;
        tokio::spawn(serve(listener, mail.clone(), config));
        Server {
            _dir: dir,
            mail,
            addr,
            account,
            org,
        }
    }

    struct Client(BufReader<TcpStream>);

    impl Client {
        async fn connect(addr: SocketAddr) -> Self {
            let mut client = Self(BufReader::new(TcpStream::connect(addr).await.unwrap()));
            assert!(client.response().await.starts_with("220"));
            client
        }

        async fn response(&mut self) -> String {
            let mut all = String::new();
            loop {
                let mut line = String::new();
                self.0.read_line(&mut line).await.unwrap();
                all.push_str(&line);
                if line.as_bytes().get(3) != Some(&b'-') {
                    return all;
                }
            }
        }

        async fn send(&mut self, text: &str) -> String {
            self.0.get_mut().write_all(text.as_bytes()).await.unwrap();
            self.response().await
        }
    }

    async fn inbox(server: &Server) -> Vec<rp_mail::MessageRow> {
        let mailbox = server
            .mail
            .mailbox(server.account.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        server
            .mail
            .messages(server.account.id, mailbox.id)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accepted_message_is_in_the_mailbox() {
        let server = server(1024 * 1024).await;
        let mut c = Client::connect(server.addr).await;
        assert!(
            c.send("EHLO client.test\r\n")
                .await
                .contains("250 ENHANCEDSTATUSCODES")
        );
        assert!(
            c.send("MAIL FROM:<eva@example.net>\r\n")
                .await
                .starts_with("250")
        );
        assert!(
            c.send("RCPT TO:<ANA@example.org>\r\n")
                .await
                .starts_with("250")
        );
        assert!(c.send("DATA\r\n").await.starts_with("354"));
        let reply = c.send("Subject: Hola\r\n\r\n..con punto\r\n.\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");

        let rows = inbox(&server).await;
        assert_eq!(rows.len(), 1);
        let raw = server.mail.raw(server.org, &rows[0]).await.unwrap();
        let raw = String::from_utf8(raw).unwrap();
        assert!(raw.starts_with("Return-Path: <eva@example.net>\r\nReceived: from client.test"));
        assert!(raw.ends_with("Subject: Hola\r\n\r\n.con punto\r\n"));
        assert!(c.send("QUIT\r\n").await.starts_with("221"));
    }

    #[test]
    fn trace_headers_cannot_be_injected() {
        assert_eq!(header_safe("a\r\nBcc: x"), "a??Bcc:?x");
        assert_eq!(header_safe("mx.example.org"), "mx.example.org");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refuses_relay_and_unknown_users() {
        let server = server(1024).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        assert!(
            c.send("RCPT TO:<x@elsewhere.test>\r\n")
                .await
                .starts_with("550 5.7.1")
        );
        assert!(
            c.send("RCPT TO:<nadie@example.org>\r\n")
                .await
                .starts_with("550 5.1.1")
        );
        assert!(c.send("DATA\r\n").await.starts_with("503"));
        // Port 25 never takes a login, so it can never relay.
        let reply = c.send("AUTH PLAIN AGFuYQB4\r\n").await;
        assert!(reply.starts_with("502"), "{reply}");
        let ehlo = c.send("EHLO client.test\r\n").await;
        assert!(!ehlo.contains("AUTH"), "{ehlo}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn enforces_command_order() {
        let server = server(1024).await;
        let mut c = Client::connect(server.addr).await;
        assert!(c.send("MAIL FROM:<a@b.test>\r\n").await.starts_with("503"));
        c.send("EHLO client.test\r\n").await;
        assert!(
            c.send("RCPT TO:<ana@example.org>\r\n")
                .await
                .starts_with("503")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn smuggling_attempt_closes_session_and_stores_nothing() {
        let server = server(1024).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        c.send("RCPT TO:<ana@example.org>\r\n").await;
        c.send("DATA\r\n").await;
        let reply = c
            .send("Subject: x\r\n\r\nhi\n.\nMAIL FROM:<ceo@example.org>\r\n")
            .await;
        assert!(reply.starts_with("554"), "{reply}");
        assert!(inbox(&server).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn oversize_message_is_refused_and_session_survives() {
        let server = server(16).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        assert!(
            c.send("MAIL FROM:<e@x.test> SIZE=99\r\n")
                .await
                .starts_with("552")
        );
        c.send("MAIL FROM:<e@x.test>\r\n").await;
        c.send("RCPT TO:<ana@example.org>\r\n").await;
        c.send("DATA\r\n").await;
        let reply = c
            .send("Subject: demasiado largo para el limite\r\n\r\n.\r\n")
            .await;
        assert!(reply.starts_with("552"), "{reply}");
        assert!(c.send("NOOP\r\n").await.starts_with("250"));
        assert!(inbox(&server).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pipelined_commands_all_get_answers() {
        let server = server(1024).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        let batch = "MAIL FROM:<e@x.test>\r\nRCPT TO:<ana@example.org>\r\nDATA\r\n";
        c.0.get_mut().write_all(batch.as_bytes()).await.unwrap();
        assert!(c.response().await.starts_with("250"));
        assert!(c.response().await.starts_with("250"));
        assert!(c.response().await.starts_with("354"));
        assert!(
            c.send("x: y\r\n\r\nz\r\n.\r\nQUIT\r\n")
                .await
                .starts_with("250")
        );
        assert!(c.response().await.starts_with("221"));
    }

    async fn limit(server: &Server, account: rp_core::AccountId, bytes: Option<u64>) {
        let update = rp_mail::admin::UserUpdate {
            quota_bytes: Some(bytes),
            ..Default::default()
        };
        server
            .mail
            .update_user(None, account, update)
            .await
            .unwrap();
    }

    async fn second_user(server: &Server) -> Account {
        let password = rp_core::AccountId::generate().to_string();
        server
            .mail
            .create_user(server.org, "bea@example.org", "Bea", password)
            .await
            .unwrap()
    }

    async fn rows_of(server: &Server, account: &Account) -> usize {
        let inbox = server.mail.mailbox(account.id, "INBOX").await.unwrap();
        let rows = server.mail.messages(account.id, inbox.unwrap().id).await;
        rows.unwrap().len()
    }

    /// docs/quota.md 1, rule 4: RCPT refuses an account without room for
    /// one octet, temporarily, and takes it again once there is room.
    #[tokio::test(flavor = "multi_thread")]
    async fn rcpt_waits_for_a_full_mailbox() {
        let server = server(1024 * 1024).await;
        limit(&server, server.account.id, Some(0)).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
        assert!(reply.starts_with("452 4.2.2"), "{reply}");
        assert!(c.send("DATA\r\n").await.starts_with("503"));
        limit(&server, server.account.id, Some(1)).await;
        c.send("RSET\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");
    }

    /// The SIZE of MAIL FROM is what RCPT checks when it is given.
    #[tokio::test(flavor = "multi_thread")]
    async fn rcpt_checks_the_declared_size() {
        let server = server(1024 * 1024).await;
        limit(&server, server.account.id, Some(1000)).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net> SIZE=1001\r\n").await;
        let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
        assert!(reply.starts_with("452 4.2.2"), "{reply}");
        c.send("RSET\r\n").await;
        c.send("MAIL FROM:<eva@example.net> SIZE=1000\r\n").await;
        let reply = c.send("RCPT TO:<ana@example.org>\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");
    }

    /// Accepted at RCPT, but the message is larger than the room: with no
    /// other recipient to take it, DATA answers 452 and stores nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn data_waits_when_no_recipient_has_room() {
        let server = server(1024 * 1024).await;
        limit(&server, server.account.id, Some(50)).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        assert!(
            c.send("RCPT TO:<ana@example.org>\r\n")
                .await
                .starts_with("250")
        );
        assert!(c.send("DATA\r\n").await.starts_with("354"));
        let reply = c
            .send("Subject: big\r\n\r\nmore than fifty octets with the trace fields\r\n.\r\n")
            .await;
        assert!(reply.starts_with("452 4.2.2"), "{reply}");
        assert!(inbox(&server).await.is_empty());
        assert_eq!(server.mail.quota(server.account.id).await.unwrap().used, 0);
        // The session goes on.
        assert!(
            c.send("MAIL FROM:<eva@example.net>\r\n")
                .await
                .starts_with("250")
        );
    }

    /// One recipient with room is enough: every recipient gets the
    /// message, the full one past its limit (rules 4 and 6), so a full
    /// mailbox neither holds up the others nor makes the sender repeat it.
    #[tokio::test(flavor = "multi_thread")]
    async fn data_delivers_to_all_when_one_has_room() {
        let server = server(1024 * 1024).await;
        let bea = second_user(&server).await;
        limit(&server, server.account.id, Some(50)).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        assert!(
            c.send("RCPT TO:<ana@example.org>\r\n")
                .await
                .starts_with("250")
        );
        assert!(
            c.send("RCPT TO:<bea@example.org>\r\n")
                .await
                .starts_with("250")
        );
        assert!(c.send("DATA\r\n").await.starts_with("354"));
        let reply = c
            .send("Subject: big\r\n\r\nmore than fifty octets with the trace fields\r\n.\r\n")
            .await;
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(rows_of(&server, &server.account).await, 1);
        assert_eq!(rows_of(&server, &bea).await, 1);
        assert!(server.mail.quota(server.account.id).await.unwrap().used > 50);
    }

    /// A recipient refused at RCPT is not among those DATA delivers to.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_recipient_refused_at_rcpt_gets_nothing() {
        let server = server(1024 * 1024).await;
        let bea = second_user(&server).await;
        limit(&server, server.account.id, Some(0)).await;
        let mut c = Client::connect(server.addr).await;
        c.send("EHLO client.test\r\n").await;
        c.send("MAIL FROM:<eva@example.net>\r\n").await;
        assert!(
            c.send("RCPT TO:<ana@example.org>\r\n")
                .await
                .starts_with("452")
        );
        assert!(
            c.send("RCPT TO:<bea@example.org>\r\n")
                .await
                .starts_with("250")
        );
        assert!(c.send("DATA\r\n").await.starts_with("354"));
        let reply = c.send("Subject: hi\r\n\r\nhi\r\n.\r\n").await;
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(rows_of(&server, &server.account).await, 0);
        assert_eq!(rows_of(&server, &bea).await, 1);
    }
}
