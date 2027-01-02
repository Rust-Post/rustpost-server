//! The SMTP client side of one delivery attempt to one host address.

use crate::outcome::Outcome;
use crate::tls;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_smtp_wire::{Reply, ReplyParser, dot_stuff};
use rp_tls::Groups;
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub connect: Duration,
    /// Greeting and each command (RFC 5321, section 4.5.3.2: 5 minutes).
    pub command: Duration,
    /// The reply after the final dot (10 minutes).
    pub data: Duration,
    /// The first TLS handshake, which offers post-quantum groups. A peer
    /// that drops the larger ClientHello says nothing, and the second try
    /// needs time too.
    pub post_quantum: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            command: Duration::from_secs(300),
            data: Duration::from_secs(600),
            post_quantum: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// STARTTLS if offered, certificate not enforced.
    Opportunistic,
    /// Plain SMTP, after a failed opportunistic handshake.
    Plain,
    /// STARTTLS with a verified certificate, or no delivery.
    RequireStartTls,
    /// TLS from the first byte (port 465), verified.
    Implicit,
    /// STARTTLS with a certificate that matches the TLSA records in
    /// [`Attempt::dane`], or no delivery (RFC 7672).
    Dane,
    /// STARTTLS or no delivery, the certificate not checked: a secure TLSA
    /// RRset without usable records (RFC 7672, section 2.2).
    EncryptOnly,
}

impl Security {
    /// No delivery without TLS.
    fn requires_tls(self) -> bool {
        matches!(
            self,
            Self::RequireStartTls | Self::Implicit | Self::Dane | Self::EncryptOnly
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

pub struct Attempt<'a> {
    /// Our name in EHLO.
    pub ehlo: &'a str,
    /// The host's name: TLS verification and `Remote-MTA` use it.
    pub host: &'a str,
    pub addr: SocketAddr,
    pub security: Security,
    /// The TLSA records for [`Security::Dane`]; their base domain also goes
    /// in SNI for [`Security::EncryptOnly`].
    pub dane: Option<&'a crate::dane::DaneTarget>,
    /// The name sent in SNI when it is not the host's: the TLSA base
    /// domain (RFC 7672, section 8.1).
    pub sni: Option<&'a str>,
    pub credentials: Option<&'a Credentials>,
    pub roots: Arc<RootCertStore>,
    pub timeouts: Timeouts,
    pub mail_from: &'a str,
    pub rcpts: &'a [String],
    pub message: &'a [u8],
}

/// How the session was protected, for the trace.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsInfo {
    pub version: Option<String>,
    /// `Ok` if the certificate checked out, else why not.
    pub verification: Option<Result<(), String>>,
}

impl TlsInfo {
    pub fn describe(&self) -> String {
        match (&self.version, &self.verification) {
            (None, _) => "no TLS".into(),
            (Some(v), Some(Ok(()))) => format!("{v}, certificate verified"),
            (Some(v), Some(Err(e))) => format!("{v}, certificate not verified: {e}"),
            (Some(v), None) => v.clone(),
        }
    }
}

#[derive(Debug)]
pub enum Delivery {
    /// A transaction ran: one outcome per recipient, in order.
    Transaction {
        outcomes: Vec<Outcome>,
        tls: TlsInfo,
    },
    /// No transaction with this host; try another.
    HostFailed {
        outcome: Outcome,
        /// The host asked us to slow down (a 4xx before the transaction).
        backoff: bool,
        /// The TLS handshake failed; a plaintext retry may work.
        tls_broken: bool,
        /// The TLS the attempt's security requires could not be had: no
        /// STARTTLS, STARTTLS refused (other than a 421), data sent after
        /// the STARTTLS reply, a TLS handshake that failed in TLS itself
        /// (a certificate, an alert), or nothing to check the certificate
        /// against. What DANE and MTA-STS record as a failure of their own;
        /// a timeout, a reset or a refused greeting is not one.
        tls_unmet: bool,
    },
}

/// Why a TLS handshake failed: TLS itself (a certificate, an alert, the
/// protocol), or the connection under it (a timeout, a reset).
struct HandshakeError {
    why: String,
    tls: bool,
    /// The peer may take a smaller ClientHello: the handshake itself
    /// failed, not our check of the certificate.
    retry: bool,
}

impl HandshakeError {
    fn tls(why: String) -> Self {
        Self {
            why,
            tls: true,
            retry: false,
        }
    }

    fn io(why: String) -> Self {
        Self {
            why,
            tls: false,
            retry: false,
        }
    }
}

impl HandshakeError {
    fn or_retry(self) -> Self {
        Self {
            retry: true,
            ..self
        }
    }
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

fn host_failed(outcome: Outcome) -> Delivery {
    Delivery::HostFailed {
        outcome,
        backoff: false,
        tls_broken: false,
        tls_unmet: false,
    }
}

/// A host that cannot give the TLS the attempt requires.
fn tls_unmet(outcome: Outcome) -> Delivery {
    Delivery::HostFailed {
        outcome,
        backoff: false,
        tls_broken: false,
        tls_unmet: true,
    }
}

enum Io {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Why a connection stopped being usable.
#[derive(Debug)]
enum Broken {
    Io(String),
    Timeout,
    Protocol(String),
}

impl Broken {
    fn outcome(&self, doing: &str) -> Outcome {
        let text = match self {
            Self::Io(e) => format!("connection lost while {doing}: {e}"),
            Self::Timeout => format!("timed out while {doing}"),
            Self::Protocol(e) => format!("protocol error while {doing}: {e}"),
        };
        Outcome::temporary("4.4.2", &text)
    }
}

const MAX_LINE: usize = 4096;

struct Conn {
    io: Option<Io>,
    buf: Vec<u8>,
    timeouts: Timeouts,
    /// What the TLS handshake offers.
    groups: Groups,
    /// The handshake failed, and not because we refused the certificate.
    retry_classical: bool,
}

impl Conn {
    fn io(&mut self) -> Result<&mut Io, Broken> {
        self.io
            .as_mut()
            .ok_or_else(|| Broken::Io("connection is gone".into()))
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Broken> {
        let wait = self.timeouts.command;
        let io = self.io()?;
        let write = async {
            io.write_all(bytes).await?;
            io.flush().await
        };
        timeout(wait, write)
            .await
            .map_err(|_| Broken::Timeout)?
            .map_err(|e| Broken::Io(e.to_string()))
    }

    async fn read_line(&mut self, wait: Duration) -> Result<Vec<u8>, Broken> {
        loop {
            if let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                return Ok(self.buf.drain(..=end).collect());
            }
            if self.buf.len() > MAX_LINE {
                return Err(Broken::Protocol("reply line too long".into()));
            }
            let mut chunk = [0u8; 4096];
            let io = self.io()?;
            let n = timeout(wait, io.read(&mut chunk))
                .await
                .map_err(|_| Broken::Timeout)?
                .map_err(|e| Broken::Io(e.to_string()))?;
            if n == 0 {
                return Err(Broken::Io("closed by the server".into()));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    async fn reply_within(&mut self, wait: Duration) -> Result<Reply, Broken> {
        let mut parser = ReplyParser::default();
        loop {
            let line = self.read_line(wait).await?;
            match parser.push(&line) {
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => {}
                Err(_) => {
                    let text = String::from_utf8_lossy(&line).trim_end().to_owned();
                    return Err(Broken::Protocol(format!("unexpected reply {text:?}")));
                }
            }
        }
    }

    async fn reply(&mut self) -> Result<Reply, Broken> {
        self.reply_within(self.timeouts.command).await
    }

    async fn command(&mut self, line: &str) -> Result<Reply, Broken> {
        self.send(format!("{line}\r\n").as_bytes()).await?;
        self.reply().await
    }

    async fn handshake(
        &mut self,
        host: &str,
        check: tls::Check<'_>,
    ) -> Result<TlsInfo, HandshakeError> {
        let result = self.try_handshake(host, check).await;
        self.retry_classical = matches!(&result, Err(e) if e.retry);
        result
    }

    async fn try_handshake(
        &mut self,
        host: &str,
        check: tls::Check<'_>,
    ) -> Result<TlsInfo, HandshakeError> {
        let wait = match self.groups {
            Groups::PostQuantum => self.timeouts.command.min(self.timeouts.post_quantum),
            Groups::Classical => self.timeouts.command,
        };
        let enforced = check.enforced();
        let (connector, verification) =
            tls::connector(check, self.groups).map_err(|e| HandshakeError::tls(e.to_string()))?;
        let name = ServerName::try_from(host.to_owned())
            .map_err(|e| HandshakeError::tls(e.to_string()))?;
        let Some(Io::Plain(tcp)) = self.io.take() else {
            return Err(HandshakeError::io("connection is not plain".into()));
        };
        let recorded = || verification.lock().ok().and_then(|v| v.clone());
        let tls = timeout(wait, connector.connect(name, tcp))
            .await
            .map_err(|_| HandshakeError::io("TLS handshake timed out".into()).or_retry())?
            .map_err(|e| match recorded() {
                // An enforced check that failed says best why. One that is
                // only recorded did not end the handshake: something else
                // did, after it.
                Some(Err(why)) if enforced => HandshakeError::tls(why),
                // rustls reports its own errors (alerts, protocol, a
                // certificate it refused) as invalid data; anything else is
                // the connection itself: a reset, an early close.
                _ if e.kind() == std::io::ErrorKind::InvalidData => {
                    HandshakeError::tls(e.to_string()).or_retry()
                }
                _ => HandshakeError::io(e.to_string()).or_retry(),
            })?;
        let version = tls
            .get_ref()
            .1
            .protocol_version()
            .map(|v| format!("{v:?}").replace('_', "."));
        self.io = Some(Io::Tls(Box::new(tls)));
        let verification = recorded();
        Ok(TlsInfo {
            version,
            verification,
        })
    }

    async fn quit(&mut self) {
        let _ = self.send(b"QUIT\r\n").await;
        if let Some(io) = self.io.as_mut() {
            let _ = io.shutdown().await;
        }
    }
}

/// What the server offered in its EHLO reply.
#[derive(Default)]
struct Extensions {
    pipelining: bool,
    starttls: bool,
    eight_bit: bool,
    smtputf8: bool,
    size: Option<u64>,
    auth_plain: bool,
    auth_login: bool,
}

fn extensions(reply: &Reply) -> Extensions {
    let mut ext = Extensions::default();
    for line in reply.lines.iter().skip(1) {
        let mut words = line.split_ascii_whitespace();
        let keyword = words.next().unwrap_or_default().to_ascii_uppercase();
        match keyword.as_str() {
            "PIPELINING" => ext.pipelining = true,
            "STARTTLS" => ext.starttls = true,
            "8BITMIME" => ext.eight_bit = true,
            "SMTPUTF8" => ext.smtputf8 = true,
            "SIZE" => ext.size = words.next().and_then(|s| s.parse().ok()).filter(|&s| s > 0),
            "AUTH" => {
                for mechanism in words {
                    match mechanism.to_ascii_uppercase().as_str() {
                        "PLAIN" => ext.auth_plain = true,
                        "LOGIN" => ext.auth_login = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    ext
}

async fn greet(conn: &mut Conn, ehlo: &str) -> Result<Option<Extensions>, Broken> {
    let reply = conn.command(&format!("EHLO {ehlo}")).await?;
    if reply.is_positive() {
        return Ok(Some(extensions(&reply)));
    }
    if reply.code >= 500 {
        // A server without ESMTP: plain HELO, no extensions.
        let reply = conn.command(&format!("HELO {ehlo}")).await?;
        if reply.is_positive() {
            return Ok(Some(Extensions::default()));
        }
    }
    Ok(None)
}

/// Runs one attempt. Never returns an error: every failure becomes an
/// outcome the caller can schedule.
///
/// A TLS handshake that fails for another reason than the certificate is
/// tried once more on a new connection, offering only classical key exchange:
/// some old servers cannot take the larger post-quantum ClientHello, and
/// without this their mail would go in plaintext or, where TLS is required,
/// nowhere. Someone who can cut our connections can force this, and gets no
/// more than a peer without post-quantum support gives: TLS, with the same
/// certificate check.
pub async fn deliver(attempt: Attempt<'_>) -> Delivery {
    let (delivery, retry) = connect_and_deliver(&attempt, Groups::PostQuantum).await;
    if !retry {
        return delivery;
    }
    tracing::info!(host = %attempt.host, addr = %attempt.addr,
        "TLS handshake failed; trying again without post-quantum key exchange");
    connect_and_deliver(&attempt, Groups::Classical).await.0
}

/// One connection, and whether its handshake is worth a classical retry.
async fn connect_and_deliver(attempt: &Attempt<'_>, groups: Groups) -> (Delivery, bool) {
    let host = attempt.host;
    let tcp = match timeout(attempt.timeouts.connect, TcpStream::connect(attempt.addr)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(e)) => {
            let text = format!("cannot connect to {host}[{}]: {e}", attempt.addr.ip());
            return (host_failed(Outcome::temporary("4.4.1", &text)), false);
        }
        Err(_) => {
            let text = format!("connection to {host}[{}] timed out", attempt.addr.ip());
            return (host_failed(Outcome::temporary("4.4.1", &text)), false);
        }
    };
    let _ = tcp.set_nodelay(true);
    let mut conn = Conn {
        io: Some(Io::Plain(tcp)),
        buf: Vec::new(),
        timeouts: attempt.timeouts,
        groups,
        retry_classical: false,
    };
    let result = session(&mut conn, attempt).await;
    conn.quit().await;
    (result, conn.retry_classical)
}

async fn session(conn: &mut Conn, attempt: &Attempt<'_>) -> Delivery {
    let host = attempt.host;
    let reply_outcome = |reply: &Reply| Outcome::from_reply(reply, host);
    let mut tls = TlsInfo::default();

    let check = || match (attempt.security, attempt.dane) {
        (Security::Dane, Some(target)) => tls::Check::Dane(target),
        (security, _) => tls::Check::WebPki {
            roots: attempt.roots.clone(),
            enforce: matches!(
                security,
                Security::Implicit | Security::RequireStartTls | Security::Dane
            ),
        },
    };
    let sni = attempt.sni.unwrap_or(host);
    if attempt.security == Security::Dane && attempt.dane.is_none() {
        let text = format!("no TLSA records to check {host} with");
        return tls_unmet(Outcome::temporary("4.7.5", &text));
    }

    if attempt.security == Security::Implicit {
        match conn.handshake(host, check()).await {
            Ok(info) => tls = info,
            Err(e) => {
                let text = format!("TLS with {host} failed: {e}");
                let outcome = Outcome::temporary("4.7.5", &text);
                return if e.tls {
                    tls_unmet(outcome)
                } else {
                    host_failed(outcome)
                };
            }
        }
    }

    match conn.reply().await {
        Ok(reply) if reply.code == 220 => {}
        Ok(reply) => {
            return Delivery::HostFailed {
                backoff: reply.code / 100 == 4,
                outcome: reply_outcome(&reply),
                tls_broken: false,
                tls_unmet: false,
            };
        }
        Err(broken) => return host_failed(broken.outcome("waiting for the greeting")),
    }
    let mut ext = match greet(conn, attempt.ehlo).await {
        Ok(Some(ext)) => ext,
        Ok(None) => {
            let text = format!("{host} refused our greeting");
            return host_failed(Outcome::temporary("4.4.0", &text));
        }
        Err(broken) => return host_failed(broken.outcome("greeting")),
    };

    let wants_tls = attempt.security != Security::Plain && attempt.security != Security::Implicit;
    if wants_tls {
        let enforce = attempt.security.requires_tls();
        let why = match attempt.security {
            Security::Dane | Security::EncryptOnly => "DANE requires TLS",
            _ => "TLS is required",
        };
        if ext.starttls {
            match conn.command("STARTTLS").await {
                Ok(reply) if reply.code == 220 => {
                    // Anything the server sent ahead would run inside TLS.
                    if !conn.buf.is_empty() {
                        let text = "data after the STARTTLS reply";
                        return tls_unmet(Outcome::temporary("4.7.0", text));
                    }
                    match conn.handshake(sni, check()).await {
                        Ok(info) => tls = info,
                        Err(e) => {
                            let text = format!("TLS handshake with {host} failed: {e}");
                            return Delivery::HostFailed {
                                outcome: Outcome::temporary("4.7.5", &text),
                                backoff: false,
                                tls_broken: !enforce,
                                tls_unmet: enforce && e.tls,
                            };
                        }
                    }
                    ext = match greet(conn, attempt.ehlo).await {
                        Ok(Some(ext)) => ext,
                        Ok(None) => {
                            let text = format!("{host} refused our greeting after TLS");
                            return host_failed(Outcome::temporary("4.4.0", &text));
                        }
                        Err(broken) => return host_failed(broken.outcome("greeting over TLS")),
                    };
                }
                // Busy or closing (RFC 5321 3.8), not a refusal of TLS.
                Ok(reply) if enforce && reply.code == 421 => {
                    return host_failed(reply_outcome(&reply));
                }
                // Under DANE another host may do; never a bounce.
                Ok(reply) if matches!(attempt.security, Security::Dane | Security::EncryptOnly) => {
                    let text = format!("{why} but {host} refused STARTTLS: {}", reply.summary());
                    return tls_unmet(Outcome::temporary("4.7.10", &text));
                }
                Ok(reply) if enforce => return tls_unmet(reply_outcome(&reply)),
                // Offered but refused: carry on in plaintext, as if never offered.
                Ok(_) => {}
                Err(broken) => return host_failed(broken.outcome("starting TLS")),
            }
        } else if enforce {
            let text = format!("{why} but {host} does not offer STARTTLS");
            return tls_unmet(Outcome::temporary("4.7.10", &text));
        }
    }

    if let Some(credentials) = attempt.credentials {
        if tls.version.is_none() {
            let text = "refusing to send credentials without TLS";
            return host_failed(Outcome::temporary("4.7.0", text));
        }
        if let Err(outcome) = authenticate(conn, &ext, credentials, host).await {
            return host_failed(outcome);
        }
    }

    let outcomes = transaction(conn, attempt, &ext).await;
    Delivery::Transaction { outcomes, tls }
}

async fn authenticate(
    conn: &mut Conn,
    ext: &Extensions,
    credentials: &Credentials,
    host: &str,
) -> Result<(), Outcome> {
    let failed = |reply: &Reply| {
        // A rejected login is our configuration's fault, not the message's:
        // keep retrying until someone fixes it rather than bounce.
        let text = format!("{host} refused our login: {}", reply.summary());
        Outcome::temporary("4.7.8", &text)
    };
    let lost = |b: Broken| b.outcome("logging in");
    if ext.auth_plain || !ext.auth_login {
        let token = format!("\0{}\0{}", credentials.username, credentials.password);
        let reply = conn
            .command(&format!("AUTH PLAIN {}", STANDARD.encode(token)))
            .await
            .map_err(lost)?;
        return if reply.code == 235 {
            Ok(())
        } else {
            Err(failed(&reply))
        };
    }
    let reply = conn.command("AUTH LOGIN").await.map_err(lost)?;
    if reply.code != 334 {
        return Err(failed(&reply));
    }
    let reply = conn
        .command(&STANDARD.encode(&credentials.username))
        .await
        .map_err(lost)?;
    if reply.code != 334 {
        return Err(failed(&reply));
    }
    let reply = conn
        .command(&STANDARD.encode(&credentials.password))
        .await
        .map_err(lost)?;
    if reply.code == 235 {
        Ok(())
    } else {
        Err(failed(&reply))
    }
}

/// MAIL, RCPT for each recipient and DATA, pipelined when the server allows
/// (RFC 2920). Returns one outcome per recipient.
async fn transaction(conn: &mut Conn, attempt: &Attempt<'_>, ext: &Extensions) -> Vec<Outcome> {
    let host = attempt.host;
    let count = attempt.rcpts.len();
    let all = |outcome: Outcome| vec![outcome; count];
    let message = attempt.message;

    if let Some(limit) = ext.size
        && message.len() as u64 > limit
    {
        let text = format!("message is larger than {host} accepts ({limit} bytes)");
        return all(Outcome::permanent("5.3.4", &text));
    }
    let utf8 = !attempt.mail_from.is_ascii() || attempt.rcpts.iter().any(|r| !r.is_ascii());
    if utf8 && !ext.smtputf8 {
        let text = format!("{host} does not support internationalized addresses (SMTPUTF8)");
        return all(Outcome::permanent("5.6.7", &text));
    }

    let mut mail = format!("MAIL FROM:<{}>", attempt.mail_from);
    if ext.size.is_some() {
        mail.push_str(&format!(" SIZE={}", message.len()));
    }
    if ext.eight_bit && !message.is_ascii() {
        mail.push_str(" BODY=8BITMIME");
    }
    if utf8 {
        mail.push_str(" SMTPUTF8");
    }
    let rcpt_lines: Vec<String> = attempt
        .rcpts
        .iter()
        .map(|r| format!("RCPT TO:<{r}>"))
        .collect();

    let pipelined = ext.pipelining;
    if pipelined {
        let mut batch = format!("{mail}\r\n");
        for line in &rcpt_lines {
            batch.push_str(line);
            batch.push_str("\r\n");
        }
        batch.push_str("DATA\r\n");
        if let Err(broken) = conn.send(batch.as_bytes()).await {
            return all(broken.outcome("sending the envelope"));
        }
    }
    let step = async |conn: &mut Conn, line: &str| {
        if pipelined {
            conn.reply().await
        } else {
            conn.command(line).await
        }
    };

    match step(conn, &mail).await {
        Ok(reply) if reply.is_positive() => {}
        Ok(reply) => return all(Outcome::from_reply(&reply, host)),
        Err(broken) => return all(broken.outcome("sending MAIL FROM")),
    }
    let mut outcomes: Vec<Option<Outcome>> = vec![None; count];
    for (i, line) in rcpt_lines.iter().enumerate() {
        match step(conn, line).await {
            Ok(reply) if reply.is_positive() => {}
            Ok(reply) => outcomes[i] = Some(Outcome::from_reply(&reply, host)),
            Err(broken) => {
                let lost = broken.outcome("sending RCPT TO");
                return outcomes
                    .into_iter()
                    .map(|o| o.unwrap_or_else(|| lost.clone()))
                    .collect();
            }
        }
    }
    let finish = |outcomes: Vec<Option<Outcome>>, rest: Outcome| -> Vec<Outcome> {
        outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| rest.clone()))
            .collect()
    };
    if outcomes.iter().all(Option::is_some) {
        // Nobody to send to. A pipelined DATA still gets its (negative)
        // reply; whatever it is, the body is not sent.
        if pipelined {
            let _ = conn.reply().await;
        }
        return outcomes.into_iter().flatten().collect();
    }

    match step(conn, "DATA").await {
        Ok(reply) if reply.code == 354 => {}
        Ok(reply) => return finish(outcomes, Outcome::from_reply(&reply, host)),
        Err(broken) => return finish(outcomes, broken.outcome("sending DATA")),
    }
    if let Err(broken) = conn.send(&dot_stuff(message)).await {
        return finish(outcomes, broken.outcome("sending the message"));
    }
    let done = match conn.reply_within(attempt.timeouts.data).await {
        Ok(reply) => Outcome::from_reply(&reply, host),
        // The server may have taken the message: a retry can duplicate it,
        // which is the price of never losing one.
        Err(broken) => broken.outcome("waiting for the end of data reply"),
    };
    finish(outcomes, done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_extensions() {
        let reply = Reply {
            code: 250,
            lines: vec![
                "mx.example.net hello".into(),
                "PIPELINING".into(),
                "SIZE 1000".into(),
                "auth login Plain".into(),
                "STARTTLS".into(),
                "8BITMIME".into(),
            ],
        };
        let ext = extensions(&reply);
        assert!(ext.pipelining && ext.starttls && ext.eight_bit);
        assert!(ext.auth_plain && ext.auth_login && !ext.smtputf8);
        assert_eq!(ext.size, Some(1000));
        // The first line is the greeting, never an extension.
        let only = Reply {
            code: 250,
            lines: vec!["STARTTLS".into()],
        };
        assert!(!extensions(&only).starttls);
    }

    #[test]
    fn describes_tls() {
        assert_eq!(TlsInfo::default().describe(), "no TLS");
        let info = TlsInfo {
            version: Some("TLSv1.3".into()),
            verification: Some(Err("unknown issuer".into())),
        };
        assert_eq!(
            info.describe(),
            "TLSv1.3, certificate not verified: unknown issuer"
        );
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod handshake_tests {
    use super::*;
    use std::sync::Mutex;

    /// What the fake MX does with a ClientHello.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Peer {
        /// Takes any.
        Modern,
        /// Closes on one larger than a TCP segment.
        ResetsLarge,
        /// Answers one larger than a TCP segment with a TLS alert.
        AlertsLarge,
        /// Never answers one larger than a TCP segment.
        StallsLarge,
        /// Takes a large one in TLS 1.2, and closes after the certificate.
        CutsLargeLate,
        /// Closes on every one.
        Broken,
    }

    /// A fake MX for `mx.test`.
    struct Mx {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<String>>>,
        roots: Arc<RootCertStore>,
        dane: crate::dane::DaneTarget,
    }

    impl Mx {
        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    async fn start(peer: Peer, implicit: bool) -> Mx {
        let made = rcgen::generate_simple_self_signed(vec!["mx.test".to_owned()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let dane = crate::dane::DaneTarget {
            base: "mx.test".into(),
            // DANE-EE, the whole certificate, exact.
            records: vec![rp_dane::Tlsa {
                usage: 3,
                selector: 0,
                matching: 0,
                data: made.cert.der().to_vec(),
            }],
            names: vec!["mx.test".into()],
        };
        let versions: &[_] = match peer {
            Peer::CutsLargeLate => &[&rustls::version::TLS12],
            _ => rustls::ALL_VERSIONS,
        };
        let config = rustls::ServerConfig::builder_with_provider(rp_tls::provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![made.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = log.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, seen) = (acceptor.clone(), seen.clone());
                tokio::spawn(async move {
                    let _ = serve(peer, implicit, tcp, acceptor, seen).await;
                });
            }
        });
        Mx {
            addr,
            seen: log,
            roots: Arc::new(roots),
            dane,
        }
    }

    async fn serve(
        peer: Peer,
        implicit: bool,
        mut tcp: TcpStream,
        acceptor: tokio_rustls::TlsAcceptor,
        seen: Arc<Mutex<Vec<String>>>,
    ) -> std::io::Result<()> {
        let note = |text: &str| seen.lock().unwrap().push(text.to_owned());
        let mut buf = [0u8; 8192];
        if !implicit {
            tcp.write_all(b"220 mx\r\n").await?;
            let _ = tcp.read(&mut buf).await?;
            tcp.write_all(b"250-mx\r\n250 STARTTLS\r\n").await?;
            let n = tcp.read(&mut buf).await?;
            if !buf[..n].starts_with(b"STARTTLS") {
                note("plaintext");
                return Ok(());
            }
            tcp.write_all(b"220 go\r\n").await?;
        }
        let mut head = [0u8; 5];
        while tcp.peek(&mut head).await? < head.len() {
            tokio::task::yield_now().await;
        }
        let large = usize::from(u16::from_be_bytes([head[3], head[4]])) + 5 > 1448;
        note(if large { "large hello" } else { "small hello" });
        match peer {
            Peer::Broken => return Ok(()),
            Peer::ResetsLarge if large => return Ok(()),
            // fatal(2) handshake_failure(40)
            Peer::AlertsLarge if large => return tcp.write_all(&[21, 3, 3, 0, 2, 2, 40]).await,
            Peer::StallsLarge if large => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                return Ok(());
            }
            _ => {}
        }
        if peer == Peer::CutsLargeLate && large {
            let mut tls = rustls::ServerConnection::new(acceptor.config().clone()).unwrap();
            let n = tcp.read(&mut buf).await?;
            tls.read_tls(&mut &buf[..n])?;
            tls.process_new_packets().unwrap();
            let mut flight = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut flight)?;
            }
            assert!(!flight.is_empty(), "the whole hello came in one read");
            tcp.write_all(&flight).await?;
            let _ = tcp.read(&mut buf).await?;
            return Ok(());
        }
        let mut tls = acceptor.accept(tcp).await?;
        if implicit {
            tls.write_all(b"220 mx\r\n").await?;
        }
        let _ = tls.read(&mut buf).await?;
        tls.write_all(b"250 mx\r\n").await?;
        let n = tls.read(&mut buf).await?;
        if buf[..n].starts_with(b"MAIL FROM") {
            note("mail over TLS");
        }
        Ok(())
    }

    async fn attempt(mx: &Mx, security: Security, roots: Arc<RootCertStore>) -> Delivery {
        let wait = Duration::from_secs(10);
        let timeouts = Timeouts {
            connect: wait,
            command: wait,
            data: wait,
            post_quantum: Duration::from_secs(1),
        };
        deliver(Attempt {
            ehlo: "me.test",
            host: "mx.test",
            addr: mx.addr,
            security,
            dane: (security == Security::Dane).then_some(&mx.dane),
            sni: None,
            credentials: None,
            roots,
            timeouts,
            mail_from: "b@me.test",
            rcpts: &["a@mx.test".to_owned()],
            message: b"Subject: x\r\n\r\nx\r\n",
        })
        .await
    }

    /// Roots that do not know the fake's certificate.
    fn strangers() -> Arc<RootCertStore> {
        Arc::new(crate::tls::default_roots())
    }

    /// A peer that cannot take the post-quantum ClientHello gets the mail
    /// over classical TLS, in every mode, and soon even if it says nothing.
    #[tokio::test]
    async fn an_old_peer_gets_classical_tls_not_plaintext() {
        for peer in [Peer::ResetsLarge, Peer::AlertsLarge, Peer::StallsLarge] {
            for security in [
                Security::Opportunistic,
                Security::EncryptOnly,
                Security::RequireStartTls,
                Security::Dane,
                Security::Implicit,
            ] {
                let mx = start(peer, security == Security::Implicit).await;
                let begun = std::time::Instant::now();
                let got = attempt(&mx, security, mx.roots.clone()).await;
                assert!(matches!(got, Delivery::Transaction { .. }), "{got:?}");
                assert_eq!(
                    mx.seen(),
                    ["large hello", "small hello", "mail over TLS"],
                    "{peer:?} {security:?}"
                );
                // `post_quantum` is 1 s, `command` 10 s.
                assert!(begun.elapsed() < Duration::from_secs(8), "{peer:?}");
            }
        }
    }

    /// Where the certificate is only recorded, one we do not trust is not
    /// why a handshake failed: the classical try still comes.
    #[tokio::test]
    async fn a_cut_after_an_untrusted_certificate_is_retried() {
        for security in [Security::Opportunistic, Security::EncryptOnly] {
            let mx = start(Peer::CutsLargeLate, false).await;
            let got = attempt(&mx, security, strangers()).await;
            assert!(matches!(got, Delivery::Transaction { .. }), "{got:?}");
            assert_eq!(
                mx.seen(),
                ["large hello", "small hello", "mail over TLS"],
                "{security:?}"
            );
        }
    }

    /// The first try is enough for a peer that takes it.
    #[tokio::test]
    async fn a_modern_peer_gets_one_handshake() {
        let mx = start(Peer::Modern, false).await;
        attempt(&mx, Security::Opportunistic, mx.roots.clone()).await;
        assert_eq!(mx.seen(), ["large hello", "mail over TLS"]);
    }

    /// A certificate we refuse is not a reason to offer less.
    #[tokio::test]
    async fn a_refused_certificate_is_not_retried() {
        for security in [Security::RequireStartTls, Security::Implicit] {
            let mx = start(Peer::Modern, security == Security::Implicit).await;
            let got = attempt(&mx, security, strangers()).await;
            assert!(
                matches!(
                    got,
                    Delivery::HostFailed {
                        tls_unmet: true,
                        ..
                    }
                ),
                "{got:?}"
            );
            assert_eq!(mx.seen(), ["large hello"]);
        }
    }

    /// The classical try checks the certificate like the first.
    #[tokio::test]
    async fn the_classical_try_enforces_the_certificate() {
        for security in [
            Security::RequireStartTls,
            Security::Implicit,
            Security::Dane,
        ] {
            let mut mx = start(Peer::ResetsLarge, security == Security::Implicit).await;
            mx.dane.records[0].data[20] ^= 1;
            let got = attempt(&mx, security, strangers()).await;
            assert!(
                matches!(
                    got,
                    Delivery::HostFailed {
                        tls_unmet: true,
                        tls_broken: false,
                        ..
                    }
                ),
                "{got:?}"
            );
            assert_eq!(mx.seen(), ["large hello", "small hello"], "{security:?}");
        }
    }

    /// Two tries, no more, and only then may the caller use plaintext. A
    /// closed connection is not a TLS answer, so `tls_unmet` stays false.
    #[tokio::test]
    async fn a_peer_without_working_tls_is_tried_twice() {
        for (security, plaintext) in [
            (Security::Opportunistic, true),
            (Security::EncryptOnly, false),
        ] {
            let mx = start(Peer::Broken, false).await;
            let got = attempt(&mx, security, mx.roots.clone()).await;
            assert!(
                matches!(got, Delivery::HostFailed { tls_broken, tls_unmet: false, .. }
                    if tls_broken == plaintext),
                "{got:?}"
            );
            assert_eq!(mx.seen(), ["large hello", "small hello"]);
        }
    }

    #[test]
    fn the_first_handshake_has_30_seconds() {
        let timeouts = Timeouts::default();
        assert_eq!(timeouts.post_quantum, Duration::from_secs(30));
    }
}
