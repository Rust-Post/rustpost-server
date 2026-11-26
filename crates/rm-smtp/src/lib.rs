//! Inbound SMTP. A 250 after DATA means the message is durable: the session
//! answers only once blob and metadata have both committed.

use anyhow::Context;
use rm_core::normalize_address;
use rm_mail::{Account, Mail};
use rm_net::Stream;
use rm_smtp_wire::{Command, DataDecoder, DataEvent, ParseError, parse_command};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc2822;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const MAX_LINE: usize = 4096;
const READ_CHUNK: usize = 16 * 1024;

#[derive(Clone)]
pub struct Config {
    pub hostname: String,
    pub max_message_size: usize,
    pub max_recipients: usize,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub tls: Option<TlsAcceptor>,
}

impl Config {
    pub fn new(hostname: impl Into<String>) -> Self {
        Self {
            hostname: hostname.into(),
            max_message_size: 25 * 1024 * 1024,
            max_recipients: 100,
            max_connections: 512,
            idle_timeout: Duration::from_secs(300),
            tls: None,
        }
    }
}

/// Accepts connections until the listener fails.
pub async fn serve(listener: TcpListener, mail: Mail, config: Config) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(config.max_connections));
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting SMTP")?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            let mut tcp = tcp;
            let _ = tcp.write_all(b"421 4.3.2 too many connections\r\n").await;
            continue;
        };
        let (mail, config) = (mail.clone(), config.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let mut session = Session::new(Stream::Plain(tcp), peer, mail, config);
            if let Err(error) = session.run().await {
                tracing::debug!(%peer, %error, "smtp session ended with error");
            }
        });
    }
}

struct Envelope {
    from: String,
    recipients: Vec<Account>,
}

struct Session {
    stream: Option<Stream>,
    peer: SocketAddr,
    mail: Mail,
    config: Config,
    buf: Vec<u8>,
    helo: Option<String>,
    envelope: Option<Envelope>,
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
        }
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    async fn reply(&mut self, text: &str) -> anyhow::Result<()> {
        let stream = self.stream()?;
        stream.write_all(text.as_bytes()).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await?;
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
        let greeting = format!("220 {} ESMTP RustMail", self.config.hostname);
        self.reply(&greeting).await?;
        while let Some(line) = self.read_line().await? {
            let flow = match parse_command(&line) {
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
            let _ = stream.shutdown().await;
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
        self.envelope = Some(Envelope {
            from,
            recipients: Vec::new(),
        });
        self.reply("250 2.1.0 OK").await
    }

    async fn rcpt_to(&mut self, to: String) -> anyhow::Result<()> {
        let Some(count) = self.envelope.as_ref().map(|e| e.recipients.len()) else {
            return self.reply("503 5.5.1 send MAIL first").await;
        };
        if count >= self.config.max_recipients {
            return self.reply("452 4.5.3 too many recipients").await;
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
            return self.reply("550 5.7.1 relaying denied").await;
        }
        match self.mail.lookup_recipient(&address).await {
            Ok(Some(account)) => {
                if let Some(envelope) = self.envelope.as_mut() {
                    // Two aliases of one account get one copy.
                    if !envelope.recipients.iter().any(|a| a.id == account.id) {
                        envelope.recipients.push(account);
                    }
                }
                self.reply("250 2.1.5 OK").await
            }
            Ok(None) => self.reply("550 5.1.1 unknown recipient").await,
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
            .is_some_and(|e| !e.recipients.is_empty());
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
        let raw = Arc::new(self.with_trace_headers(&envelope.from, body)?);
        for account in &envelope.recipients {
            // A retry after this may duplicate mail for earlier recipients.
            // That is the accepted cost of never losing a message.
            if let Err(error) = self.mail.deliver(account, raw.clone()).await {
                tracing::error!(%error, account = %account.id, "delivery failed");
                return self.reply("451 4.3.0 temporary failure").await;
            }
        }
        tracing::info!(
            peer = %self.peer,
            recipients = envelope.recipients.len(),
            size = raw.len(),
            "message accepted"
        );
        self.reply("250 2.0.0 message accepted").await
    }

    fn with_trace_headers(&mut self, from: &str, body: Vec<u8>) -> anyhow::Result<Vec<u8>> {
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
        raw.extend_from_slice(&body);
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
        self.stream = Some(stream.upgrade(&acceptor).await?);
        self.helo = None;
        self.envelope = None;
        Ok(Flow::Continue)
    }
}

/// HELO and the sender come from the client and end up in header fields, so
/// nothing in them may be able to start a new line or field.
fn header_safe(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_blob::FsBlobStore;
    use rm_store_sqlite::SqliteStore;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::net::TcpStream;

    struct Server {
        _dir: tempfile::TempDir,
        mail: Mail,
        addr: SocketAddr,
        account: Account,
        org: rm_core::OrgId,
    }

    async fn server(max_size: usize) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(org, "ana@example.org", "Ana", "x".into())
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

    async fn inbox(server: &Server) -> Vec<rm_mail::MessageRow> {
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
}
