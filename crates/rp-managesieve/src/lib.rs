//! ManageSieve (RFC 5804) for Sieve add-ons and command line tools, on
//! port 4190 with STARTTLS and SASL PLAIN (docs/sieve.md section 4.1).
//!
//! The session loop and the wire format are ours; every read and change of
//! a script goes through [`Backend`], which the server implements over
//! `rp_mail::Mail`, so ManageSieve and JMAP share one model of scripts.

mod backend;
mod mail;
pub mod wire;

pub use backend::{AccountInfo, Backend, Diag, Outcome, Refusal, ScriptEntry, ServiceInfo};
pub use mail::MailBackend;

use anyhow::Context;
use rp_net::Stream;
use rp_net::access::{Access, Listener};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use wire::{Decoder, Event, Token, response, string};

const MAX_AUTH_FAILURES: u32 = 3;
const READY: &str = "RustPost ManageSieve ready";
const TURNED_OFF: &str = "ManageSieve is turned off on this server";
const FILTERS_OFF: &str = "Mail filters are turned off for your account";

#[derive(Clone)]
pub struct Config {
    pub max_connections: usize,
    /// Failed logins, counted across connections and protocols, and the
    /// share of `max_connections` one client network may hold.
    pub access: Access,
    /// Before login (RFC 5804 §1.2 asks for a short one).
    pub login_timeout: Duration,
    /// After login.
    pub idle_timeout: Duration,
    pub tls: Option<TlsAcceptor>,
    /// Allows PLAIN before STARTTLS. Only for tests on a closed network:
    /// it exposes passwords on any real one.
    pub allow_plaintext_auth: bool,
}

impl Config {
    pub fn new() -> Self {
        Self {
            max_connections: 1024,
            access: Access::default(),
            login_timeout: Duration::from_secs(60),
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

/// Accepts connections until the listener fails, with scripts in `mail`.
pub async fn serve(
    listener: TcpListener,
    mail: rp_mail::Mail,
    config: Config,
) -> anyhow::Result<()> {
    serve_with(listener, Arc::new(MailBackend::new(mail)), config).await
}

/// Accepts connections until the listener fails.
pub async fn serve_with<B: Backend>(
    listener: TcpListener,
    backend: Arc<B>,
    config: Config,
) -> anyhow::Result<()> {
    let slots = config
        .access
        .slots(Listener::ManageSieve, config.max_connections);
    loop {
        let (tcp, peer) = listener.accept().await.context("accepting ManageSieve")?;
        let slot = match slots.admit(peer.ip()) {
            Ok(slot) => slot,
            Err(full) => {
                tracing::debug!(%peer, ?full, "managesieve connection refused: no slot");
                // Without waiting: the write must not hold up the accept loop.
                let _ = tcp.try_write(
                    response("BYE", Some("TRYLATER"), Some("Too many connections")).as_bytes(),
                );
                continue;
            }
        };
        let (backend, config) = (backend.clone(), config.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let mut session = Session::new(Stream::Plain(tcp), peer, backend, config);
            if let Err(error) = session.run().await {
                tracing::debug!(%peer, %error, "managesieve session ended with error");
            }
        });
    }
}

enum Flow {
    Continue,
    Close,
    /// OK was queued for STARTTLS: flush it, then do the handshake.
    StartTls,
}

struct Session<B: Backend> {
    stream: Option<Stream>,
    peer: SocketAddr,
    backend: Arc<B>,
    config: Config,
    decoder: Decoder,
    account: Option<(B::Account, String)>,
    /// An AUTHENTICATE waiting for the client's response.
    pending_auth: bool,
    auth_failures: u32,
    out: Vec<u8>,
}

impl<B: Backend> Session<B> {
    fn new(stream: Stream, peer: SocketAddr, backend: Arc<B>, config: Config) -> Self {
        Self {
            stream: Some(stream),
            peer,
            backend,
            config,
            decoder: Decoder::new(),
            account: None,
            pending_auth: false,
            auth_failures: 0,
            out: Vec::new(),
        }
    }

    fn stream(&mut self) -> anyhow::Result<&mut Stream> {
        self.stream.as_mut().context("connection is gone")
    }

    fn is_tls(&self) -> bool {
        self.stream.as_ref().is_some_and(Stream::is_tls)
    }

    fn push(&mut self, text: &str) {
        self.out.extend_from_slice(text.as_bytes());
    }

    fn ok(&mut self, text: Option<&str>) {
        self.push(&response("OK", None, text));
    }

    fn no(&mut self, code: Option<&str>, text: &str) {
        self.push(&response("NO", code, Some(text)));
    }

    async fn flush(&mut self) -> anyhow::Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let out = std::mem::take(&mut self.out);
        // Before login a client gets no more time to read an answer than to
        // send a command: it holds a slot that anyone can take.
        let limit = self.account.is_none().then_some(self.config.login_timeout);
        let stream = self.stream()?;
        rp_net::within(limit, async {
            stream.write_all(&out).await?;
            stream.flush().await
        })
        .await?;
        Ok(())
    }

    fn can_authenticate(&self) -> bool {
        self.is_tls() || self.config.allow_plaintext_auth
    }

    /// The capability lines (RFC 5804 §1.7), without the final OK.
    async fn capabilities(&mut self) -> anyhow::Result<()> {
        let (extensions, max_redirects, owner) = match &self.account {
            Some((account, _)) => {
                let info = self.backend.account_info(account).await?;
                (info.extensions, info.max_redirects, Some(info.login))
            }
            None => {
                let info = self.backend.service().await?;
                (info.extensions, info.max_redirects, None)
            }
        };
        let mut lines = vec![
            ("IMPLEMENTATION", Some("RustPost".to_owned())),
            (
                "SASL",
                Some(if self.can_authenticate() { "PLAIN" } else { "" }.to_owned()),
            ),
            ("SIEVE", Some(extensions.join(" "))),
        ];
        if self.config.tls.is_some() && !self.is_tls() && self.account.is_none() {
            lines.push(("STARTTLS", None));
        }
        lines.push(("MAXREDIRECTS", Some(max_redirects.to_string())));
        if let Some(owner) = owner {
            lines.push(("OWNER", Some(owner)));
        }
        lines.push(("VERSION", Some("1.0".to_owned())));
        for (name, value) in lines {
            let mut line = string(name);
            if let Some(value) = value {
                line.push(' ');
                line.push_str(&string(&value));
            }
            line.push_str("\r\n");
            self.push(&line);
        }
        Ok(())
    }

    async fn greet(&mut self) -> anyhow::Result<Flow> {
        match self.backend.service().await {
            Ok(info) if !info.enabled => {
                self.push(&response("BYE", None, Some(TURNED_OFF)));
                return Ok(Flow::Close);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(%error, "managesieve cannot read its settings");
                self.push(&response("BYE", Some("TRYLATER"), Some("Try again later")));
                return Ok(Flow::Close);
            }
        }
        if let Err(error) = self.capabilities().await {
            tracing::error!(%error, "managesieve capabilities failed");
            self.push(&response("BYE", Some("TRYLATER"), Some("Try again later")));
            return Ok(Flow::Close);
        }
        self.ok(Some(READY));
        Ok(Flow::Continue)
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let flow = self.greet().await?;
        self.flush().await?;
        if matches!(flow, Flow::Close) {
            let limit = Some(self.config.login_timeout);
            let _ = rp_net::within(limit, self.stream()?.shutdown()).await;
            return Ok(());
        }
        let mut chunk = vec![0; 64 * 1024];
        let mut last_event = Instant::now();
        loop {
            while let Some(event) = self.decoder.next_event() {
                let flow = self.handle_event(event).await;
                self.flush().await?;
                // Asking for the SASL response ends no command.
                if !self.pending_auth {
                    last_event = Instant::now();
                }
                match flow {
                    Flow::Continue => {}
                    Flow::Close => {
                        let limit = Some(self.config.login_timeout);
                        let _ = rp_net::within(limit, self.stream()?.shutdown()).await;
                        return Ok(());
                    }
                    Flow::StartTls => {
                        if !self.start_tls().await? {
                            return Ok(());
                        }
                        // The handshake took none of the next command's time.
                        last_event = Instant::now();
                    }
                }
            }
            // Before login the time is for the whole command, however many
            // reads it comes in.
            let until = if self.account.is_some() {
                Instant::now() + self.config.idle_timeout
            } else {
                last_event + self.config.login_timeout
            };
            let n = match timeout_at(until, self.stream()?.read(&mut chunk)).await {
                Ok(read) => read?,
                Err(_) => {
                    self.push(&response("BYE", None, Some("Idle timeout")));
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
}

/// The arguments of a command, taken in order.
struct Args {
    tokens: std::vec::IntoIter<Token>,
}

type Arg<T> = Result<T, &'static str>;

impl Args {
    fn string(&mut self) -> Arg<Vec<u8>> {
        match self.tokens.next() {
            Some(Token::String(bytes)) => Ok(bytes),
            _ => Err("expected a string"),
        }
    }

    /// A string that must be UTF-8 text, such as a script name.
    fn text(&mut self) -> Arg<String> {
        String::from_utf8(self.string()?).map_err(|_| "strings must be UTF-8")
    }

    fn opt_text(&mut self) -> Arg<Option<String>> {
        if self.tokens.as_slice().is_empty() {
            return Ok(None);
        }
        self.text().map(Some)
    }

    fn number(&mut self) -> Arg<u64> {
        match self.tokens.next() {
            Some(Token::Atom(atom)) if atom.bytes().all(|b| b.is_ascii_digit()) => {
                atom.parse().map_err(|_| "number too large")
            }
            _ => Err("expected a number"),
        }
    }

    fn end(&mut self) -> Arg<()> {
        match self.tokens.next() {
            None => Ok(()),
            Some(_) => Err("too many arguments"),
        }
    }
}

/// `NO` text for diagnostics: one per line, at most ten.
fn diagnostics_text(diags: &[Diag]) -> String {
    diags
        .iter()
        .take(10)
        .map(Diag::to_string)
        .collect::<Vec<_>>()
        .join("\r\n")
}

impl<B: Backend> Session<B> {
    async fn handle_event(&mut self, event: Event) -> Flow {
        match event {
            Event::TooLarge => {
                self.push(&response("BYE", None, Some("Line or literal too long")));
                Flow::Close
            }
            Event::Malformed(why) => {
                if std::mem::take(&mut self.pending_auth) {
                    self.no(None, "Authentication cancelled");
                } else {
                    self.no(None, &format!("Syntax error: {why}"));
                }
                Flow::Continue
            }
            Event::Command(tokens) => {
                if std::mem::take(&mut self.pending_auth) {
                    return self.auth_response(tokens).await;
                }
                match self.command(tokens).await {
                    Ok(flow) => flow,
                    Err(error) => {
                        tracing::error!(peer = %self.peer, %error, "managesieve command failed");
                        self.no(Some("TRYLATER"), "Try again later");
                        Flow::Continue
                    }
                }
            }
        }
    }

    async fn command(&mut self, tokens: Vec<Token>) -> anyhow::Result<Flow> {
        let mut tokens = tokens.into_iter();
        let Some(name) = tokens
            .next()
            .and_then(|t| t.as_atom().map(str::to_ascii_uppercase))
        else {
            self.no(None, "Syntax error: expected a command name");
            return Ok(Flow::Continue);
        };
        let mut args = Args { tokens };
        let flow = match name.as_str() {
            "CAPABILITY" => match args.end() {
                Ok(()) => {
                    self.capabilities().await?;
                    self.ok(None);
                    Flow::Continue
                }
                Err(why) => self.syntax(why),
            },
            "NOOP" => match args.opt_text().and_then(|tag| args.end().map(|()| tag)) {
                Ok(Some(tag)) => {
                    let code = format!("TAG {}", string(&tag));
                    self.push(&response("OK", Some(&code), Some("Done")));
                    Flow::Continue
                }
                Ok(None) => {
                    self.ok(None);
                    Flow::Continue
                }
                Err(why) => self.syntax(why),
            },
            "LOGOUT" => {
                self.ok(None);
                Flow::Close
            }
            "STARTTLS" => self.starttls_command(args),
            "AUTHENTICATE" => self.authenticate(args).await,
            _ => {
                let Some((account, _)) = self.account.clone() else {
                    let known = matches!(
                        name.as_str(),
                        "HAVESPACE"
                            | "PUTSCRIPT"
                            | "LISTSCRIPTS"
                            | "SETACTIVE"
                            | "GETSCRIPT"
                            | "DELETESCRIPT"
                            | "RENAMESCRIPT"
                            | "CHECKSCRIPT"
                    );
                    self.no(
                        None,
                        if known {
                            "Authenticate first"
                        } else {
                            "Unknown command"
                        },
                    );
                    return Ok(Flow::Continue);
                };
                match self.script_command(&name, &account, &mut args).await? {
                    Ok(flow) => flow,
                    Err(why) => self.syntax(why),
                }
            }
        };
        Ok(flow)
    }

    fn syntax(&mut self, why: &str) -> Flow {
        self.no(None, &format!("Syntax error: {why}"));
        Flow::Continue
    }

    /// The commands of a logged-in session that work on scripts.
    async fn script_command(
        &mut self,
        name: &str,
        account: &B::Account,
        args: &mut Args,
    ) -> anyhow::Result<Arg<Flow>> {
        let backend = self.backend.clone();
        match name {
            "HAVESPACE" => {
                let (script, size) = match (|| Ok((args.text()?, args.number()?, args.end()?)))() {
                    Ok((script, size, ())) => (script, size),
                    Err(why) => return Ok(Err(why)),
                };
                match backend.have_space(account, &script, size).await? {
                    Ok(()) => self.ok(None),
                    Err(refusal) => self.refused(refusal),
                }
            }
            "PUTSCRIPT" => {
                let (script, content) = match (|| Ok((args.text()?, args.string()?, args.end()?)))()
                {
                    Ok((script, content, ())) => (script, content),
                    Err(why) => return Ok(Err(why)),
                };
                let Ok(content) = String::from_utf8(content) else {
                    self.no(None, "A script must be UTF-8 text");
                    return Ok(Ok(Flow::Continue));
                };
                if content.is_empty() {
                    self.no(None, "A script cannot be empty");
                    return Ok(Ok(Flow::Continue));
                }
                match backend.put_script(account, &script, content).await? {
                    Ok(warnings) => self.ok_with_warnings(&warnings),
                    Err(refusal) => self.refused(refusal),
                }
            }
            "CHECKSCRIPT" => {
                let content = match (|| Ok((args.string()?, args.end()?)))() {
                    Ok((content, ())) => content,
                    Err(why) => return Ok(Err(why)),
                };
                let Ok(content) = String::from_utf8(content) else {
                    self.no(None, "A script must be UTF-8 text");
                    return Ok(Ok(Flow::Continue));
                };
                if content.is_empty() {
                    self.no(None, "A script cannot be empty");
                    return Ok(Ok(Flow::Continue));
                }
                match backend.check_script(account, &content).await? {
                    Ok(warnings) => self.ok_with_warnings(&warnings),
                    Err(errors) => self.no(None, &diagnostics_text(&errors)),
                }
            }
            "LISTSCRIPTS" => {
                if let Err(why) = args.end() {
                    return Ok(Err(why));
                }
                for script in backend.list_scripts(account).await? {
                    let mut line = string(&script.name);
                    if script.active {
                        line.push_str(" ACTIVE");
                    }
                    line.push_str("\r\n");
                    self.push(&line);
                }
                self.ok(None);
            }
            "SETACTIVE" => {
                let script = match (|| Ok((args.text()?, args.end()?)))() {
                    Ok((script, ())) => script,
                    Err(why) => return Ok(Err(why)),
                };
                let target = (!script.is_empty()).then_some(script.as_str());
                match backend.set_active(account, target).await? {
                    Ok(()) => self.ok(None),
                    Err(refusal) => self.refused(refusal),
                }
            }
            "GETSCRIPT" => {
                let script = match (|| Ok((args.text()?, args.end()?)))() {
                    Ok((script, ())) => script,
                    Err(why) => return Ok(Err(why)),
                };
                match backend.get_script(account, &script).await? {
                    Some(content) => {
                        self.push(&wire::literal(&content));
                        self.push("\r\n");
                        self.ok(None);
                    }
                    None => self.refused(Refusal::NotFound),
                }
            }
            "DELETESCRIPT" => {
                let script = match (|| Ok((args.text()?, args.end()?)))() {
                    Ok((script, ())) => script,
                    Err(why) => return Ok(Err(why)),
                };
                match backend.delete_script(account, &script).await? {
                    Ok(()) => self.ok(None),
                    Err(refusal) => self.refused(refusal),
                }
            }
            "RENAMESCRIPT" => {
                let (old, new) = match (|| Ok((args.text()?, args.text()?, args.end()?)))() {
                    Ok((old, new, ())) => (old, new),
                    Err(why) => return Ok(Err(why)),
                };
                match backend.rename_script(account, &old, &new).await? {
                    Ok(()) => self.ok(None),
                    Err(refusal) => self.refused(refusal),
                }
            }
            _ => self.no(None, "Unknown command"),
        }
        Ok(Ok(Flow::Continue))
    }

    fn ok_with_warnings(&mut self, warnings: &[Diag]) {
        if warnings.is_empty() {
            self.ok(None);
        } else {
            let text = diagnostics_text(warnings);
            self.push(&response("OK", Some("WARNINGS"), Some(&text)));
        }
    }

    /// The `NO` for a refused change (RFC 5804 §1.3 response codes).
    fn refused(&mut self, refusal: Refusal) {
        match refusal {
            Refusal::NotFound => self.no(Some("NONEXISTENT"), "There is no script with that name"),
            Refusal::NameTaken => self.no(
                Some("ALREADYEXISTS"),
                "A script with that name already exists",
            ),
            Refusal::InvalidName => self.no(None, "Invalid script name"),
            Refusal::TooLarge { max } => self.no(
                Some("QUOTA/MAXSIZE"),
                &format!("Scripts can be at most {max} bytes"),
            ),
            Refusal::TooManyScripts { max } => {
                self.no(Some("QUOTA/MAXSCRIPTS"), &format!("At most {max} scripts"))
            }
            Refusal::Invalid(errors) => self.no(None, &diagnostics_text(&errors)),
            Refusal::Active => self.no(Some("ACTIVE"), "You may not delete an active script"),
            Refusal::Disabled => self.no(None, FILTERS_OFF),
            Refusal::Suspended(reason) => {
                let mut text = String::from("Your mail filters were paused by an administrator");
                if let Some(reason) = reason.filter(|r| !r.is_empty()) {
                    text.push_str(": ");
                    text.push_str(&reason);
                }
                self.no(None, &text)
            }
        }
    }

    fn starttls_command(&mut self, mut args: Args) -> Flow {
        if let Err(why) = args.end() {
            return self.syntax(why);
        }
        if self.account.is_some() {
            self.no(None, "Already authenticated");
        } else if self.is_tls() {
            self.no(None, "TLS is already active");
        } else if self.config.tls.is_none() {
            self.no(None, "STARTTLS is not available");
        } else {
            self.ok(None);
            return Flow::StartTls;
        }
        Flow::Continue
    }

    /// The handshake after the OK, then the capabilities again (RFC 5804
    /// §2.2). False when the handshake failed and the session is over.
    async fn start_tls(&mut self) -> anyhow::Result<bool> {
        let acceptor = self.config.tls.clone().context("no TLS")?;
        // Whatever the client sent after STARTTLS was sent in the clear:
        // dropping it stops command injection.
        self.decoder.reset();
        let stream = self.stream.take().context("connection is gone")?;
        match timeout(self.config.login_timeout, stream.upgrade(&acceptor)).await {
            Ok(Ok(stream)) => self.stream = Some(stream),
            Ok(Err(error)) => {
                tracing::debug!(peer = %self.peer, %error, "managesieve tls handshake failed");
                return Ok(false);
            }
            Err(_) => {
                tracing::debug!(peer = %self.peer, "managesieve tls handshake timed out");
                return Ok(false);
            }
        }
        if let Err(error) = self.capabilities().await {
            tracing::error!(%error, "managesieve capabilities failed");
            self.push(&response("BYE", Some("TRYLATER"), Some("Try again later")));
            self.flush().await?;
            return Ok(false);
        }
        self.ok(None);
        self.flush().await?;
        Ok(true)
    }

    async fn authenticate(&mut self, mut args: Args) -> Flow {
        let parsed = (|| {
            let mechanism = match args.tokens.next() {
                Some(Token::String(bytes)) => String::from_utf8_lossy(&bytes).into_owned(),
                Some(Token::Atom(atom)) => atom,
                None => return Err("expected a mechanism"),
            };
            let initial = args.opt_text()?;
            args.end()?;
            Ok((mechanism, initial))
        })();
        let (mechanism, initial) = match parsed {
            Ok(parsed) => parsed,
            Err(why) => return self.syntax(why),
        };
        if self.account.is_some() {
            self.no(None, "Already authenticated");
            return Flow::Continue;
        }
        if !self.can_authenticate() {
            self.no(Some("ENCRYPT-NEEDED"), "Use STARTTLS first");
            return Flow::Continue;
        }
        if !mechanism.eq_ignore_ascii_case("PLAIN") {
            self.no(None, "Unsupported SASL mechanism");
            return Flow::Continue;
        }
        match initial {
            Some(data) => self.finish_plain(&data).await,
            None => {
                // An empty challenge; the client answers with a string.
                self.push("\"\"\r\n");
                self.pending_auth = true;
                Flow::Continue
            }
        }
    }

    async fn auth_response(&mut self, tokens: Vec<Token>) -> Flow {
        match tokens.as_slice() {
            [Token::String(data)] if data != b"*" => {
                let data = String::from_utf8_lossy(data).into_owned();
                self.finish_plain(&data).await
            }
            _ => {
                self.no(None, "Authentication cancelled");
                Flow::Continue
            }
        }
    }

    async fn finish_plain(&mut self, data: &str) -> Flow {
        let login = rp_identity::sasl::plain(data)
            .ok()
            .and_then(|plain| Some((plain.login()?.to_owned(), plain.password)));
        let Some((login, password)) = login else {
            return self.auth_failed();
        };
        // Failures are counted across connections and protocols.
        let Some(attempt) = self.config.access.login(self.peer.ip(), &login).await else {
            tracing::info!(peer = %self.peer, "managesieve login refused: too many attempts");
            self.push(&response(
                "BYE",
                Some("TRYLATER"),
                Some("Too many failed logins"),
            ));
            return Flow::Close;
        };
        let backend = self.backend.clone();
        let check = attempt.check(async move { backend.authenticate(&login, password).await });
        let account = match check.await {
            Ok(Some(account)) => account,
            Ok(None) => {
                tracing::info!(peer = %self.peer, "managesieve login failed");
                return self.auth_failed();
            }
            Err(error) => {
                tracing::error!(%error, "managesieve authentication failed");
                self.no(Some("TRYLATER"), "Try again later");
                return Flow::Continue;
            }
        };
        let info = match self.backend.account_info(&account).await {
            Ok(info) => info,
            Err(error) => {
                tracing::error!(%error, "managesieve cannot read the account's policy");
                self.no(Some("TRYLATER"), "Try again later");
                return Flow::Continue;
            }
        };
        if !info.service {
            self.push(&response("BYE", None, Some(TURNED_OFF)));
            return Flow::Close;
        }
        if !info.filters {
            self.no(None, FILTERS_OFF);
            return Flow::Continue;
        }
        tracing::info!(peer = %self.peer, login = %info.login, "managesieve login");
        self.account = Some((account, info.login));
        self.ok(None);
        Flow::Continue
    }

    fn auth_failed(&mut self) -> Flow {
        self.auth_failures += 1;
        if self.auth_failures >= MAX_AUTH_FAILURES {
            self.push(&response("BYE", None, Some("Too many failed logins")));
            return Flow::Close;
        }
        self.no(None, "Authentication failed");
        Flow::Continue
    }
}

#[cfg(test)]
mod mail_tests;
#[cfg(test)]
mod tests;
