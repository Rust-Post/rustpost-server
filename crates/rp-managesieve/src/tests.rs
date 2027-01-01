//! Session tests over an in-memory backend: every command and response
//! code of docs/sieve.md section 4.1, the capability lists before TLS,
//! after TLS and after login, and diagnostics as quoted strings and
//! literals. Tests against the real `Mail` are in `mail_tests.rs`.

use super::*;
use async_trait::async_trait;
use rp_net::access::AccessPolicy;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::Mutex;
use tokio::io::AsyncBufReadExt;
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub(crate) const EXTENSIONS: &str = "fileinto reject ereject envelope encoded-character imap4flags copy body variables vacation vacation-seconds relational comparator-i;ascii-numeric subaddress date index mailbox mailboxid special-use spamtest vnd.rustpost.attachment";

#[derive(Default)]
struct State {
    scripts: Vec<(String, String, bool)>,
    service_off: bool,
    filters_off: bool,
    suspended: bool,
}

struct Mock {
    state: Mutex<State>,
}

const MAX_SIZE: u64 = 100;
const MAX_SCRIPTS: usize = 2;

/// A stand-in compiler: `filein` is an unknown command, `"Archiv/` a
/// missing mailbox.
fn mock_compile(content: &str) -> Result<Vec<Diag>, Vec<Diag>> {
    let find = |needle: &str, message: &str| {
        content
            .split("\r\n")
            .enumerate()
            .flat_map(|(n, line)| {
                line.match_indices(needle).map(move |(at, _)| Diag {
                    line: n as u32 + 1,
                    column: line[..at].chars().count() as u32 + 1,
                    message: message.to_owned(),
                })
            })
            .collect::<Vec<_>>()
    };
    let errors = find("filein ", "unknown command \"filein\"");
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(find(
        "\"Archiv/",
        "mailbox \"Archiv/2026\" does not exist; mail will go to the Inbox",
    ))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 512 && !name.chars().any(char::is_control)
}

impl Mock {
    fn guard(&self, state: &State) -> Option<Refusal> {
        if state.filters_off {
            Some(Refusal::Disabled)
        } else if state.suspended {
            Some(Refusal::Suspended(Some("forwarding loop".into())))
        } else {
            None
        }
    }
}

#[async_trait]
impl Backend for Mock {
    type Account = String;

    async fn service(&self) -> anyhow::Result<ServiceInfo> {
        Ok(ServiceInfo {
            enabled: !self.state.lock().unwrap().service_off,
            extensions: EXTENSIONS.split(' ').map(str::to_owned).collect(),
            max_redirects: 4,
        })
    }

    async fn authenticate(&self, login: &str, password: String) -> anyhow::Result<Option<String>> {
        if login == "boom" {
            anyhow::bail!("database down");
        }
        Ok((login == ANA && password == test_password()).then(|| login.to_owned()))
    }

    async fn account_info(&self, account: &String) -> anyhow::Result<AccountInfo> {
        let state = self.state.lock().unwrap();
        Ok(AccountInfo {
            login: account.clone(),
            service: !state.service_off,
            filters: !state.filters_off,
            extensions: EXTENSIONS
                .split(' ')
                .filter(|e| !e.starts_with("vacation"))
                .map(str::to_owned)
                .collect(),
            max_redirects: 2,
        })
    }

    async fn list_scripts(&self, _: &String) -> anyhow::Result<Vec<ScriptEntry>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .scripts
            .iter()
            .map(|(name, _, active)| ScriptEntry {
                name: name.clone(),
                active: *active,
            })
            .collect())
    }

    async fn get_script(&self, _: &String, name: &str) -> anyhow::Result<Option<String>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .scripts
            .iter()
            .find(|s| s.0 == name)
            .map(|s| s.1.clone()))
    }

    async fn put_script(&self, _: &String, name: &str, content: String) -> Outcome<Vec<Diag>> {
        let mut state = self.state.lock().unwrap();
        if let Some(refusal) = self.guard(&state) {
            return Ok(Err(refusal));
        }
        if !valid_name(name) {
            return Ok(Err(Refusal::InvalidName));
        }
        if content.len() as u64 > MAX_SIZE {
            return Ok(Err(Refusal::TooLarge { max: MAX_SIZE }));
        }
        let warnings = match mock_compile(&content) {
            Ok(warnings) => warnings,
            Err(errors) => return Ok(Err(Refusal::Invalid(errors))),
        };
        let count = state.scripts.len();
        match state.scripts.iter_mut().find(|s| s.0 == name) {
            Some(script) => script.1 = content,
            None if count >= MAX_SCRIPTS => {
                return Ok(Err(Refusal::TooManyScripts {
                    max: MAX_SCRIPTS as u32,
                }));
            }
            None => state.scripts.push((name.to_owned(), content, false)),
        }
        Ok(Ok(warnings))
    }

    async fn check_script(
        &self,
        _: &String,
        content: &str,
    ) -> anyhow::Result<Result<Vec<Diag>, Vec<Diag>>> {
        Ok(mock_compile(content))
    }

    async fn have_space(&self, _: &String, name: &str, size: u64) -> Outcome<()> {
        let state = self.state.lock().unwrap();
        if !valid_name(name) {
            return Ok(Err(Refusal::InvalidName));
        }
        if size > MAX_SIZE {
            return Ok(Err(Refusal::TooLarge { max: MAX_SIZE }));
        }
        let exists = state.scripts.iter().any(|s| s.0 == name);
        if !exists && state.scripts.len() >= MAX_SCRIPTS {
            return Ok(Err(Refusal::TooManyScripts {
                max: MAX_SCRIPTS as u32,
            }));
        }
        Ok(Ok(()))
    }

    async fn set_active(&self, _: &String, name: Option<&str>) -> Outcome<()> {
        let mut state = self.state.lock().unwrap();
        if let Some(refusal) = self.guard(&state) {
            return Ok(Err(refusal));
        }
        if let Some(name) = name
            && !state.scripts.iter().any(|s| s.0 == name)
        {
            return Ok(Err(Refusal::NotFound));
        }
        for script in &mut state.scripts {
            script.2 = Some(script.0.as_str()) == name;
        }
        Ok(Ok(()))
    }

    async fn rename_script(&self, _: &String, old: &str, new: &str) -> Outcome<()> {
        let mut state = self.state.lock().unwrap();
        if !valid_name(new) {
            return Ok(Err(Refusal::InvalidName));
        }
        if state.scripts.iter().any(|s| s.0 == new) {
            return Ok(Err(Refusal::NameTaken));
        }
        match state.scripts.iter_mut().find(|s| s.0 == old) {
            Some(script) => script.0 = new.to_owned(),
            None => return Ok(Err(Refusal::NotFound)),
        }
        Ok(Ok(()))
    }

    async fn delete_script(&self, _: &String, name: &str) -> Outcome<()> {
        let mut state = self.state.lock().unwrap();
        let Some(at) = state.scripts.iter().position(|s| s.0 == name) else {
            return Ok(Err(Refusal::NotFound));
        };
        if state.scripts[at].2 {
            return Ok(Err(Refusal::Active));
        }
        state.scripts.remove(at);
        Ok(Ok(()))
    }
}

pub(crate) fn tls_pair() -> (TlsAcceptor, TlsConnector) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let der = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        TlsAcceptor::from(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    )
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// A scripted client that reads whole responses, literals included.
pub(crate) struct Client {
    io: BufReader<Box<dyn Io>>,
}

impl Client {
    pub async fn connect(addr: SocketAddr) -> (Self, String) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = Self {
            io: BufReader::new(Box::new(tcp)),
        };
        let greeting = client.response().await;
        (client, greeting)
    }

    /// A plaintext connection that logged in (needs allow_plaintext_auth).
    pub async fn login(addr: SocketAddr, user: &str, password: &str) -> Self {
        let (mut client, _) = Self::connect(addr).await;
        let plain = rp_identity::sasl::encode_plain(user, password);
        let reply = client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await;
        assert_eq!(reply, "OK\r\n");
        client
    }

    pub async fn send(&mut self, bytes: &[u8]) {
        self.io.get_mut().write_all(bytes).await.unwrap();
        self.io.get_mut().flush().await.unwrap();
    }

    /// Sends one command line and reads its response.
    pub async fn run(&mut self, line: &str) -> String {
        self.send(format!("{line}\r\n").as_bytes()).await;
        self.response().await
    }

    /// Reads up to and including an `OK`, `NO` or `BYE` line.
    pub async fn response(&mut self) -> String {
        let mut all = String::new();
        loop {
            let line = self.line().await;
            assert!(!line.is_empty(), "connection closed after {all:?}");
            let done = ["OK", "NO", "BYE"].iter().any(|kind| {
                line.strip_prefix(kind)
                    .is_some_and(|rest| rest.starts_with([' ', '\r']))
            });
            all.push_str(&line);
            if done {
                return all;
            }
        }
    }

    /// One line, with any literal it announces appended.
    pub async fn line(&mut self) -> String {
        let mut line = String::new();
        self.io.read_line(&mut line).await.unwrap();
        while let Some(n) = literal_len(&line) {
            let mut bytes = vec![0; n];
            self.io.read_exact(&mut bytes).await.unwrap();
            line.push_str(std::str::from_utf8(&bytes).unwrap());
            let mut rest = String::new();
            self.io.read_line(&mut rest).await.unwrap();
            line.push_str(&rest);
        }
        line
    }

    pub async fn closed(&mut self) -> bool {
        let mut rest = Vec::new();
        matches!(self.io.read_to_end(&mut rest).await, Ok(0))
    }

    pub async fn starttls(&mut self, connector: &TlsConnector) -> String {
        assert_eq!(self.run("STARTTLS").await, "OK\r\n");
        let io = std::mem::replace(&mut self.io, BufReader::new(placeholder()));
        assert!(io.buffer().is_empty());
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), io.into_inner())
            .await
            .unwrap();
        self.io = BufReader::new(Box::new(tls));
        self.response().await
    }
}

fn literal_len(line: &str) -> Option<usize> {
    let inner = line.strip_suffix("}\r\n")?;
    let open = inner.rfind('{')?;
    inner[open + 1..].parse().ok()
}

/// A stream that is never used; a placeholder while swapping streams.
fn placeholder() -> Box<dyn Io> {
    Box::new(tokio::io::duplex(1).0)
}

struct Harness {
    addr: SocketAddr,
    mock: Arc<Mock>,
    connector: TlsConnector,
}

async fn start(configure: impl FnOnce(&mut Config)) -> Harness {
    let (acceptor, connector) = tls_pair();
    let mock = Arc::new(Mock {
        state: Mutex::new(State::default()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut config = Config::new();
    config.tls = Some(acceptor);
    configure(&mut config);
    tokio::spawn(serve_with(listener, mock.clone(), config));
    Harness {
        addr,
        mock,
        connector,
    }
}

async fn plaintext() -> Harness {
    start(|config| config.allow_plaintext_auth = true).await
}

const ANA: &str = "ana@example.org";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| std::process::id().to_string());
    PASSWORD.as_str()
}

fn capability_lines(
    sasl: &str,
    starttls: bool,
    sieve: &str,
    max: u32,
    owner: Option<&str>,
) -> String {
    let mut out = format!(
        "\"IMPLEMENTATION\" \"RustPost\"\r\n\"SASL\" \"{sasl}\"\r\n\"SIEVE\" \"{sieve}\"\r\n"
    );
    if starttls {
        out.push_str("\"STARTTLS\"\r\n");
    }
    out.push_str(&format!("\"MAXREDIRECTS\" \"{max}\"\r\n"));
    if let Some(owner) = owner {
        out.push_str(&format!("\"OWNER\" \"{owner}\"\r\n"));
    }
    out.push_str("\"VERSION\" \"1.0\"\r\n");
    out
}

fn account_extensions() -> String {
    EXTENSIONS
        .split(' ')
        .filter(|e| !e.starts_with("vacation"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[tokio::test]
async fn capabilities_before_tls_after_tls_and_after_login() {
    let harness = start(|_| {}).await;
    let (mut client, greeting) = Client::connect(harness.addr).await;
    assert_eq!(
        greeting,
        capability_lines("", true, EXTENSIONS, 4, None) + "OK \"RustPost ManageSieve ready\"\r\n"
    );
    assert_eq!(
        client.run("capability").await,
        capability_lines("", true, EXTENSIONS, 4, None) + "OK\r\n"
    );
    let plain = rp_identity::sasl::encode_plain(ANA, test_password());
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await,
        "NO (ENCRYPT-NEEDED) \"Use STARTTLS first\"\r\n"
    );
    let after_tls = client.starttls(&harness.connector).await;
    assert_eq!(
        after_tls,
        capability_lines("PLAIN", false, EXTENSIONS, 4, None) + "OK\r\n"
    );
    assert_eq!(
        client.run("STARTTLS").await,
        "NO \"TLS is already active\"\r\n"
    );
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await,
        "OK\r\n",
        "no capabilities after login: no security layer (RFC 5804 §2.1)"
    );
    assert_eq!(
        client.run("CAPABILITY").await,
        capability_lines("PLAIN", false, &account_extensions(), 2, Some(ANA)) + "OK\r\n"
    );
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await,
        "NO \"Already authenticated\"\r\n"
    );
    assert_eq!(client.run("LOGOUT").await, "OK\r\n");
    assert!(client.closed().await);
}

#[tokio::test]
async fn plaintext_auth_when_allowed_and_no_starttls_without_tls() {
    let harness = start(|config| {
        config.tls = None;
        config.allow_plaintext_auth = true;
    })
    .await;
    let (mut client, greeting) = Client::connect(harness.addr).await;
    assert!(greeting.contains("\"SASL\" \"PLAIN\"\r\n"), "{greeting}");
    assert!(!greeting.contains("STARTTLS"), "{greeting}");
    assert_eq!(
        client.run("STARTTLS").await,
        "NO \"STARTTLS is not available\"\r\n"
    );
}

#[tokio::test]
async fn bytes_pipelined_after_starttls_are_dropped() {
    let harness = start(|_| {}).await;
    let (mut client, _) = Client::connect(harness.addr).await;
    // An attacker in the middle appends a command in the clear.
    client.send(b"STARTTLS\r\nLOGOUT\r\n").await;
    assert_eq!(client.response().await, "OK\r\n");
    let io = std::mem::replace(&mut client.io, BufReader::new(placeholder()));
    let tls = harness
        .connector
        .connect(ServerName::try_from("localhost").unwrap(), io.into_inner())
        .await
        .unwrap();
    client.io = BufReader::new(Box::new(tls));
    let after = client.response().await;
    assert!(after.ends_with("\"VERSION\" \"1.0\"\r\nOK\r\n"), "{after}");
    assert_eq!(client.run("NOOP").await, "OK\r\n", "still connected");
}

#[tokio::test]
async fn authenticate_with_and_without_initial_response() {
    let harness = plaintext().await;
    let plain = rp_identity::sasl::encode_plain(ANA, test_password());

    let (mut client, _) = Client::connect(harness.addr).await;
    client.send(b"AUTHENTICATE \"PLAIN\"\r\n").await;
    assert_eq!(client.line().await, "\"\"\r\n", "an empty challenge");
    assert_eq!(client.run(&format!("\"{plain}\"")).await, "OK\r\n");

    // The response as a literal, and the mechanism in lower case.
    let (mut client, _) = Client::connect(harness.addr).await;
    client.send(b"AUTHENTICATE \"plain\"\r\n").await;
    assert_eq!(client.line().await, "\"\"\r\n");
    let reply = client
        .run(&format!("{{{}+}}\r\n{plain}", plain.len()))
        .await;
    assert_eq!(reply, "OK\r\n");

    // "*" cancels.
    let (mut client, _) = Client::connect(harness.addr).await;
    client.send(b"AUTHENTICATE \"PLAIN\"\r\n").await;
    assert_eq!(client.line().await, "\"\"\r\n");
    assert_eq!(
        client.run("\"*\"").await,
        "NO \"Authentication cancelled\"\r\n"
    );
    assert_eq!(
        client.run("LISTSCRIPTS").await,
        "NO \"Authenticate first\"\r\n"
    );
    assert_eq!(
        client.run("AUTHENTICATE \"SCRAM-SHA-1\"").await,
        "NO \"Unsupported SASL mechanism\"\r\n"
    );
}

#[tokio::test]
async fn three_failed_logins_end_the_session() {
    let harness = plaintext().await;
    let (mut client, _) = Client::connect(harness.addr).await;
    let wrong_password = format!("{}-wrong", std::process::id());
    let wrong = rp_identity::sasl::encode_plain(ANA, &wrong_password);
    for _ in 0..2 {
        assert_eq!(
            client
                .run(&format!("AUTHENTICATE \"PLAIN\" \"{wrong}\""))
                .await,
            "NO \"Authentication failed\"\r\n"
        );
    }
    // A proxy login counts as a failure too.
    let proxy = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .encode(format!("bo@example.org\0{ANA}\0{}", test_password()))
    };
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{proxy}\""))
            .await,
        "BYE \"Too many failed logins\"\r\n"
    );
    assert!(client.closed().await);
}

#[tokio::test]
async fn backend_failures_answer_trylater() {
    let harness = plaintext().await;
    let (mut client, _) = Client::connect(harness.addr).await;
    let plain = rp_identity::sasl::encode_plain("boom", test_password());
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await,
        "NO (TRYLATER) \"Try again later\"\r\n"
    );
}

#[tokio::test]
async fn commands_before_login() {
    let harness = plaintext().await;
    let (mut client, _) = Client::connect(harness.addr).await;
    for command in [
        "HAVESPACE \"a\" 10",
        "PUTSCRIPT \"a\" {4+}\r\nkeep",
        "LISTSCRIPTS",
        "SETACTIVE \"a\"",
        "GETSCRIPT \"a\"",
        "DELETESCRIPT \"a\"",
        "RENAMESCRIPT \"a\" \"b\"",
        "CHECKSCRIPT \"keep;\"",
    ] {
        assert_eq!(
            client.run(command).await,
            "NO \"Authenticate first\"\r\n",
            "{command}"
        );
    }
    assert_eq!(client.run("NOOP").await, "OK\r\n");
    assert_eq!(
        client.run("UNAUTHENTICATE").await,
        "NO \"Unknown command\"\r\n"
    );
    assert_eq!(client.run("LOGOUT").await, "OK\r\n");
}

#[tokio::test]
async fn noop_echoes_its_tag() {
    let harness = plaintext().await;
    let (mut client, _) = Client::connect(harness.addr).await;
    assert_eq!(
        client.run("NOOP \"STARTTLS-SYNC-42\"").await,
        "OK (TAG \"STARTTLS-SYNC-42\") \"Done\"\r\n"
    );
    assert_eq!(
        client.run("NOOP {3+}\r\na\"b").await,
        "OK (TAG \"a\\\"b\") \"Done\"\r\n"
    );
    assert_eq!(
        client.run("NOOP \"a\" \"b\"").await,
        "NO \"Syntax error: too many arguments\"\r\n"
    );
}

#[tokio::test]
async fn putscript_listscripts_getscript_setactive() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    let script = "require \"fileinto\";\r\nfileinto \"Work\";\r\n";
    let put = format!("PUTSCRIPT \"work\" {{{}+}}\r\n{script}", script.len());
    assert_eq!(client.run(&put).await, "OK\r\n");
    // A synchronizing literal works too, without a continuation.
    let put = format!("PUTSCRIPT \"other \\\"one\\\"\" {{{}}}\r\n{script}", 5);
    assert_eq!(
        client.run(&put[..put.len() - script.len() + 5]).await,
        "OK\r\n"
    );
    assert_eq!(
        client.run("LISTSCRIPTS").await,
        "\"work\"\r\n\"other \\\"one\\\"\"\r\nOK\r\n"
    );
    assert_eq!(client.run("SETACTIVE \"work\"").await, "OK\r\n");
    assert_eq!(
        client.run("LISTSCRIPTS").await,
        "\"work\" ACTIVE\r\n\"other \\\"one\\\"\"\r\nOK\r\n"
    );
    assert_eq!(
        client.run("GETSCRIPT \"work\"").await,
        format!("{{{}}}\r\n{script}\r\nOK\r\n", script.len()),
        "byte for byte, as a literal"
    );
    assert_eq!(
        client.run("SETACTIVE \"missing\"").await,
        "NO (NONEXISTENT) \"There is no script with that name\"\r\n"
    );
    assert_eq!(
        client.run("GETSCRIPT \"missing\"").await,
        "NO (NONEXISTENT) \"There is no script with that name\"\r\n"
    );
    assert_eq!(client.run("SETACTIVE \"\"").await, "OK\r\n");
    assert_eq!(
        client.run("SETACTIVE \"\"").await,
        "OK\r\n",
        "nothing active is OK"
    );
    assert!(!client.run("LISTSCRIPTS").await.contains("ACTIVE"));
}

#[tokio::test]
async fn putscript_refusals_and_diagnostics() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    assert_eq!(
        client.run("PUTSCRIPT \"a\" \"\"").await,
        "NO \"A script cannot be empty\"\r\n"
    );
    client.send(b"PUTSCRIPT \"a\" {2+}\r\n\xff\xfe\r\n").await;
    assert_eq!(
        client.response().await,
        "NO \"A script must be UTF-8 text\"\r\n"
    );
    let big = "#".repeat(MAX_SIZE as usize + 1);
    assert_eq!(
        client
            .run(&format!("PUTSCRIPT \"a\" {{{}+}}\r\n{big}", big.len()))
            .await,
        "NO (QUOTA/MAXSIZE) \"Scripts can be at most 100 bytes\"\r\n"
    );
    assert_eq!(
        client.run("PUTSCRIPT \"bad\\\\\" \"x\"").await,
        "OK\r\n",
        "a backslash is a valid name character"
    );
    assert_eq!(
        client.run("PUTSCRIPT {1+}\r\n\u{1} \"keep;\"").await,
        "NO \"Invalid script name\"\r\n"
    );

    // One error: a quoted string.
    let one = "require \"fileinto\";\r\nif true { filein \"Work\"; }\r\n";
    assert_eq!(
        client
            .run(&format!("PUTSCRIPT \"w\" {{{}+}}\r\n{one}", one.len()))
            .await,
        "NO \"line 2, column 11: unknown command \\\"filein\\\"\"\r\n"
    );
    // Several: a literal, one per line.
    let two = "filein \"a\";\r\nfilein \"b\";\r\n";
    let text = "line 1, column 1: unknown command \"filein\"\r\nline 2, column 1: unknown command \"filein\"";
    assert_eq!(
        client
            .run(&format!("PUTSCRIPT \"w\" {{{}+}}\r\n{two}", two.len()))
            .await,
        format!("NO {{{}}}\r\n{text}\r\n", text.len())
    );
    assert!(
        !client.run("LISTSCRIPTS").await.contains("\"w\""),
        "nothing stored"
    );

    // A warning.
    let warn = "require [\"fileinto\"]; fileinto \"Archiv/2026\";";
    assert_eq!(
        client
            .run(&format!("PUTSCRIPT \"w\" {{{}+}}\r\n{warn}", warn.len()))
            .await,
        "OK (WARNINGS) \"line 1, column 32: mailbox \\\"Archiv/2026\\\" does not exist; mail will go to the Inbox\"\r\n"
    );
    // Two scripts exist now: a third is over quota, replacing one is not.
    assert_eq!(
        client.run("PUTSCRIPT \"third\" \"keep;\"").await,
        "NO (QUOTA/MAXSCRIPTS) \"At most 2 scripts\"\r\n"
    );
    assert_eq!(client.run("PUTSCRIPT \"w\" \"keep;\"").await, "OK\r\n");
}

#[tokio::test]
async fn havespace_codes() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    assert_eq!(client.run("HAVESPACE \"a\" 100").await, "OK\r\n");
    assert_eq!(
        client.run("HAVESPACE \"a\" 101").await,
        "NO (QUOTA/MAXSIZE) \"Scripts can be at most 100 bytes\"\r\n"
    );
    assert_eq!(client.run("PUTSCRIPT \"a\" \"keep;\"").await, "OK\r\n");
    assert_eq!(client.run("PUTSCRIPT \"b\" \"keep;\"").await, "OK\r\n");
    assert_eq!(
        client.run("HAVESPACE \"c\" 10").await,
        "NO (QUOTA/MAXSCRIPTS) \"At most 2 scripts\"\r\n"
    );
    assert_eq!(
        client.run("HAVESPACE \"a\" 10").await,
        "OK\r\n",
        "replacing needs no new slot"
    );
    assert_eq!(
        client.run("HAVESPACE \"\" 10").await,
        "NO \"Invalid script name\"\r\n"
    );
    assert_eq!(
        client.run("HAVESPACE \"a\" ten").await,
        "NO \"Syntax error: expected a number\"\r\n"
    );
    assert_eq!(
        client.run("HAVESPACE \"a\"").await,
        "NO \"Syntax error: expected a number\"\r\n"
    );
}

#[tokio::test]
async fn checkscript_never_stores() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    assert_eq!(client.run("CHECKSCRIPT \"keep;\"").await, "OK\r\n");
    let warn = "fileinto \"Archiv/2026\";";
    assert!(
        client
            .run(&format!("CHECKSCRIPT {{{}+}}\r\n{warn}", warn.len()))
            .await
            .starts_with("OK (WARNINGS) \"line 1, column 10: ")
    );
    assert_eq!(
        client.run("CHECKSCRIPT \"filein 1;\"").await,
        "NO \"line 1, column 1: unknown command \\\"filein\\\"\"\r\n"
    );
    let big = "#".repeat(MAX_SIZE as usize + 50);
    assert_eq!(
        client
            .run(&format!("CHECKSCRIPT {{{}+}}\r\n{big}", big.len()))
            .await,
        "OK\r\n",
        "no quota check (RFC 5804 §2.12)"
    );
    assert_eq!(client.run("LISTSCRIPTS").await, "OK\r\n");
}

#[tokio::test]
async fn rename_and_delete() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    client.run("PUTSCRIPT \"a\" \"keep;\"").await;
    client.run("PUTSCRIPT \"b\" \"keep;\"").await;
    assert_eq!(client.run("SETACTIVE \"a\"").await, "OK\r\n");
    assert_eq!(
        client.run("RENAMESCRIPT \"a\" \"b\"").await,
        "NO (ALREADYEXISTS) \"A script with that name already exists\"\r\n"
    );
    assert_eq!(
        client.run("RENAMESCRIPT \"x\" \"y\"").await,
        "NO (NONEXISTENT) \"There is no script with that name\"\r\n"
    );
    assert_eq!(client.run("RENAMESCRIPT \"a\" \"c\"").await, "OK\r\n");
    assert_eq!(
        client.run("LISTSCRIPTS").await,
        "\"c\" ACTIVE\r\n\"b\"\r\nOK\r\n",
        "the active script stays active"
    );
    assert_eq!(
        client.run("DELETESCRIPT \"c\"").await,
        "NO (ACTIVE) \"You may not delete an active script\"\r\n"
    );
    assert_eq!(
        client.run("DELETESCRIPT \"x\"").await,
        "NO (NONEXISTENT) \"There is no script with that name\"\r\n"
    );
    assert_eq!(client.run("DELETESCRIPT \"b\"").await, "OK\r\n");
    assert_eq!(client.run("LISTSCRIPTS").await, "\"c\" ACTIVE\r\nOK\r\n");
}

#[tokio::test]
async fn pipelined_commands_answer_in_order() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    client
        .send(b"PUTSCRIPT \"p\" {5+}\r\nkeep;\r\nSETACTIVE \"p\"\r\nLISTSCRIPTS\r\nGETSCRIPT \"p\"\r\n")
        .await;
    assert_eq!(client.response().await, "OK\r\n");
    assert_eq!(client.response().await, "OK\r\n");
    assert_eq!(client.response().await, "\"p\" ACTIVE\r\nOK\r\n");
    assert_eq!(client.response().await, "{5}\r\nkeep;\r\nOK\r\n");
}

#[tokio::test]
async fn syntax_errors() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    assert_eq!(
        client.run("GETSCRIPT").await,
        "NO \"Syntax error: expected a string\"\r\n"
    );
    assert_eq!(
        client.run("GETSCRIPT a").await,
        "NO \"Syntax error: expected a string\"\r\n"
    );
    assert_eq!(
        client.run("LISTSCRIPTS \"x\"").await,
        "NO \"Syntax error: too many arguments\"\r\n"
    );
    assert_eq!(
        client.run("GETSCRIPT \"open").await,
        "NO \"Syntax error: unterminated quoted string\"\r\n"
    );
    assert_eq!(
        client.run("\"quoted\"").await,
        "NO \"Syntax error: expected a command name\"\r\n"
    );
    assert_eq!(client.run("FROBNICATE").await, "NO \"Unknown command\"\r\n");
    assert_eq!(
        client.run("STARTTLS").await,
        "NO \"Already authenticated\"\r\n"
    );
}

#[tokio::test]
async fn a_too_long_line_ends_the_session() {
    let harness = plaintext().await;
    let (mut client, _) = Client::connect(harness.addr).await;
    let long = format!("NOOP \"{}\"", "x".repeat(wire::MAX_LINE));
    assert_eq!(
        client.run(&long).await,
        "BYE \"Line or literal too long\"\r\n"
    );
    assert!(client.closed().await);
}

#[tokio::test]
async fn idle_timeout_before_login() {
    let harness = start(|config| {
        config.allow_plaintext_auth = true;
        config.login_timeout = Duration::from_millis(100);
    })
    .await;
    let (mut client, _) = Client::connect(harness.addr).await;
    assert_eq!(client.response().await, "BYE \"Idle timeout\"\r\n");
}

#[tokio::test]
async fn service_switched_off_answers_bye() {
    let harness = plaintext().await;
    harness.mock.state.lock().unwrap().service_off = true;
    let (mut client, greeting) = Client::connect(harness.addr).await;
    assert_eq!(
        greeting,
        "BYE \"ManageSieve is turned off on this server\"\r\n"
    );
    assert!(client.closed().await);
}

#[tokio::test]
async fn filters_off_for_the_account_refuses_login_after_the_password() {
    let harness = plaintext().await;
    harness.mock.state.lock().unwrap().filters_off = true;
    let (mut client, _) = Client::connect(harness.addr).await;
    let wrong_password = format!("{}-wrong", std::process::id());
    let wrong = rp_identity::sasl::encode_plain(ANA, &wrong_password);
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{wrong}\""))
            .await,
        "NO \"Authentication failed\"\r\n",
        "a wrong password says nothing about the account"
    );
    let plain = rp_identity::sasl::encode_plain(ANA, test_password());
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{plain}\""))
            .await,
        "NO \"Mail filters are turned off for your account\"\r\n"
    );
}

#[tokio::test]
async fn suspended_accounts_cannot_change_scripts() {
    let harness = plaintext().await;
    let mut client = Client::login(harness.addr, ANA, test_password()).await;
    harness.mock.state.lock().unwrap().suspended = true;
    assert_eq!(
        client.run("PUTSCRIPT \"a\" \"keep;\"").await,
        "NO \"Your mail filters were paused by an administrator: forwarding loop\"\r\n"
    );
}

#[tokio::test]
async fn failed_logins_count_across_connections() {
    let harness = start(|config| {
        config.allow_plaintext_auth = true;
        config.access = Access::new(AccessPolicy {
            failed_per_user: 2,
            ..AccessPolicy::default()
        });
    })
    .await;
    let wrong_password = format!("{}-wrong", std::process::id());
    let wrong = rp_identity::sasl::encode_plain(ANA, &wrong_password);
    for _ in 0..2 {
        let (mut client, _) = Client::connect(harness.addr).await;
        assert_eq!(
            client
                .run(&format!("AUTHENTICATE \"PLAIN\" \"{wrong}\""))
                .await,
            "NO \"Authentication failed\"\r\n"
        );
    }
    // Now even the right password is not checked.
    let right = rp_identity::sasl::encode_plain(ANA, test_password());
    let (mut client, _) = Client::connect(harness.addr).await;
    assert_eq!(
        client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{right}\""))
            .await,
        "BYE (TRYLATER) \"Too many failed logins\"\r\n"
    );
    assert!(client.closed().await);
}

#[tokio::test]
async fn one_client_holds_only_its_share_of_connections() {
    let harness = start(|config| {
        let mut policy = AccessPolicy::default();
        policy.connections.managesieve = 1;
        config.access = Access::new(policy);
    })
    .await;
    let (_held, _) = Client::connect(harness.addr).await;
    let (_, refused) = Client::connect(harness.addr).await;
    assert_eq!(refused, "BYE (TRYLATER) \"Too many connections\"\r\n");
}

#[tokio::test]
async fn logins_that_could_not_be_checked_are_not_failures() {
    let access = Access::new(AccessPolicy {
        failed_per_client: 2,
        ..AccessPolicy::default()
    });
    let harness = start(|config| {
        config.allow_plaintext_auth = true;
        config.access = access;
    })
    .await;
    let boom = rp_identity::sasl::encode_plain("boom", test_password());
    for _ in 0..4 {
        let (mut client, _) = Client::connect(harness.addr).await;
        let reply = client
            .run(&format!("AUTHENTICATE \"PLAIN\" \"{boom}\""))
            .await;
        assert_eq!(reply, "NO (TRYLATER) \"Try again later\"\r\n");
    }
    Client::login(harness.addr, ANA, test_password()).await;
}

#[tokio::test]
async fn the_time_before_login_is_for_each_whole_command() {
    let harness = start(|config| config.login_timeout = Duration::from_secs(1)).await;
    let (mut client, _) = Client::connect(harness.addr).await;
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(client.run("NOOP").await.starts_with("OK"));
    }
    for _ in 0..20 {
        client.send(b"a").await;
        let quiet = Duration::from_millis(200);
        if let Ok(reply) = tokio::time::timeout(quiet, client.response()).await {
            assert_eq!(reply, "BYE \"Idle timeout\"\r\n");
            return;
        }
    }
    panic!("the command may take for ever");
}

#[tokio::test]
async fn a_client_that_reads_nothing_gives_its_slot_back() {
    let harness = start(|config| {
        let mut policy = AccessPolicy::default();
        policy.connections.managesieve = 1;
        config.access = Access::new(policy);
        config.login_timeout = Duration::from_millis(300);
    })
    .await;
    let (mut client, _) = Client::connect(harness.addr).await;
    let flood = tokio::spawn(async move {
        let commands = "CAPABILITY\r\n".repeat(400_000);
        let _ = client.io.get_mut().write_all(commands.as_bytes()).await;
        // Neither reading nor closing.
        std::future::pending::<()>().await;
    });
    let mut greeting = String::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        (_, greeting) = Client::connect(harness.addr).await;
        if !greeting.starts_with("BYE") {
            break;
        }
    }
    assert!(!greeting.starts_with("BYE"), "{greeting}");
    flood.abort();
}

#[tokio::test]
async fn a_client_silent_in_the_tls_handshake_is_closed() {
    let harness = start(|config| config.login_timeout = Duration::from_millis(300)).await;
    let (mut client, _) = Client::connect(harness.addr).await;
    assert_eq!(client.run("STARTTLS").await, "OK\r\n");
    let closed = tokio::time::timeout(Duration::from_secs(10), client.closed()).await;
    assert!(closed.expect("the connection is still open"));
}

#[tokio::test]
async fn the_tls_handshake_takes_no_time_of_the_next_command() {
    let harness = start(|config| config.login_timeout = Duration::from_secs(4)).await;
    let (mut client, _) = Client::connect(harness.addr).await;
    assert_eq!(client.run("STARTTLS").await, "OK\r\n");
    tokio::time::sleep(Duration::from_millis(2400)).await;
    let io = std::mem::replace(&mut client.io, BufReader::new(placeholder()));
    let name = ServerName::try_from("localhost").unwrap();
    let tls = harness.connector.connect(name, io.into_inner()).await;
    client.io = BufReader::new(Box::new(tls.unwrap()));
    assert!(client.response().await.ends_with("OK\r\n"));
    tokio::time::sleep(Duration::from_millis(2400)).await;
    assert!(client.run("NOOP").await.starts_with("OK"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sasl_challenge_gives_its_command_no_more_time() {
    let harness = start(|config| config.login_timeout = Duration::from_secs(4)).await;
    let mut client = Client::connect(harness.addr).await.0;
    client.starttls(&harness.connector).await;
    let started = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    client.send(b"AUTHENTICATE \"PLAIN\"\r\n").await;
    assert_eq!(client.line().await.trim_end(), "\"\"");
    assert!(client.line().await.starts_with("BYE"));
    let took = started.elapsed();
    assert!(took < Duration::from_millis(5900), "{took:?}");
}
