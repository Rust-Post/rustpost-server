//! An in-process SMTP server that plays the remote side, with scripted
//! replies. Nothing here touches the real network beyond loopback.

#![allow(clippy::disallowed_methods)] // plays the peer

use rp_net::Stream;
use rp_smtp_wire::{DataDecoder, DataEvent};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Decides the reply to `RCPT TO:<address>`; `None` means 250.
pub type RcptRule = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// A message the fake server accepted, or at least received.
#[derive(Clone, Debug)]
pub struct Received {
    pub mail_from: String,
    pub rcpts: Vec<String>,
    pub data: Vec<u8>,
    pub tls: bool,
    /// MAIL, RCPT and DATA arrived in one batch.
    pub pipelined: bool,
    pub auth: Option<String>,
}

#[derive(Clone)]
pub struct Script {
    pub greeting: String,
    pub extensions: Vec<String>,
    /// Offer STARTTLS with this certificate.
    pub starttls: Option<TlsAcceptor>,
    /// TLS from the first byte.
    pub implicit_tls: Option<TlsAcceptor>,
    /// The reply to `RCPT TO:<address>`; `None` means 250.
    pub rcpt: RcptRule,
    /// Replies after the final dot, in order; then 250.
    pub data: Arc<Mutex<VecDeque<String>>>,
    /// `user:password` accepted by AUTH PLAIN; `None` offers no AUTH.
    pub auth: Option<String>,
    /// Offer STARTTLS, but answer it with this reply and stay in plaintext.
    pub starttls_reply: Option<String>,
    /// Answer STARTTLS with 220 and then never start the TLS handshake.
    pub starttls_stall: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            greeting: "220 mx.remote.test ESMTP fake".into(),
            extensions: vec![
                "PIPELINING".into(),
                "8BITMIME".into(),
                "SIZE 1000000".into(),
            ],
            starttls: None,
            implicit_tls: None,
            rcpt: Arc::new(|_| None),
            data: Arc::default(),
            auth: None,
            starttls_reply: None,
            starttls_stall: false,
        }
    }
}

pub struct Fake {
    pub addr: SocketAddr,
    pub received: Arc<Mutex<Vec<Received>>>,
}

impl Fake {
    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// A certificate for `name`, the acceptor serving it and a root store that
/// trusts it.
pub fn certificate(name: &str) -> (TlsAcceptor, RootCertStore) {
    let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
    let der = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    (TlsAcceptor::from(Arc::new(config)), roots)
}

pub async fn start(script: Script) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<Received>>> = Arc::default();
    let log = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (script, log) = (script.clone(), log.clone());
            tokio::spawn(async move {
                let _ = session(Stream::Plain(tcp), script, log).await;
            });
        }
    });
    Fake { addr, received }
}

async fn reply(stream: &mut Stream, text: &str) -> std::io::Result<()> {
    stream.write_all(text.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn session(
    mut stream: Stream,
    script: Script,
    log: Arc<Mutex<Vec<Received>>>,
) -> std::io::Result<()> {
    if let Some(acceptor) = &script.implicit_tls {
        stream = stream.upgrade(acceptor).await?;
    }
    reply(&mut stream, &script.greeting).await?;
    if !script.greeting.starts_with("220") {
        return Ok(());
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut current: Option<Received> = None;
    let mut auth: Option<String> = None;
    loop {
        let line = loop {
            if let Some(end) = buf.iter().position(|&b| b == b'\n') {
                break buf.drain(..=end).collect::<Vec<u8>>();
            }
            let mut chunk = [0u8; 8192];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let line = String::from_utf8_lossy(&line).trim_end().to_owned();
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            let mut lines = vec!["mx.remote.test".to_owned()];
            lines.extend(script.extensions.iter().cloned());
            let offers = script.starttls.is_some()
                || script.starttls_reply.is_some()
                || script.starttls_stall;
            if offers && !stream.is_tls() {
                lines.push("STARTTLS".into());
            }
            if script.auth.is_some() {
                lines.push("AUTH PLAIN LOGIN".into());
            }
            let last = lines.len() - 1;
            let text: Vec<String> = lines
                .iter()
                .enumerate()
                .map(|(i, l)| format!("250{}{l}", if i == last { ' ' } else { '-' }))
                .collect();
            reply(&mut stream, &text.join("\r\n")).await?;
        } else if upper == "STARTTLS" {
            if let Some(text) = &script.starttls_reply {
                reply(&mut stream, text).await?;
                continue;
            }
            if script.starttls_stall {
                reply(&mut stream, "220 go ahead").await?;
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                return Ok(());
            }
            let Some(acceptor) = script.starttls.clone() else {
                reply(&mut stream, "502 no").await?;
                continue;
            };
            reply(&mut stream, "220 go ahead").await?;
            stream = stream.upgrade(&acceptor).await?;
        } else if let Some(token) = line.strip_prefix("AUTH PLAIN ") {
            use base64::Engine;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap_or_default();
            let parts: Vec<_> = decoded.split(|&b| b == 0).collect();
            let given = match parts.as_slice() {
                [_, user, pass] => format!(
                    "{}:{}",
                    String::from_utf8_lossy(user),
                    String::from_utf8_lossy(pass)
                ),
                _ => String::new(),
            };
            if script.auth.as_deref() == Some(given.as_str()) {
                auth = Some(given);
                reply(&mut stream, "235 2.7.0 ok").await?;
            } else {
                reply(&mut stream, "535 5.7.8 bad credentials").await?;
            }
        } else if upper.starts_with("MAIL FROM:<") {
            if script.auth.is_some() && auth.is_none() {
                reply(&mut stream, "530 5.7.0 authenticate first").await?;
                continue;
            }
            let from = line[11..].split('>').next().unwrap_or_default();
            let pipelined = String::from_utf8_lossy(&buf).contains("DATA\r\n");
            current = Some(Received {
                mail_from: from.to_owned(),
                rcpts: Vec::new(),
                data: Vec::new(),
                tls: stream.is_tls(),
                pipelined,
                auth: auth.clone(),
            });
            reply(&mut stream, "250 2.1.0 ok").await?;
        } else if upper.starts_with("RCPT TO:<") {
            let to = line["RCPT TO:<".len()..].trim_end_matches('>').to_owned();
            match (script.rcpt)(&to) {
                Some(refusal) => reply(&mut stream, &refusal).await?,
                None => {
                    if let Some(message) = current.as_mut() {
                        message.rcpts.push(to);
                    }
                    reply(&mut stream, "250 2.1.5 ok").await?;
                }
            }
        } else if upper == "DATA" {
            let accepted = current.as_ref().is_some_and(|m| !m.rcpts.is_empty());
            if !accepted {
                reply(&mut stream, "554 5.5.1 no valid recipients").await?;
                continue;
            }
            reply(&mut stream, "354 go").await?;
            let mut decoder = DataDecoder::new(10 * 1024 * 1024);
            loop {
                match decoder.push(&buf) {
                    DataEvent::NeedMore => {
                        buf.clear();
                        let mut chunk = [0u8; 8192];
                        let n = stream.read(&mut chunk).await?;
                        if n == 0 {
                            return Ok(());
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    DataEvent::Complete { consumed, .. } => {
                        buf.drain(..consumed);
                        break;
                    }
                    DataEvent::BareLineEnding => {
                        reply(&mut stream, "554 bare line ending").await?;
                        return Ok(());
                    }
                }
            }
            let mut message = current.take().unwrap();
            message.data = decoder.into_message();
            log.lock().unwrap().push(message);
            let answer = script
                .data
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| "250 2.0.0 queued as 1".into());
            reply(&mut stream, &answer).await?;
        } else if upper == "QUIT" {
            reply(&mut stream, "221 bye").await?;
            return Ok(());
        } else if upper == "RSET" {
            current = None;
            reply(&mut stream, "250 ok").await?;
        } else {
            reply(&mut stream, "500 what").await?;
        }
    }
}
