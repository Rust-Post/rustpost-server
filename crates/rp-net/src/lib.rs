//! Transport shared by the protocol servers: plain TCP that can upgrade to
//! TLS, using one crypto stack (`aws-lc-rs`); the certificate every
//! listener serves ([`CertStore`]); and the answers to ACME challenges
//! ([`Challenges`], docs/acme.md).

pub mod access;
mod acme;
mod certs;
mod cms;
mod microsoft;
#[cfg(test)]
mod tests;

pub use acme::{
    ACME_TLS_ALPN, Accepted, ChallengeLookup, Challenges, HttpsAcceptor, LOOKUP_TIMEOUT, NoLookup,
    StoreChallenges, challenge_config,
};
pub use certs::{CertError, CertStore, Clock, InstallError, Served, names_cover};

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Stream {
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    /// Performs the server side of a TLS handshake.
    pub async fn upgrade(self, acceptor: &TlsAcceptor) -> io::Result<Self> {
        match self {
            Self::Plain(tcp) => Ok(Self::Tls(Box::new(acceptor.accept(tcp).await?))),
            tls @ Self::Tls(_) => Ok(tls),
        }
    }
}

/// Does `io`, with a time limit if there is one: a peer that does not read
/// would otherwise hold a write, and its connection's slot, forever.
pub async fn within<T>(
    limit: Option<Duration>,
    io: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, io).await?,
        None => io.await,
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Loads a PEM certificate chain and key, for a listener of its own. The
/// server's listeners share one [`CertStore`] instead.
pub fn load_tls(cert: &Path, key: &Path) -> anyhow::Result<TlsAcceptor> {
    load_tls_alpn(cert, key, Vec::new())
}

/// Like [`load_tls`], offering `protocols` through ALPN. HTTP needs this:
/// browsers only speak HTTP/2 when the handshake offers `h2`.
pub fn load_tls_alpn(
    cert: &Path,
    key: &Path,
    protocols: Vec<Vec<u8>>,
) -> anyhow::Result<TlsAcceptor> {
    Ok(Arc::new(CertStore::from_files(cert, key)?).acceptor_alpn(protocols)?)
}
