//! `[tls] managed = true` in `serve` (docs/acme.md 5): the certificate
//! comes from the database, the ACME controller keeps it current, and every
//! listener serves the newest generation without a restart.
//!
//! What this module adds to the pieces it wires:
//!
//! 1. Before any listener starts, the database holds a certificate: the
//!    placeholder of `rp_acme::ensure_placeholder` when nothing is there.
//! 2. The served certificate follows the database. A reload reads the
//!    highest generation and installs it into the `CertStore`, which takes
//!    only a higher generation and only a valid chain (rules 1 and 2). A
//!    reload runs when the controller installs, when the console changes
//!    something, and every [`RELOAD_EVERY`] as a backstop for changes made
//!    by other nodes.
//! 3. The controller's challenge answers are the ones the HTTP listeners
//!    serve (`rp_net::Challenges`), with the database as the fallback for
//!    answers another node published.

use anyhow::Context;
use async_trait::async_trait;
use rp_acme::{Authorities, Clock, Installed, Leases, ResolveError, Resolver};
use rp_net::{CertStore, Challenges, StoreChallenges};
use rp_store::Store;
use rp_store::tls::{CertSource, TlsStore};
use rp_store_postgres::PostgresStore;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinSet;

/// How often a node reads the generation from the database by itself.
pub const RELOAD_EVERY: Duration = Duration::from_secs(60);

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// What `serve` gets back: the store every listener reads, the challenge
/// answers the HTTP listeners serve, and what the admin API needs.
pub struct Managed {
    pub certificates: Arc<CertStore>,
    pub challenges: Challenges,
    pub admin: rp_http::ManagedTls,
}

/// The certificate the database serves now, as a store for the listeners.
/// Makes the placeholder first when there is none (point 1).
pub async fn load(postgres: &Arc<PostgresStore>, hostname: &str) -> anyhow::Result<CertStore> {
    rp_acme::ensure_placeholder(postgres.tls(), hostname, now())
        .await
        .map_err(|error| anyhow::anyhow!("making the placeholder certificate: {error}"))?;
    served(postgres, hostname)
        .await?
        .context("the database holds no certificate")
}

/// The certificate the database serves now, without writing anything:
/// `None` before the server first started in managed mode.
pub async fn served(
    postgres: &Arc<PostgresStore>,
    hostname: &str,
) -> anyhow::Result<Option<CertStore>> {
    let Some((generation, chain_pem, key)) = current(postgres.tls()).await? else {
        return Ok(None);
    };
    let store = CertStore::from_pem(generation, &chain_pem, &key)
        .map_err(|error| anyhow::anyhow!("the stored certificate: {error}"))?
        .with_hostname(hostname);
    Ok(Some(store))
}

/// The highest generation with its chain and key.
async fn current(tls: &dyn TlsStore) -> anyhow::Result<Option<(i64, String, Vec<u8>)>> {
    let Some(certificate) = tls.current_certificate().await? else {
        return Ok(None);
    };
    let keys = tls.tls_keys().await?;
    let key = keys
        .into_iter()
        .find(|key| key.id == certificate.key_id)
        .with_context(|| {
            format!(
                "certificate generation {} names key {}, which is gone",
                certificate.generation, certificate.key_id
            )
        })?;
    Ok(Some((
        certificate.generation,
        certificate.chain_pem,
        key.pkcs8,
    )))
}

/// Installs the database's newest certificate if it is newer than what
/// `certificates` serves (point 2).
async fn reload(tls: &dyn TlsStore, certificates: &CertStore) {
    let served = certificates.generation();
    match tls.certificate_generation().await {
        Ok(Some(generation)) if generation > served => {}
        Ok(_) => return,
        Err(error) => {
            tracing::warn!(%error, "reading the certificate generation failed");
            return;
        }
    }
    match current(tls).await {
        Ok(Some((generation, chain_pem, key))) if generation > served => {
            match certificates.install_pem(generation, &chain_pem, &key) {
                Ok(()) => tracing::info!(generation, "serving a new certificate"),
                Err(error) => {
                    tracing::warn!(generation, %error, "the new certificate is not served")
                }
            }
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, "reading the new certificate failed"),
    }
}

async fn reload_loop(
    tls: Arc<dyn TlsStore>,
    certificates: Arc<CertStore>,
    wake: Arc<Notify>,
) -> anyhow::Result<()> {
    loop {
        tokio::select! {
            () = wake.notified() => {}
            () = tokio::time::sleep(RELOAD_EVERY) => {}
        }
        reload(&*tls, &certificates).await;
    }
}

/// Deletes expired challenge answers and those of older epochs. The store
/// already leaves them out of every answer, so this only keeps the table
/// small; any node may run it.
async fn purge_loop(tls: Arc<dyn TlsStore>) -> anyhow::Result<()> {
    loop {
        tokio::time::sleep(RELOAD_EVERY).await;
        match tls.purge_challenges(now()).await {
            Ok(0) => {}
            Ok(removed) => tracing::debug!(removed, "old challenge answers deleted"),
            Err(error) => tracing::warn!(%error, "deleting old challenge answers failed"),
        }
    }
}

/// The wall clock, woken early by the console (`rp_acme::Clock`).
struct WallClock(Notify);

#[async_trait]
impl Clock for WallClock {
    fn now(&self) -> i64 {
        now()
    }

    async fn sleep_until(&self, at: i64) {
        let wait = u64::try_from(at.saturating_sub(now())).unwrap_or(0);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(wait)) => {}
            () = self.0.notified() => {}
        }
    }

    fn wake(&self) {
        // Keeps a permit when the controller is not sleeping yet, so a
        // change made during a step is seen by the next sleep.
        self.0.notify_one();
    }
}

/// `job_lease` through the store.
struct JobLeases(Arc<PostgresStore>);

#[async_trait]
impl Leases for JobLeases {
    async fn claim(&self, name: &str, owner: &str, now: i64, until: i64) -> rp_store::Result<bool> {
        self.0.claim_job(name, owner, now, until).await
    }
}

/// The preflight's lookups (docs/acme.md 4): the name servers `[outbound]`
/// uses, which are this server's view of public DNS, without validation
/// and without a cache (the administrator is watching a change arrive).
struct Addresses(rp_dane::Resolver);

impl Addresses {
    fn new(nameservers: &[std::net::SocketAddr]) -> anyhow::Result<Self> {
        let settings = rp_dane::Settings {
            nameservers: nameservers.to_vec(),
            mode: rp_dane::Mode::Off,
            cache: false,
            ..rp_dane::Settings::default()
        };
        Ok(Self(rp_dane::Resolver::new(&settings)?))
    }
}

#[async_trait]
impl Resolver for Addresses {
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, ResolveError> {
        let absolute = format!("{}.", name.trim_end_matches('.'));
        let mut found = Vec::new();
        for kind in [rp_dane::RecordType::A, rp_dane::RecordType::AAAA] {
            let answer = self
                .0
                .lookup(&absolute, kind)
                .await
                .map_err(|error| ResolveError::Failed(error.to_string()))?;
            found.extend(
                answer
                    .records()
                    .iter()
                    .filter_map(|record| match &record.data {
                        rp_dane::RData::A(a) => Some(IpAddr::V4(a.0)),
                        rp_dane::RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                        _ => None,
                    }),
            );
        }
        if found.is_empty() {
            Err(ResolveError::NotFound)
        } else {
            Ok(found)
        }
    }
}

/// Tells the reload loop about an install (`rp_acme::Installed`).
struct Reload(Arc<Notify>);

impl Installed for Reload {
    fn installed(&self, generation: i64) {
        tracing::info!(generation, "certificate installed");
        self.0.notify_one();
    }
}

/// The ACME client, trusting `roots` instead of the web PKI when given.
pub(crate) fn authorities(roots: Option<&Path>) -> anyhow::Result<rp_acme::client::AcmeClient> {
    let client = match roots {
        Some(path) => {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading [tls] acme_roots {}", path.display()))?;
            rp_acme::client::AcmeClient::with_roots_pem(&pem)
        }
        None => rp_acme::client::AcmeClient::new(),
    };
    client.map_err(|error| anyhow::anyhow!("the ACME client: {error}"))
}

/// Starts managed certificates: loads what the database serves, and
/// spawns the controller and the reload loop on `tasks`.
pub async fn start(
    postgres: Arc<PostgresStore>,
    hostname: &str,
    roots: Option<&Path>,
    nameservers: &[std::net::SocketAddr],
    tasks: &mut JoinSet<anyhow::Result<()>>,
) -> anyhow::Result<Managed> {
    let certificates = Arc::new(load(&postgres, hostname).await?);
    let tls: Arc<dyn TlsStore> = postgres.clone();
    let challenges = Challenges::with_lookup(Arc::new(StoreChallenges::new(tls.clone())));
    let reload_wake = Arc::new(Notify::new());
    let clock = Arc::new(WallClock(Notify::new()));
    let client: Arc<dyn Authorities> = Arc::new(authorities(roots)?);

    // A node name no other process shares (one lease holder at a time).
    let node = format!(
        "{hostname}/{}/{}",
        std::process::id(),
        uuid::Uuid::now_v7().simple()
    );
    let controller = rp_acme::Controller::new(rp_acme::Parts {
        hostname: hostname.to_owned(),
        node,
        store: tls.clone(),
        leases: Arc::new(JobLeases(postgres.clone())),
        authorities: client.clone(),
        clock: clock.clone(),
        resolver: Arc::new(Addresses::new(nameservers)?),
        responder: Arc::new(challenges.clone()),
        installed: Arc::new(Reload(reload_wake.clone())),
    });
    tasks.spawn(async move {
        controller.run().await;
        Ok(())
    });
    tasks.spawn(reload_loop(
        tls.clone(),
        certificates.clone(),
        reload_wake.clone(),
    ));
    tasks.spawn(purge_loop(tls.clone()));
    match tls.tls_settings().await? {
        Some(settings) if settings.source == CertSource::Acme => tracing::info!(
            generation = certificates.generation(),
            directory = settings.directory_url.as_deref().unwrap_or(""),
            "managed certificates: acme"
        ),
        Some(settings) => tracing::info!(
            generation = certificates.generation(),
            source = settings.source.as_str(),
            "managed certificates"
        ),
        None => tracing::warn!(
            "managed certificates: nothing chosen yet, serving a self-signed certificate; \
             choose a source in the admin console"
        ),
    }

    let on_change: Arc<dyn Fn() + Send + Sync> = {
        let (clock, reload_wake) = (clock.clone(), reload_wake.clone());
        Arc::new(move || {
            clock.wake();
            reload_wake.notify_one();
        })
    };
    Ok(Managed {
        certificates,
        challenges,
        admin: rp_http::ManagedTls {
            store: tls,
            authorities: client,
            on_change,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_store::tls::{KeyType, NewCertificate, UploadKey};

    const HOST: &str = "mail.example.test";

    async fn store() -> Arc<PostgresStore> {
        Arc::new(rp_store_postgres::testing::store().await)
    }

    /// Stores a newer certificate for the hostname, as an upload would.
    async fn newer(postgres: &PostgresStore) -> i64 {
        let tls: &dyn TlsStore = postgres;
        let key = rp_acme::x509::generate_key(KeyType::EcdsaP256).unwrap();
        let pem = rp_acme::x509::self_signed(&key, &[HOST.to_owned()], now(), 30).unwrap();
        let info = rp_acme::x509::parse_chain(&pem).unwrap();
        let replaced = tls.certificate_generation().await.unwrap();
        tls.upload_certificate(
            UploadKey::New {
                key_type: KeyType::EcdsaP256,
                pkcs8: key,
            },
            NewCertificate {
                source: CertSource::Uploaded,
                key_id: 0,
                chain_pem: pem,
                names: info.names,
                not_before: info.not_before,
                not_after: info.not_after,
            },
            replaced,
            &now,
        )
        .await
        .unwrap()
    }

    /// Waits up to two seconds, far less than [`RELOAD_EVERY`], for the
    /// store to serve `generation`.
    async fn served_soon(certificates: &CertStore, generation: i64) -> bool {
        for _ in 0..40 {
            if certificates.generation() == generation {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_database_serves_a_placeholder() {
        let postgres = store().await;
        let certificates = load(&postgres, HOST).await.unwrap();
        assert!(certificates.generation() >= 1);
        assert_eq!(certificates.names(), [HOST]);
        // Loading again makes no second placeholder.
        let again = load(&postgres, HOST).await.unwrap();
        assert_eq!(again.generation(), certificates.generation());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_install_is_served_at_once() {
        let postgres = store().await;
        let certificates = Arc::new(load(&postgres, HOST).await.unwrap());
        let wake = Arc::new(Notify::new());
        let tls: Arc<dyn TlsStore> = postgres.clone();
        let task = tokio::spawn(reload_loop(tls, certificates.clone(), wake.clone()));
        let generation = newer(&postgres).await;
        Reload(wake).installed(generation);
        assert!(served_soon(&certificates, generation).await);
        task.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_console_change_is_served_at_once() {
        let postgres = store().await;
        let mut tasks = JoinSet::new();
        let managed = start(postgres.clone(), HOST, None, &[], &mut tasks)
            .await
            .unwrap();
        let generation = newer(&postgres).await;
        (managed.admin.on_change)();
        assert!(served_soon(&managed.certificates, generation).await);
        tasks.abort_all();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wake_before_the_sleep_is_kept() {
        let clock = WallClock(Notify::new());
        clock.wake();
        let woke = tokio::time::timeout(Duration::from_secs(2), clock.sleep_until(now() + 3600));
        assert!(woke.await.is_ok(), "the wake made during a step was lost");
    }
}
