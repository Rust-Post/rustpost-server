//! The admin REST API (docs/admin-api.md), mounted by `rp-http` under
//! `/api/admin`.
//!
//! This crate never sees cookies: the web server resolves the session and
//! puts a [`Caller`] in the request's extensions, and its CSRF and header
//! layers wrap these routes like every other. What callers may do is
//! decided here from their grants; what holds regardless is in
//! `rp_mail::admin`.

mod antispam;
mod auth;
mod check;
mod crypto;
mod dns;
mod error;
mod extract;
mod logs;
mod model;
mod resolve;
mod routes;
mod sieve;
mod tls;
mod tracking;

pub use auth::Caller;
pub use check::Certificates;
pub use error::{FieldError, Problem};
pub use logs::{DEFAULT_LOG_LINES, LogBuffer, LogLayer};
pub use model::{DnsCheck, DnsRecord, DnsRecordCheck};
pub use resolve::{DnsError, DnsResolver, RecordKind, Status, SystemResolver, reverse_name};
/// The inbound filter, as the antispam endpoints use it.
pub use rp_antispam::Filter as AntispamFilter;
pub use tls::TlsMode;

use axum::Router;
use axum::routing::{delete, get, patch, post, put};
use rp_mail::Mail;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Shared by every admin request.
#[derive(Clone)]
pub struct Admin {
    mail: Mail,
    /// The server's public name, which DNS records point at.
    hostname: Arc<str>,
    started: Instant,
    openapi: Arc<str>,
    /// Looks records up for the DNS check and before a DKIM key signs.
    resolver: Arc<dyn DnsResolver>,
    /// Tests blocklists and looks addresses up with the DNS that inbound
    /// mail is checked with. `None`: those two endpoints answer 409.
    antispam: Option<Arc<AntispamFilter>>,
    /// This process's recent log lines, for the log page.
    logs: LogBuffer,
    /// OpenPGP and S/MIME. `None`: the crypto endpoints answer 404.
    crypto: Option<rp_crypto::Crypto>,
    /// The certificate the server serves, read at each check: its names
    /// (the WKD DNS check) and its chain (the DANE entries). `None`: no TLS.
    certificates: Option<Arc<rp_net::CertStore>>,
    /// The `[tls] cert` file, read again for each check: the next key's
    /// TLSA entry (docs/dane.md 5). `None` unless `[tls]` names files.
    tls_cert_path: Option<PathBuf>,
    /// This node's `[managesieve] listen`, shown on the filter settings.
    sieve_listener: Option<String>,
    /// The certificate routes (docs/acme.md 11).
    tls: tls::TlsConfig,
}

impl Admin {
    pub fn new(mail: Mail, hostname: &str) -> Self {
        Self {
            mail,
            hostname: hostname.into(),
            started: Instant::now(),
            openapi: openapi().to_pretty_json().unwrap_or_default().into(),
            resolver: Arc::new(SystemResolver::new()),
            antispam: None,
            logs: LogBuffer::new(hostname, DEFAULT_LOG_LINES),
            crypto: None,
            certificates: None,
            tls_cert_path: None,
            sieve_listener: None,
            tls: tls::TlsConfig::default(),
        }
    }

    /// Where the served certificate comes from. `Files` (the default) when
    /// `[tls]` names a certificate and a key: the certificate routes show
    /// it (from [`Admin::with_tls_certificate`]) and change nothing.
    /// `Managed` with `[tls] managed = true`: they need
    /// [`Admin::with_tls_store`].
    pub fn with_tls_mode(mut self, mode: TlsMode) -> Self {
        self.tls.mode = mode;
        self
    }

    /// The store of the certificate, its keys and the ACME settings.
    pub fn with_tls_store(mut self, store: Arc<dyn rp_store::TlsStore>) -> Self {
        self.tls.store = Some(store);
        self
    }

    /// Opens ACME accounts: `PUT /tls/acme` reads the directory through it
    /// before it stores the settings (`rp_acme::client::AcmeClient`).
    /// Without it the directory is not checked.
    pub fn with_acme(mut self, authorities: Arc<dyn rp_acme::Authorities>) -> Self {
        self.tls.authorities = Some(authorities);
        self
    }

    /// Called after every change to the certificate settings, the keys or
    /// the certificate, to wake the ACME controller.
    pub fn on_tls_change(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.tls.on_change = hook;
        self
    }

    /// `[http] acme_listen` is set, so HTTP-01 can be chosen.
    /// How long `PUT /tls/acme` waits for the authority (tests).
    pub fn with_acme_open_limit(mut self, limit: std::time::Duration) -> Self {
        self.tls.open_limit = limit;
        self
    }

    pub fn with_http_challenge(mut self, available: bool) -> Self {
        self.tls.http_challenge = available;
        self
    }

    /// Replaces the clock of the certificate routes (Unix seconds), for
    /// tests.
    pub fn with_tls_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.tls.clock = clock;
        self
    }

    /// The crypto domain (docs/crypto.md 6).
    pub fn with_crypto(mut self, crypto: rp_crypto::Crypto) -> Self {
        self.crypto = Some(crypto);
        self
    }

    /// The certificate the server serves, and the `[tls] cert` file it was
    /// read from, if any, for the DNS check (WKD names, TLSA entries).
    pub fn with_certificates(
        mut self,
        certificates: Option<Arc<rp_net::CertStore>>,
        path: Option<PathBuf>,
    ) -> Self {
        self.certificates = certificates;
        self.tls_cert_path = path;
        self
    }

    /// The DNS names of the served certificate, lowercase.
    pub(crate) fn tls_names(&self) -> Vec<String> {
        self.certificates
            .as_ref()
            .map(|certificates| certificates.names())
            .unwrap_or_default()
    }

    /// The served chain, and what the certificate file holds now (the
    /// served chain again when it cannot be read).
    async fn certificates(&self) -> Certificates {
        let served = self
            .certificates
            .as_ref()
            .map(|certificates| certificates.chain())
            .unwrap_or_default();
        // Managed: every key a future certificate may carry that is not
        // served yet (docs/acme.md 6): the current key after a switch, while
        // the served certificate still has the old one, and the staged key.
        // Both at once when a key is staged before the switched one is
        // served. Shown through a throwaway certificate that carries it.
        if let (tls::TlsMode::Managed, Some(store)) = (self.tls.mode, &self.tls.store) {
            let keys = store.tls_keys().await.unwrap_or_else(|error| {
                tracing::warn!(%error, "cannot read the certificate keys");
                Vec::new()
            });
            let chain_of = |pkcs8: &[u8]| {
                let names = [self.hostname.to_string()];
                rp_acme::x509::self_signed(pkcs8, &names, self.now(), 1)
                    .ok()
                    .and_then(|pem| rp_crypto::x509::pem_chain(pem.as_bytes()).ok())
                    .filter(|chain| !chain.is_empty())
            };
            // The served key is left out by dns::tlsa_entries.
            let upcoming = [
                rp_store::tls::KeyState::Current,
                rp_store::tls::KeyState::Next,
            ]
            .into_iter()
            .filter_map(|wanted| keys.iter().find(|key| key.state == wanted))
            .filter_map(|key| chain_of(&key.pkcs8))
            .collect();
            return Certificates { served, upcoming };
        }
        let on_disk = self
            .tls_cert_path
            .as_ref()
            .and_then(|path| match std::fs::read(path) {
                Ok(pem) => rp_crypto::x509::pem_chain(&pem).ok(),
                Err(error) => {
                    tracing::warn!(%error, path = %path.display(), "cannot read the certificate");
                    None
                }
            })
            .filter(|chain| !chain.is_empty());
        Certificates {
            served,
            upcoming: on_disk.into_iter().collect(),
        }
    }

    /// `rustpost tls import`: stores a certificate and its key (PEM) as an
    /// uploaded certificate, with the checks of `PUT /api/admin/tls/upload`
    /// (docs/acme.md 1). Unlike the route it also works while `[tls]` names
    /// files, which is when an installation moves to managed certificates.
    /// Needs [`Admin::with_tls_store`]. Returns the generation, or the
    /// problem's code and detail.
    pub async fn import_certificate(
        &self,
        cert_pem: &str,
        key_pem: &str,
        confirm_key_change: bool,
    ) -> Result<i64, String> {
        tls::import(self, cert_pem, key_pem, confirm_key_change)
            .await
            .map_err(|error| error.describe())
    }

    /// What `GET /api/admin/domains/{name}/dns` lists, for the command
    /// line; `Ok(None)` when the domain is not one of ours.
    pub async fn domain_dns_records(&self, domain: &str) -> Result<Option<Vec<DnsRecord>>, String> {
        match routes::dns_records(self, domain).await {
            Ok(records) => Ok(Some(records)),
            Err(error) if error.code() == "not_found" => Ok(None),
            Err(error) => Err(error.code().to_owned()),
        }
    }

    /// The records about the server itself to publish: its TLSA records.
    pub async fn server_dns_records(&self) -> Vec<DnsRecord> {
        let certificates = self.certificates().await;
        dns::tlsa_records(&self.hostname, &certificates.served, &certificates.upcoming)
    }

    /// The live DNS check of a domain, for the command line; `Ok(None)`
    /// when the domain is not one of ours.
    pub async fn domain_dns_check(&self, domain: &str) -> Result<Option<DnsCheck>, String> {
        let Some(wanted) = self.domain_dns_records(domain).await? else {
            return Ok(None);
        };
        Ok(Some(routes::run_check(self, wanted).await))
    }

    /// The address the ManageSieve listener of this node is bound to.
    pub fn with_sieve_listener(mut self, listen: Option<String>) -> Self {
        self.sieve_listener = listen;
        self
    }

    /// The inbound filter this server runs.
    pub fn with_antispam(mut self, filter: Arc<AntispamFilter>) -> Self {
        self.antispam = Some(filter);
        self
    }

    /// The buffer the process's log layer fills. Without this the log
    /// page is empty.
    pub fn with_logs(mut self, logs: LogBuffer) -> Self {
        self.logs = logs;
        self
    }

    /// Replaces the system resolver, for tests and closed networks.
    pub fn with_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }
}

/// The routes, relative to where they are mounted.
pub fn router<S: Clone + Send + Sync + 'static>(admin: Admin) -> Router<S> {
    use routes::*;
    Router::new()
        .route("/me", get(me))
        .route("/overview", get(overview))
        .route("/domains", get(list_domains).post(create_domain))
        .route(
            "/domains/{name}",
            get(get_domain)
                .delete(delete_domain)
                .patch(crypto::update_domain),
        )
        .route("/domains/{name}/dns", get(domain_dns))
        .route("/domains/{name}/dns/check", get(domain_dns_check))
        .route(
            "/domains/{name}/dkim",
            get(list_dkim_keys).post(create_dkim_key),
        )
        .route(
            "/domains/{name}/dkim/{selector}/activate",
            post(activate_dkim_key),
        )
        .route("/domains/{name}/dkim/{selector}", delete(delete_dkim_key))
        .route("/users", get(list_users).post(create_user))
        .route(
            "/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/aliases", get(list_aliases).post(create_alias))
        .route("/aliases/{address}", delete(delete_alias))
        .route(
            "/antispam/settings",
            get(antispam::get_settings).patch(antispam::update_settings),
        )
        .route("/antispam/blocklist-presets", get(antispam::list_presets))
        .route(
            "/antispam/blocklists",
            get(antispam::list_blocklists).post(antispam::create_blocklist),
        )
        .route(
            "/antispam/blocklists/{id}",
            patch(antispam::update_blocklist)
                .get(antispam::get_blocklist)
                .delete(antispam::delete_blocklist),
        )
        .route(
            "/antispam/blocklists/{id}/test",
            post(antispam::test_blocklist),
        )
        .route("/antispam/lookup", post(antispam::lookup))
        .route(
            "/antispam/senders",
            get(antispam::list_senders).post(antispam::create_sender),
        )
        .route("/antispam/senders/{id}", delete(antispam::delete_sender))
        .route(
            "/sieve/settings",
            get(sieve::get_settings).patch(sieve::update_settings),
        )
        .route(
            "/domains/{name}/sieve",
            get(sieve::get_domain).patch(sieve::update_domain),
        )
        .route("/users/{id}/sieve", get(sieve::get_user))
        .route(
            "/users/{id}/sieve/suspension",
            put(sieve::suspend).delete(sieve::resume),
        )
        .route("/tracking/messages", get(tracking::search_traces))
        .route("/tracking/messages/{id}", get(tracking::get_trace))
        .route("/logs", get(logs::logs))
        .route(
            "/crypto/policy",
            get(crypto::get_policy).patch(crypto::update_policy),
        )
        .route("/crypto/escrow/purge", post(crypto::purge_escrow))
        .route("/crypto/stats", get(crypto::stats))
        .route(
            "/crypto/roots",
            get(crypto::list_roots).post(crypto::create_root),
        )
        .route("/crypto/roots/{id}", delete(crypto::delete_root))
        .route("/tls", get(tls::get_tls))
        .route("/tls/acme", put(tls::put_acme))
        .route("/tls/acme/renew", post(tls::renew))
        .route("/tls/preflight", post(tls::preflight))
        .route("/tls/upload", put(tls::upload))
        .route("/tls/key/next", post(tls::stage_key).delete(tls::drop_key))
        .route("/tls/key/switch", post(tls::switch_key))
        .route("/openapi.json", get(openapi_json))
        .fallback(not_found)
        .method_not_allowed_fallback(method_not_allowed)
        .with_state(admin)
}

struct Security;

impl Modify for Security {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "session",
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                "__Host-rp_session",
                "The HttpOnly session cookie set by POST /api/auth/login (`rp_session` \
                 over plain HTTP in development).",
            ))),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "RustPost admin API",
        description = "Administration of domains, users, aliases and roles. \
            Same origin, cookie session and CSRF rules as the web API: sign in with \
            POST /api/auth/login, and send `X-RustPost-Request: 1` on every request that \
            changes state. Errors are RFC 9457 problem documents with a stable `code`.",
        license(name = "AGPL-3.0-or-later", identifier = "AGPL-3.0-or-later"),
    ),
    paths(
        routes::me,
        routes::overview,
        routes::list_domains,
        routes::create_domain,
        routes::get_domain,
        routes::delete_domain,
        routes::domain_dns,
        routes::domain_dns_check,
        routes::list_dkim_keys,
        routes::create_dkim_key,
        routes::activate_dkim_key,
        routes::delete_dkim_key,
        routes::list_users,
        routes::create_user,
        routes::get_user,
        routes::update_user,
        routes::delete_user,
        routes::list_aliases,
        routes::create_alias,
        routes::delete_alias,
        routes::openapi_json,
        antispam::get_settings,
        antispam::update_settings,
        antispam::list_presets,
        antispam::list_blocklists,
        antispam::create_blocklist,
        antispam::get_blocklist,
        antispam::update_blocklist,
        antispam::delete_blocklist,
        antispam::test_blocklist,
        antispam::lookup,
        antispam::list_senders,
        antispam::create_sender,
        antispam::delete_sender,
        sieve::get_settings,
        sieve::update_settings,
        sieve::get_domain,
        sieve::update_domain,
        sieve::get_user,
        sieve::suspend,
        sieve::resume,
        tracking::search_traces,
        tracking::get_trace,
        logs::logs,
        crypto::update_domain,
        crypto::get_policy,
        crypto::update_policy,
        crypto::purge_escrow,
        crypto::stats,
        crypto::list_roots,
        crypto::create_root,
        crypto::delete_root,
        tls::get_tls,
        tls::put_acme,
        tls::renew,
        tls::preflight,
        tls::upload,
        tls::stage_key,
        tls::switch_key,
        tls::drop_key,
    ),
    components(schemas(
        model::GrantDto,
        model::Me,
        model::Overview,
        model::Domain,
        model::DomainList,
        model::DnsRecord,
        model::DnsRecordCheck,
        model::DnsCheck,
        model::DkimKey,
        model::CreateDkimKey,
        model::ActivateDkimKey,
        model::User,
        model::UserList,
        model::UserDirectory,
        model::DirectoryPatch,
        model::Alias,
        model::AliasList,
        model::CreateDomain,
        model::CreateUser,
        model::UpdateUser,
        model::CreateAlias,
        error::Problem,
        error::FieldError,
        antispam::AntispamSettings,
        antispam::UpdateAntispamSettings,
        antispam::BlocklistPresetList,
        antispam::Blocklist,
        antispam::BlocklistList,
        antispam::CreateBlocklist,
        antispam::UpdateBlocklist,
        antispam::BlocklistTest,
        antispam::LookupRequest,
        antispam::Lookup,
        antispam::SenderEntry,
        antispam::SenderEntryList,
        antispam::CreateSenderEntry,
        sieve::SieveSettings,
        sieve::UpdateSieveSettings,
        sieve::DomainSieveSettings,
        sieve::EffectiveDomainSieve,
        sieve::UpdateDomainSieve,
        sieve::UserFilters,
        sieve::EffectiveUserFilters,
        sieve::UserScript,
        sieve::ActiveScript,
        sieve::UserVacation,
        sieve::SuspendFilters,
        tracking::TraceSummary,
        tracking::TraceList,
        tracking::Trace,
        tracking::TraceClient,
        tracking::Delivery,
        tracking::Verdict,
        tracking::VerdictTest,
        tracking::AuthResult,
        tracking::TraceEvent,
        logs::Logs,
        logs::LogLine,
        crypto::CryptoPolicy,
        crypto::UpdateCryptoPolicy,
        crypto::PurgeEscrow,
        crypto::PurgedEscrow,
        crypto::DomainCryptoStats,
        crypto::DomainCryptoStatsList,
        crypto::TrustRoot,
        crypto::CreateTrustRoot,
        crypto::UpdateDomain,
        crypto::UserKeys,
        tls::TlsStatus,
        tls::ServedCertificate,
        tls::AcmeStatus,
        tls::AcmeLastError,
        tls::LeftOutName,
        tls::TlsKeys,
        tls::CurrentKey,
        tls::NextKey,
        tls::NameCandidates,
        tls::PutAcme,
        tls::EabInput,
        tls::PreflightRequest,
        tls::Preflight,
        tls::PreflightResult,
        tls::UploadCertificate,
        tls::StagedKeyChoice,
    )),
    modifiers(&Security),
    security(("session" = [])),
    tags(
        (name = "session", description = "The signed-in admin"),
        (name = "overview", description = "Server counts"),
        (name = "domains", description = "Mail domains and their DNS records"),
        (name = "dkim", description = "DKIM signing keys and their rotation"),
        (name = "users", description = "Accounts, their quotas and roles"),
        (name = "aliases", description = "Extra addresses that deliver to a user"),
        (name = "antispam", description = "The inbound filter: settings, blocklists, senders"),
        (name = "sieve", description = "Mail filters: settings, domain overrides, users' filters"),
        (name = "tracking", description = "What happened to each message"),
        (name = "logs", description = "Recent log lines of the node that answers"),
        (name = "crypto", description = "OpenPGP and S/MIME: policy, escrow, counts, trust roots"),
        (name = "tls", description = "The server's certificate: ACME, uploads, key changes"),
    )
)]
struct ApiDoc;

/// The OpenAPI 3.1 description, also served at `/api/admin/openapi.json`.
pub fn openapi() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}
