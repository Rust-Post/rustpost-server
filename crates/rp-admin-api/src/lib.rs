//! The admin REST API (docs/admin-api.md), mounted by `rp-http` under
//! `/api/admin`.
//!
//! This crate never sees cookies: the web server resolves the session and
//! puts a [`Caller`] in the request's extensions, and its CSRF and header
//! layers wrap these routes like every other. What callers may do is
//! decided here from their grants; what holds regardless is in
//! `rp_mail::admin`.

mod antispam;
mod attachments;
mod auth;
mod branding;
mod check;
mod crypto;
mod dns;
mod error;
mod extract;
mod logs;
mod model;
mod resolve;
mod routes;
mod server_settings;
mod sieve;
mod spam_bayes;
mod spam_classify;
mod spam_engine;
mod spam_models;
mod spam_reputation;
mod spam_rspamd;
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
pub use server_settings::{BlobsInfo, DatabaseInfo, FeatureInfo, ListenerInfo, ServerInfo};
pub use spam_rspamd::SpamSettingsSource;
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
    /// The content filter (docs/spam-engine.md). `None`: its endpoints
    /// answer 409 `engine.unavailable`.
    spam: Option<Arc<rp_mail::spam::SpamRuntime>>,
    /// The content filter's saved settings. `None`: its endpoints answer
    /// 409.
    spam_settings: Option<Arc<dyn SpamSettingsSource>>,
    /// The content filter and its local models. `None`: the classify
    /// endpoints answer 409.
    classify: Option<(
        Arc<rp_mail::spam::SpamRuntime>,
        Arc<rp_mail::classify::ClassifyRuntime>,
    )>,
    /// The Bayesian classifier's learning. `None`: its endpoints answer 409.
    spam_bayes: Option<Arc<rp_mail::spam_bayes::SpamBayes>>,
    /// The content filter's statistical model. `None`: its endpoints
    /// answer 409.
    spam_models: Option<rp_mail::spam_model::Models>,
    /// The certificate routes (docs/acme.md 11).
    tls: tls::TlsConfig,
    /// How this node was started, to show.
    server_info: Arc<ServerInfo>,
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
            spam: None,
            spam_settings: None,
            classify: None,
            spam_bayes: None,
            spam_models: None,
            tls: tls::TlsConfig::default(),
            server_info: Arc::new(ServerInfo {
                hostname: hostname.into(),
                version: env!("CARGO_PKG_VERSION").into(),
                ..ServerInfo::default()
            }),
        }
    }

    /// What `GET /server` shows of this node's configuration.
    pub fn with_server_info(mut self, info: Arc<ServerInfo>) -> Self {
        self.server_info = info;
        self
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

    /// The content filter's runtime and its local models
    /// (docs/classify.md).
    pub fn with_classify(
        mut self,
        spam: Arc<rp_mail::spam::SpamRuntime>,
        classify: Arc<rp_mail::classify::ClassifyRuntime>,
    ) -> Self {
        self.classify = Some((spam, classify));
        self
    }

    /// The content filter's Bayesian classifier (docs/spam-engine.md 8).
    pub fn with_spam_bayes(mut self, bayes: Arc<rp_mail::spam_bayes::SpamBayes>) -> Self {
        self.spam_bayes = Some(bayes);
        self
    }

    /// The content filter's model service of this node.
    pub fn with_spam_models(mut self, models: rp_mail::spam_model::Models) -> Self {
        self.spam_models = Some(models);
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

    /// The served chain, and what is to be served: in managed mode a
    /// stored certificate the listener has not loaded yet and the keys a
    /// future certificate may carry, otherwise what the certificate file
    /// holds now.
    async fn certificates(&self) -> Certificates {
        let now = self.now();
        // The chain and its generation from one snapshot: read apart, a
        // reload in between could pair one certificate's chain with the
        // next one's generation.
        let (served, serving) = self
            .certificates
            .as_ref()
            .map(|certificates| {
                let current = certificates.current();
                (current.chain.clone(), current.generation)
            })
            .unwrap_or_default();
        // Managed: every key a future certificate may carry that is not
        // served yet (docs/acme.md 6): the current key after a switch, while
        // the served certificate still has the old one, and the staged key.
        // Both at once when a key is staged before the switched one is
        // served. Shown through a throwaway certificate that carries it.
        if let (tls::TlsMode::Managed, Some(store)) = (self.tls.mode, &self.tls.store) {
            let mut incomplete = false;
            let keys = store.tls_keys().await.unwrap_or_else(|error| {
                tracing::warn!(%error, "cannot read the certificate keys");
                incomplete = true;
                Vec::new()
            });
            // A newer certificate stored but not served yet: its real chain,
            // so that a DANE-TA record of its issuer (`2 1 1`), or one for
            // the served certificate only (`3 0 1`), is judged as it will
            // be once it is served, also when it keeps the served key.
            let pending = match store.current_certificate().await {
                Ok(stored) => stored.filter(|c| c.generation > serving),
                Err(error) => {
                    tracing::warn!(%error, "cannot read the stored certificate");
                    incomplete = true;
                    None
                }
            };
            let pending_chain = pending.as_ref().and_then(|c| {
                rp_crypto::x509::pem_chain(c.chain_pem.as_bytes())
                    .ok()
                    .filter(|chain| !chain.is_empty())
            });
            let chain_of = |pkcs8: &[u8]| {
                let names = [self.hostname.to_string()];
                rp_acme::x509::self_signed(pkcs8, &names, now, 1)
                    .ok()
                    .and_then(|pem| rp_crypto::x509::pem_chain(pem.as_bytes()).ok())
                    .filter(|chain| !chain.is_empty())
            };
            // The served key is left out by dns::tlsa_entries; a key with
            // the pending certificate is shown through that one.
            let pending_key = pending
                .as_ref()
                .filter(|_| pending_chain.is_some())
                .map(|c| c.key_id);
            let upcoming = [
                rp_store::tls::KeyState::Current,
                rp_store::tls::KeyState::Next,
            ]
            .into_iter()
            .filter_map(|wanted| keys.iter().find(|key| key.state == wanted))
            .filter(|key| Some(key.id) != pending_key)
            .filter_map(|key| chain_of(&key.pkcs8))
            .collect();
            return Certificates {
                served,
                pending: pending_chain,
                upcoming,
                now,
                incomplete,
            };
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
            pending: on_disk,
            upcoming: Vec::new(),
            now,
            incomplete: false,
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
    /// An error when the keys to come could not be read, so that a partial
    /// list is never taken for the whole one.
    pub async fn server_dns_records(&self) -> Result<Vec<DnsRecord>, String> {
        let certificates = self.certificates().await;
        if certificates.incomplete {
            return Err("the certificate keys could not be read: the TLSA records \
                        are incomplete"
                .into());
        }
        Ok(dns::tlsa_records(
            &self.hostname,
            &certificates.served,
            certificates.pending.as_deref(),
            &certificates.upcoming,
        ))
    }

    /// The live DNS check of a domain, for the command line; `Ok(None)`
    /// when the domain is not one of ours.
    pub async fn domain_dns_check(&self, domain: &str) -> Result<Option<DnsCheck>, String> {
        let Some(wanted) = self.domain_dns_records(domain).await? else {
            return Ok(None);
        };
        Ok(Some(routes::run_check(self, wanted).await))
    }

    /// The `server` list of a DNS check, which no domain is needed for.
    pub async fn server_dns_check(&self) -> Vec<DnsRecordCheck> {
        routes::run_check(self, Vec::new()).await.server
    }

    /// The address the ManageSieve listener of this node is bound to.
    pub fn with_sieve_listener(mut self, listen: Option<String>) -> Self {
        self.sieve_listener = listen;
        self
    }

    /// The content filter this node runs.
    pub fn with_spam(mut self, runtime: Arc<rp_mail::spam::SpamRuntime>) -> Self {
        self.spam = Some(runtime);
        self.spam_settings = Some(Arc::new(spam_engine::MailSettings(self.mail.clone())));
        self
    }

    /// The inbound filter this server runs.
    pub fn with_antispam(mut self, filter: Arc<AntispamFilter>) -> Self {
        self.antispam = Some(filter);
        self
    }

    /// Where the content filter's saved settings are read from.
    pub fn with_spam_settings(mut self, source: Arc<dyn SpamSettingsSource>) -> Self {
        self.spam_settings = Some(source);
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
        .route("/antispam/engine/classify", get(spam_classify::status))
        .route("/antispam/engine/classify/test", post(spam_classify::test))
        .route(
            "/antispam/engine/reputation",
            get(spam_reputation::get_reputation).delete(spam_reputation::reset_reputation),
        )
        .route(
            "/antispam/engine/campaigns",
            get(spam_reputation::list_campaigns),
        )
        .route(
            "/antispam/engine/settings",
            get(spam_engine::get_settings).put(spam_engine::save_settings),
        )
        .route(
            "/antispam/engine/settings/reset-weights",
            post(spam_engine::reset_weights),
        )
        .route("/antispam/engine/rules", get(spam_engine::list_rules))
        .route("/antispam/engine/export", get(spam_engine::export))
        .route("/antispam/engine/import", post(spam_engine::import))
        .route("/antispam/engine/analyze", post(spam_engine::analyze))
        .route("/antispam/engine/stats", get(spam_engine::stats))
        .route("/antispam/engine/metrics", get(spam_engine::metrics))
        .route(
            "/antispam/engine/domains",
            get(spam_engine::list_domain_policies),
        )
        .route(
            "/antispam/engine/domains/{domain}",
            get(spam_engine::get_domain_policy)
                .put(spam_engine::put_domain_policy)
                .delete(spam_engine::delete_domain_policy),
        )
        .route(
            "/antispam/engine/quarantine",
            get(spam_engine::list_quarantine),
        )
        .route(
            "/antispam/engine/quarantine/{id}",
            delete(spam_engine::delete_quarantine),
        )
        .route(
            "/antispam/engine/quarantine/{id}/raw",
            get(spam_engine::quarantine_raw),
        )
        .route(
            "/antispam/engine/quarantine/{id}/release",
            post(spam_engine::release_quarantine),
        )
        .route(
            "/antispam/engine/disagreements",
            get(spam_engine::list_disagreements),
        )
        .route(
            "/antispam/engine/rspamd/test",
            post(spam_rspamd::test_rspamd),
        )
        .route("/antispam/engine/models", get(spam_models::list_models))
        .route(
            "/antispam/engine/models/train",
            post(spam_models::train_model),
        )
        .route(
            "/antispam/engine/models/{id}/activate",
            post(spam_models::activate_model),
        )
        .route(
            "/sieve/settings",
            get(sieve::get_settings).patch(sieve::update_settings),
        )
        .route(
            "/domains/{name}/sieve",
            get(sieve::get_domain).patch(sieve::update_domain),
        )
        .route(
            "/domains/{name}/attachments",
            get(attachments::get_policy).put(attachments::update_policy),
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
        .merge(spam_bayes::routes())
        .route("/tls", get(tls::get_tls))
        .route(
            "/branding",
            get(branding::get_branding).put(branding::update_branding),
        )
        .route(
            "/settings",
            get(server_settings::get_settings).put(server_settings::update_settings),
        )
        .route("/server", get(server_settings::get_server))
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
        spam_reputation::get_reputation,
        spam_engine::get_settings,
        spam_engine::save_settings,
        spam_engine::reset_weights,
        spam_engine::list_rules,
        spam_engine::export,
        spam_engine::import,
        spam_engine::analyze,
        spam_engine::stats,
        spam_engine::metrics,
        spam_engine::list_domain_policies,
        spam_engine::get_domain_policy,
        spam_engine::put_domain_policy,
        spam_engine::delete_domain_policy,
        spam_engine::list_quarantine,
        spam_engine::quarantine_raw,
        spam_engine::release_quarantine,
        spam_engine::delete_quarantine,
        spam_engine::list_disagreements,
        spam_reputation::reset_reputation,
        spam_reputation::list_campaigns,
        spam_rspamd::test_rspamd,
        spam_classify::status,
        spam_classify::test,
        spam_models::list_models,
        spam_models::train_model,
        spam_models::activate_model,
        sieve::get_settings,
        sieve::update_settings,
        sieve::get_domain,
        sieve::update_domain,
        sieve::get_user,
        sieve::suspend,
        sieve::resume,
        attachments::get_policy,
        attachments::update_policy,
        branding::get_branding,
        branding::update_branding,
        server_settings::get_settings,
        server_settings::update_settings,
        server_settings::get_server,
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
        spam_reputation::SenderReputation,
        spam_reputation::SenderReputationCounters,
        spam_reputation::ResetSenderReputation,
        spam_reputation::SenderReputationReset,
        spam_reputation::SpamCampaign,
        spam_reputation::SpamCampaignList,
        spam_engine::EngineSettingsView,
        spam_engine::SaveEngineSettings,
        spam_engine::ExpectedVersion,
        spam_engine::EngineRule,
        spam_engine::EngineRuleList,
        spam_engine::ImportConfiguration,
        spam_engine::ImportResult,
        spam_engine::AnalyzeEnvelope,
        spam_engine::AnalyzeMessage,
        spam_engine::Analysis,
        spam_engine::AnalyzerStats,
        spam_engine::EngineStats,
        spam_engine::DomainPolicyView,
        spam_engine::DomainPolicyList,
        spam_engine::QuarantineEntry,
        spam_engine::QuarantineList,
        spam_engine::Disagreement,
        spam_engine::DisagreementList,
        spam_rspamd::RspamdTestRequest,
        spam_rspamd::RspamdTest,
        spam_rspamd::RspamdControllerTest,
        spam_classify::ClassifyStatus,
        spam_classify::ModelStatus,
        spam_classify::QueueStatus,
        spam_classify::WorkerError,
        spam_classify::AiNodeStatus,
        spam_classify::ClusterNodeStatus,
        spam_classify::ClassifyTestRequest,
        spam_classify::ClassifyTest,
        spam_classify::CategoryScore,
        spam_classify::PhishingScore,
        spam_models::ModelVersion,
        spam_models::ModelList,
        spam_models::Corpus,
        spam_models::ModelJob,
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
        attachments::AttachmentPolicy,
        attachments::UpdateAttachmentPolicy,
        branding::Branding,
        branding::BrandingImage,
        branding::UpdateBranding,
        server_settings::ServerSettings,
        server_settings::UpdateServerSettings,
        server_settings::FailedLogins,
        server_settings::ConnectionsPerClient,
        server_settings::TrustedNetwork,
        server_settings::ServerInfo,
        server_settings::ListenerInfo,
        server_settings::DatabaseInfo,
        server_settings::BlobsInfo,
        server_settings::FeatureInfo,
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
        (name = "attachments", description = "Blocked attachment types per domain"),
        (name = "branding", description = "Name, colours and logos of the web apps"),
        (name = "settings", description = "Server-wide limits, and how this node was started"),
        (name = "tracking", description = "What happened to each message"),
        (name = "logs", description = "Recent log lines of the node that answers"),
        (name = "crypto", description = "OpenPGP and S/MIME: policy, escrow, counts, trust roots"),
        (name = "tls", description = "The server's certificate: ACME, uploads, key changes"),
    )
)]
struct ApiDoc;

/// The OpenAPI 3.1 description, also served at `/api/admin/openapi.json`.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.merge(<spam_bayes::BayesApi as OpenApi>::openapi());
    doc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_store::TlsStore;
    use rp_store::tls::{CertSource, KeyState, KeyType, NewCertificate};

    const HOST: &str = "mail.example.test";

    /// CodeRabbit 4934783134: a stored certificate the listener does not
    /// serve yet is checked with its real chain (an issuer's `2 1 1`
    /// record covers it through the intermediate), not with a throwaway
    /// certificate of its key.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pending_certificate_is_checked_with_its_real_chain() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let mail = Mail::new(
            store.clone(),
            Arc::new(rp_blob::FsBlobStore::new(dir.path().join("b"))),
        );
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let served =
            Arc::new(rp_net::CertStore::self_signed(&[HOST.to_owned()], now - 60, 30).unwrap());
        // An issuer, and a leaf it signed.
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![HOST.to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let key = store
            .add_tls_key(
                KeyType::EcdsaP256,
                &leaf_key.serialize_der(),
                KeyState::Current,
                now,
            )
            .await
            .unwrap();
        store
            .install_certificate(
                NewCertificate {
                    source: CertSource::Uploaded,
                    key_id: key.id,
                    chain_pem: format!("{}{}", leaf.pem(), ca_cert.pem()),
                    names: vec![HOST.to_owned()],
                    not_before: now - 60,
                    not_after: now + 86_400,
                },
                now,
            )
            .await
            .unwrap();
        let admin = Admin::new(mail, HOST)
            .with_certificates(Some(served), None)
            .with_tls_mode(TlsMode::Managed)
            .with_tls_store(store);
        let certificates = admin.certificates().await;
        assert!(!certificates.incomplete);
        assert!(
            certificates.upcoming.is_empty(),
            "the key once, by its chain"
        );
        assert_eq!(
            certificates.pending.as_deref(),
            Some(&[leaf.der().to_vec(), ca_cert.der().to_vec()][..])
        );
    }
}
