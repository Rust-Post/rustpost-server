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
mod spam_bayes;
mod spam_classify;
mod spam_engine;
mod spam_models;
mod spam_reputation;
mod spam_rspamd;
mod tracking;

pub use auth::Caller;
pub use check::Certificates;
pub use error::{FieldError, Problem};
pub use logs::{DEFAULT_LOG_LINES, LogBuffer, LogLayer};
pub use model::{DnsCheck, DnsRecord, DnsRecordCheck};
pub use resolve::{DnsError, DnsResolver, RecordKind, Status, SystemResolver, reverse_name};
/// The inbound filter, as the antispam endpoints use it.
pub use rp_antispam::Filter as AntispamFilter;
pub use spam_rspamd::SpamSettingsSource;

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
    /// The names of the server's TLS certificate (the WKD DNS check).
    tls_names: Vec<String>,
    /// The chain the server serves, server certificate first, and the
    /// file it came from, read again for each check (the DANE entries).
    tls_chain: Arc<[Vec<u8>]>,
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
            tls_names: Vec::new(),
            tls_chain: Arc::new([]),
            tls_cert_path: None,
            sieve_listener: None,
            spam: None,
            spam_settings: None,
            classify: None,
            spam_bayes: None,
            spam_models: None,
        }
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

    /// The DNS names the server's TLS certificate covers, from
    /// `rp_crypto::x509::dns_names`.
    pub fn with_tls_names(mut self, names: Vec<String>) -> Self {
        self.tls_names = names;
        self
    }

    /// The certificate chain the server serves (DER, server certificate
    /// first) and its PEM file, for the TLSA entries of the DNS check.
    pub fn with_tls_certificate(mut self, chain: Vec<Vec<u8>>, path: Option<PathBuf>) -> Self {
        self.tls_chain = chain.into();
        self.tls_cert_path = path;
        self
    }

    /// The served chain, and what the certificate file holds now (the
    /// served chain again when it cannot be read).
    fn certificates(&self) -> Certificates {
        let served = self.tls_chain.to_vec();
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
            .filter(|chain| !chain.is_empty())
            .unwrap_or_else(|| served.clone());
        Certificates { served, on_disk }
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
    pub fn server_dns_records(&self) -> Vec<DnsRecord> {
        let certificates = self.certificates();
        dns::tlsa_records(&self.hostname, &certificates.served, &certificates.on_disk)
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
    )
)]
struct ApiDoc;

/// The OpenAPI 3.1 description, also served at `/api/admin/openapi.json`.
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.merge(<spam_bayes::BayesApi as OpenApi>::openapi());
    doc
}
