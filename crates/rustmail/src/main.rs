//! The `rustmail` binary. Every role runs in this one process.

mod config;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use config::{Config, StoreConfig};
use rm_blob::FsBlobStore;
use rm_mail::admin::Grant;
use rm_mail::{AdminError, Mail};
use rm_store::Store;
use rm_store_postgres::PostgresStore;
use rm_store_sqlite::SqliteStore;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;

/// Expired rows are harmless (lookups check both expiries), so cleanup
/// only has to keep the table from growing.
const SESSION_CLEANUP_EVERY: Duration = Duration::from_secs(15 * 60);
/// Uploads expire after a day, so an hour late is soon enough.
const UPLOAD_CLEANUP_EVERY: Duration = Duration::from_secs(3600);

#[derive(Parser)]
#[command(version, about = "RustMail mail server")]
struct Cli {
    /// Path to the configuration file
    #[arg(long, short, env = "RUSTMAIL_CONFIG", default_value = "rustmail.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Top,
}

#[derive(Subcommand)]
enum Top {
    /// Run the mail server
    Serve,
    /// Manage mail domains
    #[command(subcommand)]
    Domain(DomainCommand),
    /// Manage users
    #[command(subcommand)]
    User(UserCommand),
    /// Manage administrator roles
    #[command(subcommand)]
    Admin(AdminCommand),
}

#[derive(Subcommand)]
enum DomainCommand {
    /// Add a domain, creating an organization for it
    Add { domain: String },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add a user. The password is read from RUSTMAIL_PASSWORD
    Add {
        address: String,
        #[arg(long)]
        name: Option<String>,
        /// Make the user a server administrator
        #[arg(long)]
        admin: bool,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Grant server_admin, or domain_admin of one domain with --domain
    Grant {
        address: String,
        #[arg(long)]
        domain: Option<String>,
    },
    /// Revoke server_admin, or domain_admin of one domain with --domain
    Revoke {
        address: String,
        #[arg(long)]
        domain: Option<String>,
    },
}

fn grant_for(domain: Option<&str>) -> Grant {
    match domain {
        Some(domain) => Grant::domain_admin(
            &rm_mail::admin::normalize_domain(domain).unwrap_or_else(|| domain.to_owned()),
        ),
        None => Grant::server_admin(),
    }
}

fn describe(grant: &Grant) -> String {
    if grant.scope == rm_mail::admin::SCOPE_ALL {
        grant.role.clone()
    } else {
        format!("{} of {}", grant.role, grant.scope)
    }
}

/// Explains an admin error in a sentence instead of a debug dump.
fn admin_error(error: AdminError) -> anyhow::Error {
    match error {
        AdminError::Invalid(errors) => {
            let reasons: Vec<String> = errors
                .iter()
                .map(|e| format!("{}: {}", e.field, e.code))
                .collect();
            anyhow::anyhow!("refused: {}", reasons.join(", "))
        }
        AdminError::NotFound => anyhow::anyhow!("not found"),
        AdminError::Conflict("admin.last_server_admin") => anyhow::anyhow!(
            "refused: this would leave the server without an enabled server_admin; \
             grant another one first"
        ),
        AdminError::Conflict(code) => anyhow::anyhow!("refused: {code}"),
        AdminError::Mail(error) => error.into(),
    }
}

async fn change_grant(
    config: &Config,
    address: &str,
    domain: Option<&str>,
    add: bool,
) -> anyhow::Result<()> {
    let mail = open_mail(config).await?;
    let account = mail
        .lookup_recipient(address)
        .await?
        .with_context(|| format!("no user with the address {address}"))?;
    let grant = grant_for(domain);
    let changed = if add {
        mail.grant(&account, grant.clone()).await
    } else {
        mail.revoke(&account, &grant).await
    }
    .map_err(admin_error)?;
    let what = describe(&grant);
    let login = &account.login;
    match (add, changed) {
        (true, true) => println!("granted {what} to {login}"),
        (true, false) => println!("{login} already has {what}"),
        (false, true) => println!("revoked {what} from {login}"),
        (false, false) => println!("{login} does not have {what}"),
    }
    Ok(())
}

async fn open_mail(config: &Config) -> anyhow::Result<Mail> {
    let store: Arc<dyn Store> = match &config.store {
        StoreConfig::Sqlite { path } => {
            create_parent(path)?;
            Arc::new(SqliteStore::open(path).await?)
        }
        StoreConfig::Postgres { url } => Arc::new(PostgresStore::open(url).await?),
    };
    let blobs = FsBlobStore::new(&config.blobs.path);
    Ok(Mail::new(store, Arc::new(blobs)))
}

fn create_parent(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    Ok(())
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let mail = open_mail(&config).await?;
    let tls = config
        .tls
        .as_ref()
        .map(|tls| rm_net::load_tls(&tls.cert, &tls.key))
        .transpose()?;
    if tls.is_none() {
        tracing::warn!("no [tls] configured: IMAP logins will be refused");
    }

    let mut tasks = JoinSet::new();
    let mut smtp = rm_smtp::Config::new(config.hostname.clone());
    smtp.tls = tls.clone();
    let listener = TcpListener::bind(&config.smtp.listen)
        .await
        .with_context(|| format!("binding SMTP on {}", config.smtp.listen))?;
    tracing::info!(addr = %config.smtp.listen, "smtp listening");
    tasks.spawn(rm_smtp::serve(listener, mail.clone(), smtp));

    let mut imap = rm_imap::Config::new();
    imap.tls = tls.clone();
    imap.allow_plaintext_auth = config.imap.allow_plaintext_auth;
    if let Some(addr) = &config.imap.listen {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding IMAP on {addr}"))?;
        tracing::info!(%addr, "imap listening");
        tasks.spawn(rm_imap::serve(listener, mail.clone(), imap.clone(), false));
    }
    if let Some(addr) = &config.imap.tls_listen {
        if tls.is_none() {
            bail!("imap.tls_listen needs a [tls] section");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding IMAPS on {addr}"))?;
        tracing::info!(%addr, "imaps listening");
        tasks.spawn(rm_imap::serve(listener, mail.clone(), imap.clone(), true));
    }

    if let Some(http) = &config.http {
        let mut web = rm_http::Config::new();
        // A separate acceptor, because only HTTP offers h2 through ALPN.
        web.tls = config
            .tls
            .as_ref()
            .map(|tls| {
                let alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                rm_net::load_tls_alpn(&tls.cert, &tls.key, alpn)
            })
            .transpose()?;
        web.web_root = http.web_root.clone();
        web.admin_root = http.admin_root.clone();
        web.hostname = config.hostname.clone();
        web.allow_insecure_http = http.allow_insecure_http;
        if web.tls.is_none() && !web.allow_insecure_http {
            bail!("[http] needs a [tls] section (or allow_insecure_http for development)");
        }
        let listener = TcpListener::bind(&http.listen)
            .await
            .with_context(|| format!("binding HTTP on {}", http.listen))?;
        tracing::info!(addr = %http.listen, tls = web.tls.is_some(), "http listening");
        tasks.spawn(rm_http::expire_sessions(
            mail.clone(),
            web.clone(),
            SESSION_CLEANUP_EVERY,
        ));
        tasks.spawn(rm_http::expire_uploads(mail.clone(), UPLOAD_CLEANUP_EVERY));
        tasks.spawn(rm_http::serve(listener, mail.clone(), web));
    }

    tokio::select! {
        finished = tasks.join_next() => match finished {
            Some(result) => result?.context("server stopped"),
            None => bail!("nothing to serve"),
        },
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutting down");
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;

    match cli.command {
        Top::Serve => serve(config).await,
        Top::Domain(DomainCommand::Add { domain }) => {
            let mail = open_mail(&config).await?;
            let org = mail.create_org(&domain).await?;
            mail.add_domain(org, &domain).await?;
            println!("added {domain}");
            Ok(())
        }
        Top::User(UserCommand::Add {
            address,
            name,
            admin,
        }) => {
            let password = std::env::var("RUSTMAIL_PASSWORD")
                .context("set RUSTMAIL_PASSWORD to the new user's password")?;
            let domain = rm_core::domain_of(&address).context("expected user@domain")?;
            let mail = open_mail(&config).await?;
            let org = mail
                .org_of_domain(domain)
                .await?
                .with_context(|| format!("unknown domain {domain}; add it first"))?;
            let name = name.unwrap_or_else(|| address.clone());
            let account = mail.create_user(org, &address, &name, password).await?;
            if admin {
                mail.grant(&account, Grant::server_admin())
                    .await
                    .map_err(admin_error)?;
                println!("added {address} as server_admin");
            } else {
                println!("added {address}");
            }
            Ok(())
        }
        Top::Admin(AdminCommand::Grant { address, domain }) => {
            change_grant(&config, &address, domain.as_deref(), true).await
        }
        Top::Admin(AdminCommand::Revoke { address, domain }) => {
            change_grant(&config, &address, domain.as_deref(), false).await
        }
    }
}
