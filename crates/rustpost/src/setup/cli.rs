//! `rustpost setup`: the wizard's questions answered by flags and the
//! environment (`--non-interactive`), or the browser wizard on its own,
//! exiting when it is done.

use super::{
    AdminAnswer, Answers, ConfigState, DatabaseAnswer, Defaults, Layout, ServerAnswer,
    StorageAnswer, Target, TlsAnswer, web,
};
use anyhow::{Context, bail};
use rp_blob::Secret;
use std::path::{Path, PathBuf};

/// How setup mode runs; `rustpost serve` takes these too.
#[derive(clap::Args, Clone, Debug)]
pub struct WizardArgs {
    /// Where the browser wizard listens; by default the [http] port of the
    /// layout
    #[arg(long, env = "RUSTPOST_SETUP_LISTEN")]
    pub setup_listen: Option<String>,
    /// The admin console build, which holds the wizard's page
    #[arg(long, env = "RUSTPOST_ADMIN_ROOT")]
    pub admin_root: Option<PathBuf>,
    /// The ports and paths of the configuration setup writes: those of
    /// deploy/rustpost.example.toml or of deploy/rustpost.docker.toml
    #[arg(long, env = "RUSTPOST_SETUP_LAYOUT", value_enum, default_value_t = Layout::Standard)]
    pub layout: Layout,
}

impl WizardArgs {
    /// The wizard's settings, with what a prepared file (`[setup] done =
    /// false`) says filled in.
    pub fn options(&self, config: &Path, state: &ConfigState) -> web::Options {
        let prepared = match state {
            ConfigState::NotDone(table) => Some(table),
            _ => None,
        };
        let http = |key: &str| prepared?.get("http")?.get(key)?.as_str().map(str::to_owned);
        let listen = self
            .setup_listen
            .clone()
            .or_else(|| http("listen"))
            .unwrap_or_else(|| self.layout.listeners().http.to_owned());
        let mut target = Target::new(config.to_path_buf(), self.layout, Some(listen.clone()));
        if let Some(root) = self
            .admin_root
            .clone()
            .or_else(|| http("admin_root").map(PathBuf::from))
        {
            target.admin_root = Some(root);
        }
        web::Options {
            admin_root: target.admin_root.clone(),
            defaults: Defaults::new(self.layout, prepared),
            target,
            listen,
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct SetupArgs {
    /// Take every answer from the flags below and the environment instead of
    /// opening the browser wizard. The administrator's password comes from
    /// RUSTPOST_SETUP_ADMIN_PASSWORD, an S3 secret from
    /// RUSTPOST_S3_SECRET_ACCESS_KEY or --s3-secret-file.
    #[arg(long)]
    pub non_interactive: bool,
    #[command(flatten)]
    pub wizard: WizardArgs,
    /// PostgreSQL URL; without a password in it, PGPASSWORD is used
    #[arg(long, env = "RUSTPOST_SETUP_STORE_URL")]
    pub store_url: Option<String>,
    /// This server's public name, as MX records will point at it
    #[arg(long, env = "RUSTPOST_SETUP_HOSTNAME")]
    pub hostname: Option<String>,
    /// The first mail domain
    #[arg(long, env = "RUSTPOST_SETUP_DOMAIN")]
    pub domain: Option<String>,
    /// Where message bodies go: fs or s3
    #[arg(long, env = "RUSTPOST_SETUP_BLOBS", default_value = "fs")]
    pub blobs: String,
    /// With --blobs fs: the directory
    #[arg(long, env = "RUSTPOST_SETUP_BLOBS_PATH")]
    pub blobs_path: Option<String>,
    #[arg(long, env = "RUSTPOST_SETUP_S3_BUCKET")]
    pub s3_bucket: Option<String>,
    #[arg(long, env = "RUSTPOST_SETUP_S3_REGION")]
    pub s3_region: Option<String>,
    /// For S3-compatible services; leave out for AWS
    #[arg(long, env = "RUSTPOST_SETUP_S3_ENDPOINT")]
    pub s3_endpoint: Option<String>,
    #[arg(long, env = "RUSTPOST_SETUP_S3_PREFIX")]
    pub s3_prefix: Option<String>,
    #[arg(long, env = "RUSTPOST_SETUP_S3_FORCE_PATH_STYLE")]
    pub s3_force_path_style: Option<bool>,
    #[arg(long, env = "RUSTPOST_SETUP_S3_ACCESS_KEY_ID")]
    pub s3_access_key_id: Option<String>,
    /// A file holding the S3 secret access key, named in the configuration
    #[arg(long, env = "RUSTPOST_SETUP_S3_SECRET_FILE")]
    pub s3_secret_file: Option<String>,
    /// The certificate chain (PEM)
    #[arg(long, env = "RUSTPOST_SETUP_TLS_CERT")]
    pub tls_cert: Option<String>,
    /// Its private key (PEM)
    #[arg(long, env = "RUSTPOST_SETUP_TLS_KEY")]
    pub tls_key: Option<String>,
    /// Generate a self-signed certificate for the hostname instead, to be
    /// replaced by a real one
    #[arg(long, env = "RUSTPOST_SETUP_TLS_SELF_SIGNED")]
    pub tls_self_signed: bool,
    /// Get the certificate from an ACME authority (Let's Encrypt) instead:
    /// the server orders it when it starts (docs/acme.md)
    #[arg(long, env = "RUSTPOST_SETUP_TLS_ACME")]
    pub tls_acme: bool,
    /// With --tls-acme: the address the authority may write to
    #[arg(long, env = "RUSTPOST_SETUP_ACME_CONTACT")]
    pub acme_contact: Option<String>,
    /// With --tls-acme: another authority's directory URL
    #[arg(long, env = "RUSTPOST_SETUP_ACME_DIRECTORY")]
    pub acme_directory: Option<String>,
    /// With --tls-acme: Let's Encrypt's staging authority, for trying out
    #[arg(long, env = "RUSTPOST_SETUP_ACME_STAGING")]
    pub acme_staging: bool,
    /// With --tls-acme: agree to the authority's terms of service
    #[arg(long, env = "RUSTPOST_SETUP_ACME_AGREE_TERMS")]
    pub acme_agree_terms: bool,
    /// The first administrator (server_admin), an address in the domain
    #[arg(long, env = "RUSTPOST_SETUP_ADMIN_EMAIL")]
    pub admin_email: Option<String>,
    #[arg(long, env = "RUSTPOST_SETUP_ADMIN_NAME")]
    pub admin_name: Option<String>,
}

fn required(value: &Option<String>, flag: &str, var: &str) -> anyhow::Result<String> {
    value
        .clone()
        .filter(|v| !v.trim().is_empty())
        .with_context(|| format!("--{flag} (or {var}) is required with --non-interactive"))
}

impl SetupArgs {
    /// The answers, as the browser wizard would post them.
    pub fn answers(&self, password: Option<String>) -> anyhow::Result<Answers> {
        let storage = match self.blobs.as_str() {
            "fs" => StorageAnswer::Fs {
                path: self
                    .blobs_path
                    .clone()
                    .unwrap_or_else(|| super::BLOB_PATH.to_owned()),
            },
            "s3" => StorageAnswer::S3 {
                bucket: required(&self.s3_bucket, "s3-bucket", "RUSTPOST_SETUP_S3_BUCKET")?,
                region: self.s3_region.clone(),
                endpoint: self.s3_endpoint.clone(),
                prefix: self.s3_prefix.clone(),
                force_path_style: self.s3_force_path_style,
                access_key_id: self.s3_access_key_id.clone(),
                secret_access_key: None,
                secret_access_key_file: self.s3_secret_file.clone(),
            },
            other => bail!("--blobs {other:?}: the backends are fs and s3"),
        };
        if self.tls_acme && self.tls_self_signed {
            bail!("--tls-acme and --tls-self-signed exclude each other");
        }
        if self.acme_staging && self.acme_directory.is_some() {
            bail!("--acme-staging and --acme-directory exclude each other");
        }
        let tls = if self.tls_acme {
            TlsAnswer::Acme {
                contact: self.acme_contact.clone(),
                agree_terms: self.acme_agree_terms,
                directory: if self.acme_staging {
                    Some(super::LETS_ENCRYPT_STAGING.to_owned())
                } else {
                    self.acme_directory.clone()
                },
            }
        } else if self.tls_self_signed {
            TlsAnswer::SelfSigned
        } else {
            TlsAnswer::Files {
                cert: self
                    .tls_cert
                    .clone()
                    .unwrap_or_else(|| super::TLS_CERT.to_owned()),
                key: self
                    .tls_key
                    .clone()
                    .unwrap_or_else(|| super::TLS_KEY.to_owned()),
            }
        };
        let password = password.filter(|p| !p.is_empty()).with_context(|| {
            format!(
                "set {} to the administrator's password",
                super::PASSWORD_VAR
            )
        })?;
        Ok(Answers {
            database: DatabaseAnswer {
                url: self
                    .store_url
                    .clone()
                    .unwrap_or_else(|| self.wizard.layout.store_url().to_owned()),
            },
            server: ServerAnswer {
                hostname: required(&self.hostname, "hostname", "RUSTPOST_SETUP_HOSTNAME")?,
                domain: required(&self.domain, "domain", "RUSTPOST_SETUP_DOMAIN")?,
            },
            storage,
            tls,
            admin: AdminAnswer {
                email: required(
                    &self.admin_email,
                    "admin-email",
                    "RUSTPOST_SETUP_ADMIN_EMAIL",
                )?,
                password: Secret::new(password),
                name: self.admin_name.clone(),
            },
        })
    }
}

pub async fn run(config: &Path, args: SetupArgs) -> anyhow::Result<()> {
    let state = super::config_state(config)?;
    if matches!(state, ConfigState::Done) {
        bail!(
            "{} exists, so setup has run: edit that file instead (or move it away to start \
             over)",
            config.display()
        );
    }
    if !args.non_interactive {
        web::run(args.wizard.options(config, &state)).await?;
        println!(
            "Setup is done and {} is written. Start the server with `rustpost serve`.",
            config.display()
        );
        return Ok(());
    }
    let answers = args.answers(std::env::var(super::PASSWORD_VAR).ok())?;
    let plan = super::plan(&answers)?;
    let mut target = Target::new(config.to_path_buf(), args.wizard.layout, None);
    if let Some(root) = &args.wizard.admin_root {
        target.admin_root = Some(root.clone());
    }

    let (database, _) = super::test_database(&plan.store_url).await?;
    println!(
        "database: ok, migrated ({} domains and {} users there already)",
        database.domains, database.users
    );
    let storage = super::test_storage(&plan.storage).await?;
    println!(
        "storage: ok, {} at {} ({} ms)",
        storage.backend, storage.location, storage.elapsed_ms
    );
    let resolver = rp_admin_api::SystemResolver::new();
    let tls = super::test_acme(&plan.tls, &plan.hostname, &resolver).await?;
    if let super::TlsPlan::Acme { directory, .. } = &plan.tls {
        let addresses = tls.addresses.unwrap_or_default();
        if addresses.is_empty() {
            println!(
                "tls: warning: {} has no address in DNS yet, so {directory} cannot reach \
                 it; add its A or AAAA record. The server orders the certificate when it \
                 starts and keeps trying",
                plan.hostname
            );
        } else {
            println!(
                "tls: {} resolves to {}; a certificate from {directory} will be ordered \
                 when the server starts",
                plan.hostname,
                addresses.join(", ")
            );
        }
    } else if tls.self_signed {
        println!(
            "tls: a self-signed certificate for {} will be made",
            plan.hostname
        );
    } else if tls.covers_hostname {
        println!("tls: ok, the certificate names {}", tls.names.join(", "));
    } else {
        println!(
            "tls: warning: the certificate names {} but not {}",
            tls.names.join(", "),
            plan.hostname
        );
    }

    let mut ours = None;
    let done = super::apply(&plan, &target, &mut ours).await?;
    println!("wrote {}", done.config_path);
    if done.admin_created {
        println!("created {} (server_admin)", plan.admin_email);
    } else {
        println!(
            "{} exists already; its password was not changed",
            plan.admin_email
        );
    }
    println!("\nPublish these DNS records:\n; {}", plan.domain);
    for record in &done.records {
        println!("{}", crate::zone_line(record));
    }
    if !done.server_records.is_empty() {
        println!("; this server ({}), for DANE", plan.hostname);
        for record in &done.server_records {
            println!("{}", crate::zone_line(record));
        }
    }
    println!(
        "\nThen start the server with `rustpost serve`; the admin console will be at {}",
        done.admin_url
    );
    Ok(())
}
