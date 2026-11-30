//! The `[blobs]` section of the bootstrap configuration (docs/storage.md
//! section 3).
//!
//! ```toml
//! [blobs]
//! backend = "s3"          # or "fs", the default
//!
//! [blobs.fs]
//! path = "/var/lib/rustpost/blobs"
//!
//! [blobs.s3]
//! bucket = "rustpost-mail"
//! region = "eu-west-1"
//! # endpoint = "https://s3.example.net"   # S3-compatible services
//! # prefix = "node-a"
//! # force_path_style = true
//! access_key_id = "AKIA..."
//! secret_access_key_file = "/etc/rustpost/s3-secret"
//! ```
//!
//! Files from before there was a choice say `[blobs] path = ...`, which
//! still means the filesystem backend. Both backend sections may be present
//! at once; `backend` says which one serves, and `rustpost blobs migrate
//! --to <name>` copies into the other.
//!
//! A secret never goes in the file itself: it comes from the environment
//! or from a file of its own, and [`Secret`] keeps it out of `Debug` output
//! and therefore out of logs.

use crate::{BlobError, Result};
use serde::Deserialize;
use std::fmt;
use std::path::{Path, PathBuf};

/// Overrides the access key id of `[blobs.s3]`.
pub const ACCESS_KEY_ID_VAR: &str = "RUSTPOST_S3_ACCESS_KEY_ID";
/// Overrides `secret_access_key_file`.
pub const SECRET_ACCESS_KEY_VAR: &str = "RUSTPOST_S3_SECRET_ACCESS_KEY";

/// The backend names, as `backend` and `--to` spell them.
pub const BACKENDS: [&str; 2] = ["fs", "s3"];

/// A value that must not be printed. `Debug` and `Display` say
/// `<redacted>`; only [`Secret::expose`] gives the value.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `[blobs]`: which backend serves, and the settings of each one given.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(try_from = "Section")]
pub struct BlobsConfig {
    backend: Kind,
    pub fs: Option<FsConfig>,
    pub s3: Option<S3Config>,
}

/// The backend names, as a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Fs,
    S3,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Fs => "fs",
            Self::S3 => "s3",
        }
    }
}

/// One backend and its settings.
#[derive(Clone, Debug, PartialEq)]
pub enum Backend {
    Fs(FsConfig),
    S3(S3Config),
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FsConfig {
    /// The directory blobs live under. It must be on a local filesystem
    /// that honours fsync (not NFS without care, see docs/storage.md).
    pub path: PathBuf,
}

/// An S3 bucket: AWS, or any service that speaks the S3 API (Garage,
/// SeaweedFS, Cloudflare R2, Backblaze B2, Ceph, MinIO).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(try_from = "S3Section")]
pub struct S3Config {
    pub bucket: String,
    /// `us-east-1` when absent; Cloudflare R2 wants `auto`.
    pub region: Option<String>,
    /// The service's URL, for anything but AWS; `http://` only for tests
    /// and closed networks.
    pub endpoint: Option<String>,
    /// Keys start with `<prefix>/`; normalized without leading or trailing
    /// slashes.
    pub prefix: Option<String>,
    /// `https://endpoint/bucket/key` instead of
    /// `https://bucket.endpoint/key`. Absent: on with `endpoint`, off for
    /// AWS.
    pub force_path_style: Option<bool>,
    /// Not a secret; may also come from `RUSTPOST_S3_ACCESS_KEY_ID`.
    pub access_key_id: Option<String>,
    /// A file holding the secret access key and nothing else (a trailing
    /// newline is ignored). `RUSTPOST_S3_SECRET_ACCESS_KEY` overrides it.
    pub secret_access_key_file: Option<PathBuf>,
    /// The secret itself, held in memory: what the setup wizard tests
    /// before anything is written. Never read from a file.
    pub secret_access_key: Option<Secret>,
}

/// How the S3 backend authenticates.
#[derive(Clone, Debug, PartialEq)]
pub enum S3Credentials {
    Static {
        access_key_id: String,
        secret_access_key: Secret,
        session_token: Option<Secret>,
    },
    /// Nothing configured: the instance's role, from the EC2 instance
    /// metadata service.
    Instance,
}

/// `[blobs]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    backend: Option<String>,
    /// The filesystem backend's directory, as files from before
    /// `[blobs.fs]` existed say it.
    path: Option<PathBuf>,
    fs: Option<FsConfig>,
    s3: Option<S3Config>,
}

impl TryFrom<Section> for BlobsConfig {
    type Error = String;

    fn try_from(section: Section) -> std::result::Result<Self, String> {
        let fs = match (section.path, section.fs) {
            (Some(_), Some(_)) => {
                return Err(
                    "[blobs] path and [blobs.fs] path say the same thing: keep only the one \
                     in [blobs.fs]"
                        .into(),
                );
            }
            (Some(path), None) => Some(FsConfig { path }),
            (None, fs) => fs,
        };
        let backend = section.backend.as_deref().unwrap_or("fs");
        let config = match backend {
            "fs" => Self {
                backend: Kind::Fs,
                fs,
                s3: section.s3,
            },
            "s3" => Self {
                backend: Kind::S3,
                fs,
                s3: section.s3,
            },
            other => {
                return Err(format!(
                    "unknown [blobs] backend {other:?}; the backends are {}",
                    BACKENDS.join(" and ")
                ));
            }
        };
        config.selected().map_err(|error| error.to_string())?;
        Ok(config)
    }
}

impl BlobsConfig {
    /// One backend, which serves.
    pub fn new(backend: Backend) -> Self {
        match backend {
            Backend::Fs(fs) => Self {
                backend: Kind::Fs,
                fs: Some(fs),
                s3: None,
            },
            Backend::S3(s3) => Self {
                backend: Kind::S3,
                fs: None,
                s3: Some(s3),
            },
        }
    }

    /// Makes `backend` the one that serves, keeping the other sections.
    pub fn select(&mut self, backend: Backend) {
        match backend {
            Backend::Fs(fs) => {
                self.backend = Kind::Fs;
                self.fs = Some(fs);
            }
            Backend::S3(s3) => {
                self.backend = Kind::S3;
                self.s3 = Some(s3);
            }
        }
    }

    /// The name of the backend that serves.
    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    /// The backend that serves.
    pub fn selected(&self) -> Result<Backend> {
        self.named(self.backend.name())
    }

    /// The backend of that name, if its section is there.
    pub fn named(&self, name: &str) -> Result<Backend> {
        match name {
            "fs" => self
                .fs
                .clone()
                .map(Backend::Fs)
                .ok_or_else(|| BlobError::Config("the fs backend needs [blobs.fs] path".into())),
            "s3" => self.s3.clone().map(Backend::S3).ok_or_else(|| {
                BlobError::Config("the s3 backend needs a [blobs.s3] section with a bucket".into())
            }),
            other => Err(BlobError::Config(format!(
                "unknown blob backend {other:?}; the backends are {}",
                BACKENDS.join(" and ")
            ))),
        }
    }

    /// The section as TOML, for a configuration file. The secret itself is
    /// never written: only the name of its file.
    pub fn render(&self) -> String {
        let mut out = format!("[blobs]\nbackend = {}\n", quote(self.backend.name()));
        if let Some(fs) = &self.fs {
            out.push_str(&format!(
                "\n[blobs.fs]\npath = {}\n",
                quote(&fs.path.to_string_lossy())
            ));
        }
        if let Some(s3) = &self.s3 {
            out.push_str(&format!("\n[blobs.s3]\nbucket = {}\n", quote(&s3.bucket)));
            let optional = [
                ("region", s3.region.clone()),
                ("endpoint", s3.endpoint.clone()),
                ("prefix", s3.prefix.clone()),
                ("access_key_id", s3.access_key_id.clone()),
                (
                    "secret_access_key_file",
                    s3.secret_access_key_file
                        .as_ref()
                        .map(|path| path.to_string_lossy().into_owned()),
                ),
            ];
            for (key, value) in optional {
                if let Some(value) = value {
                    out.push_str(&format!("{key} = {}\n", quote(&value)));
                }
            }
            if let Some(path_style) = s3.force_path_style {
                out.push_str(&format!("force_path_style = {path_style}\n"));
            }
        }
        out
    }
}

/// A TOML basic string.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Backend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Fs(_) => "fs",
            Self::S3(_) => "s3",
        }
    }

    /// Where blobs go, for messages to the operator. Never a credential.
    pub fn location(&self) -> String {
        match self {
            Self::Fs(fs) => fs.path.display().to_string(),
            Self::S3(s3) => {
                let mut location = format!("s3://{}", s3.bucket);
                if let Some(prefix) = &s3.prefix {
                    location.push('/');
                    location.push_str(prefix);
                }
                match &s3.endpoint {
                    Some(endpoint) => format!("{location} at {endpoint}"),
                    None => format!(
                        "{location} in AWS {}",
                        s3.region.as_deref().unwrap_or(crate::s3::DEFAULT_REGION)
                    ),
                }
            }
        }
    }

    /// Whether two backends store into the same place, so copying from one
    /// to the other would be a no-op.
    pub fn same_place(&self, other: &Backend) -> bool {
        match (self, other) {
            (Self::Fs(a), Self::Fs(b)) => {
                let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
                canonical(&a.path) == canonical(&b.path)
            }
            (Self::S3(a), Self::S3(b)) => {
                a.bucket == b.bucket && a.endpoint == b.endpoint && a.prefix == b.prefix
            }
            _ => false,
        }
    }
}

/// `[blobs.s3]` as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3Section {
    bucket: String,
    region: Option<String>,
    endpoint: Option<String>,
    prefix: Option<String>,
    force_path_style: Option<bool>,
    access_key_id: Option<String>,
    secret_access_key_file: Option<PathBuf>,
    /// Refused with an explanation instead of "unknown field".
    secret_access_key: Option<toml_value::Ignored>,
}

/// A value of any type, kept only to say it should not be there.
mod toml_value {
    use serde::Deserialize;

    pub struct Ignored;

    impl<'de> Deserialize<'de> for Ignored {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            serde::de::IgnoredAny::deserialize(d).map(|_| Ignored)
        }
    }
}

impl TryFrom<S3Section> for S3Config {
    type Error = String;

    fn try_from(section: S3Section) -> std::result::Result<Self, String> {
        if section.secret_access_key.is_some() {
            return Err(format!(
                "[blobs.s3] secret_access_key does not belong in the configuration file: put \
                 the secret in a file of its own (mode 0600) and name it in \
                 secret_access_key_file, or set {SECRET_ACCESS_KEY_VAR}"
            ));
        }
        let config = S3Config {
            bucket: section.bucket,
            region: section.region,
            endpoint: section.endpoint,
            prefix: section.prefix,
            force_path_style: section.force_path_style,
            access_key_id: section.access_key_id,
            secret_access_key_file: section.secret_access_key_file,
            secret_access_key: None,
        };
        config.validated().map_err(|error| error.to_string())
    }
}

impl S3Config {
    /// The settings with their mistakes refused and the prefix and
    /// endpoint normalized. The wizard runs its input through this too.
    pub fn validated(mut self) -> Result<Self> {
        let invalid = |what: String| Err(BlobError::Config(format!("[blobs.s3] {what}")));
        self.bucket = self.bucket.trim().to_owned();
        let bucket_ok = (1..=255).contains(&self.bucket.len())
            && self
                .bucket
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
        if !bucket_ok {
            return invalid(format!(
                "bucket {:?} is not a bucket name (letters, digits, '-', '.' and '_')",
                self.bucket
            ));
        }
        self.region = self
            .region
            .map(|region| region.trim().to_owned())
            .filter(|region| !region.is_empty());
        if let Some(region) = &self.region
            && !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return invalid(format!("region {region:?} is not a region name"));
        }
        self.endpoint = self
            .endpoint
            .map(|endpoint| endpoint.trim().trim_end_matches('/').to_owned())
            .filter(|endpoint| !endpoint.is_empty());
        if let Some(endpoint) = &self.endpoint {
            let rest = endpoint
                .strip_prefix("https://")
                .or_else(|| endpoint.strip_prefix("http://"));
            match rest {
                None => return invalid(format!("endpoint {endpoint:?} must start with https://")),
                Some(rest) if rest.contains('@') => {
                    return invalid(
                        "endpoint must not carry credentials; use access_key_id and \
                         secret_access_key_file"
                            .into(),
                    );
                }
                Some(rest)
                    if rest.is_empty()
                        || rest.contains(['?', '#', ' '])
                        || rest.split('/').next().is_none_or(str::is_empty) =>
                {
                    return invalid(format!("endpoint {endpoint:?} is not a URL"));
                }
                Some(_) => {}
            }
        }
        self.prefix = match self.prefix.as_deref().map(|p| p.trim().trim_matches('/')) {
            None | Some("") => None,
            Some(prefix) => {
                let ok = prefix.split('/').all(|segment| {
                    !segment.is_empty()
                        && segment != "."
                        && segment != ".."
                        && segment
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
                });
                if !ok {
                    return invalid(format!(
                        "prefix {prefix:?} may only hold letters, digits, '-', '.', '_' and '/'"
                    ));
                }
                Some(prefix.to_owned())
            }
        };
        self.access_key_id = self
            .access_key_id
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty());
        Ok(self)
    }

    /// Path-style addressing, with its default.
    pub fn path_style(&self) -> bool {
        self.force_path_style.unwrap_or(self.endpoint.is_some())
    }

    /// How to authenticate, from `env` (the process environment in the
    /// server) and the configured files. Each value comes from its
    /// variable, else from the configuration; the AWS variables count only
    /// when RustPost's say nothing and neither does the file.
    pub fn credentials(&self, env: &dyn Fn(&str) -> Option<String>) -> Result<S3Credentials> {
        let set = |name: &str| env(name).filter(|value| !value.trim().is_empty());
        let access_key_id = set(ACCESS_KEY_ID_VAR)
            .map(|id| id.trim().to_owned())
            .or_else(|| self.access_key_id.clone());
        let secret = match set(SECRET_ACCESS_KEY_VAR) {
            Some(secret) => Some(Secret::new(secret.trim())),
            None => match (&self.secret_access_key, &self.secret_access_key_file) {
                (Some(secret), _) => Some(secret.clone()),
                (None, Some(path)) => Some(read_secret(path)?),
                (None, None) => None,
            },
        };
        match (access_key_id, secret) {
            (Some(access_key_id), Some(secret_access_key)) => Ok(S3Credentials::Static {
                access_key_id,
                secret_access_key,
                session_token: None,
            }),
            (Some(_), None) => Err(BlobError::Config(format!(
                "[blobs.s3] has an access key id but no secret: set secret_access_key_file or \
                 {SECRET_ACCESS_KEY_VAR}"
            ))),
            (None, Some(_)) => Err(BlobError::Config(format!(
                "[blobs.s3] has a secret but no access key id: set access_key_id or \
                 {ACCESS_KEY_ID_VAR}"
            ))),
            (None, None) => match (set("AWS_ACCESS_KEY_ID"), set("AWS_SECRET_ACCESS_KEY")) {
                (Some(access_key_id), Some(secret)) => Ok(S3Credentials::Static {
                    access_key_id,
                    secret_access_key: Secret::new(secret),
                    session_token: set("AWS_SESSION_TOKEN").map(Secret::new),
                }),
                _ => Ok(S3Credentials::Instance),
            },
        }
    }
}

fn read_secret(path: &Path) -> Result<Secret> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        BlobError::Config(format!(
            "[blobs.s3] secret_access_key_file {}: {error}",
            path.display()
        ))
    })?;
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            tracing::warn!(
                file = %path.display(),
                "the S3 secret file can be read by other users; chmod 600 it"
            );
        }
    }
    let secret = text.trim();
    if secret.is_empty() {
        return Err(BlobError::Config(format!(
            "[blobs.s3] secret_access_key_file {} is empty",
            path.display()
        )));
    }
    Ok(Secret::new(secret))
}

/// The process environment, as [`S3Config::credentials`] reads it.
pub(crate) fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> std::result::Result<BlobsConfig, String> {
        #[derive(Deserialize)]
        struct File {
            blobs: BlobsConfig,
        }
        toml::from_str::<File>(text)
            .map(|file| file.blobs)
            .map_err(|error| error.to_string())
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn the_old_path_still_means_the_filesystem() {
        let config = parse("[blobs]\npath = \"/var/lib/rustpost/blobs\"\n").unwrap();
        assert_eq!(config.backend_name(), "fs");
        assert_eq!(
            config.selected().unwrap(),
            Backend::Fs(FsConfig {
                path: "/var/lib/rustpost/blobs".into()
            })
        );
        let new = parse("[blobs]\n[blobs.fs]\npath = \"/var/lib/rustpost/blobs\"\n").unwrap();
        assert_eq!(new.selected().unwrap(), config.selected().unwrap());
    }

    #[test]
    fn s3_sections_parse_and_normalize() {
        let config = parse(
            "[blobs]\nbackend = \"s3\"\npath = \"/old\"\n[blobs.s3]\nbucket = \" mail \"\n\
             endpoint = \"https://s3.example.net/\"\nprefix = \"/node-a/\"\n\
             access_key_id = \"AK\"\nsecret_access_key_file = \"/etc/rustpost/s3-secret\"\n",
        )
        .unwrap();
        let Backend::S3(s3) = config.selected().unwrap() else {
            panic!("not s3");
        };
        assert_eq!(s3.bucket, "mail");
        assert_eq!(s3.endpoint.as_deref(), Some("https://s3.example.net"));
        assert_eq!(s3.prefix.as_deref(), Some("node-a"));
        assert!(s3.path_style(), "on by default with an endpoint");
        // The filesystem section stays known, for `blobs migrate --to fs`.
        assert!(matches!(config.named("fs").unwrap(), Backend::Fs(_)));
        assert_eq!(
            Backend::S3(s3.clone()).location(),
            "s3://mail/node-a at https://s3.example.net"
        );

        let aws = parse("[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"m\"\n").unwrap();
        let Backend::S3(aws) = aws.selected().unwrap() else {
            panic!("not s3");
        };
        assert!(!aws.path_style(), "virtual-hosted for AWS");
        assert_eq!(Backend::S3(aws).location(), "s3://m in AWS us-east-1");
    }

    #[test]
    fn mistakes_are_explained() {
        for (text, says) in [
            ("[blobs]\n", "needs [blobs.fs] path"),
            ("[blobs]\nbackend = \"s3\"\npath = \"/x\"\n", "[blobs.s3]"),
            ("[blobs]\nbackend = \"gcs\"\n", "the backends are fs and s3"),
            (
                "[blobs]\npath = \"/a\"\n[blobs.fs]\npath = \"/b\"\n",
                "say the same thing",
            ),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nsecret_access_key = \"x\"\n",
                "does not belong in the configuration file",
            ),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nendpoint = \"s3.example\"\n",
                "must start with https://",
            ),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nendpoint = \"https://k:s@h\"\n",
                "must not carry credentials",
            ),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nprefix = \"a/../b\"\n",
                "prefix",
            ),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"a b\"\n",
                "not a bucket name",
            ),
            ("[blobs]\npath = \"/x\"\ntypo = 1\n", "unknown field"),
            (
                "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"b\"\nregion = \"eu west\"\n",
                "not a region name",
            ),
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains(says), "{text}: {error}");
        }
    }

    #[test]
    fn render_round_trips() {
        let config = parse(
            "[blobs]\nbackend = \"s3\"\n[blobs.fs]\npath = \"/var/lib/rust\\\"post\"\n\
             [blobs.s3]\nbucket = \"mail\"\nregion = \"auto\"\nendpoint = \"https://r2.example\"\n\
             prefix = \"p\"\nforce_path_style = false\naccess_key_id = \"AK\"\n\
             secret_access_key_file = \"/etc/rustpost/s3-secret\"\n",
        )
        .unwrap();
        let rendered = config.render();
        assert_eq!(parse(&rendered).unwrap(), config, "{rendered}");
        let fs = BlobsConfig::new(Backend::Fs(FsConfig {
            path: "/data".into(),
        }));
        assert_eq!(parse(&fs.render()).unwrap(), fs);
    }

    #[test]
    fn secrets_never_print() {
        let mut s3 = S3Config {
            bucket: "b".into(),
            region: None,
            endpoint: None,
            prefix: None,
            force_path_style: None,
            access_key_id: Some("AK".into()),
            secret_access_key_file: None,
            secret_access_key: Some(Secret::new("hunter2-very-secret")),
        };
        let credentials = s3.credentials(&no_env).unwrap();
        for text in [
            format!("{s3:?}"),
            format!("{credentials:?}"),
            format!("{:?}", BlobsConfig::new(Backend::S3(s3.clone()))),
            BlobsConfig::new(Backend::S3(s3.clone())).render(),
        ] {
            assert!(!text.contains("hunter2"), "{text}");
        }
        s3.secret_access_key = None;
        assert!(s3.credentials(&no_env).is_err());
    }

    #[test]
    fn credentials_come_from_env_then_file_then_aws() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        std::fs::write(&file, "from-file\n").unwrap();
        let s3 = S3Config {
            bucket: "b".into(),
            region: None,
            endpoint: None,
            prefix: None,
            force_path_style: None,
            access_key_id: Some("AK-file".into()),
            secret_access_key_file: Some(file.clone()),
            secret_access_key: None,
        };
        let key = |c: S3Credentials| match c {
            S3Credentials::Static {
                access_key_id,
                secret_access_key,
                ..
            } => (access_key_id, secret_access_key.expose().to_owned()),
            S3Credentials::Instance => ("instance".into(), String::new()),
        };
        assert_eq!(
            key(s3.credentials(&no_env).unwrap()),
            ("AK-file".into(), "from-file".into())
        );
        let env = |name: &str| match name {
            ACCESS_KEY_ID_VAR => Some("AK-env".to_owned()),
            SECRET_ACCESS_KEY_VAR => Some("from-env".to_owned()),
            _ => None,
        };
        assert_eq!(
            key(s3.credentials(&env).unwrap()),
            ("AK-env".into(), "from-env".into())
        );
        let bare = S3Config {
            access_key_id: None,
            secret_access_key_file: None,
            ..s3.clone()
        };
        let aws = |name: &str| match name {
            "AWS_ACCESS_KEY_ID" => Some("AK-aws".to_owned()),
            "AWS_SECRET_ACCESS_KEY" => Some("from-aws".to_owned()),
            _ => None,
        };
        assert_eq!(
            key(bare.credentials(&aws).unwrap()),
            ("AK-aws".into(), "from-aws".into())
        );
        assert_eq!(bare.credentials(&no_env).unwrap(), S3Credentials::Instance);

        let missing = S3Config {
            secret_access_key_file: Some(dir.path().join("nope")),
            ..s3.clone()
        };
        let error = missing.credentials(&no_env).unwrap_err().to_string();
        assert!(error.contains("secret_access_key_file"), "{error}");
        std::fs::write(&file, "\n").unwrap();
        assert!(s3.credentials(&no_env).is_err(), "empty file");
        let half = S3Config {
            secret_access_key_file: None,
            ..s3
        };
        let error = half.credentials(&no_env).unwrap_err().to_string();
        assert!(error.contains("no secret"), "{error}");
    }
}
