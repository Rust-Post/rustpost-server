//! DKIM keys: one RSA-2048 and one Ed25519 key per local domain, created on
//! first use and kept in the database so every node signs with the same
//! key. The private key is stored as base64 PKCS #8; encryption at rest
//! comes with the rest of the secrets (scaling contract, item 4).

use crate::{Mail, MailError, Result, unix_now};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rm_mailauth::{Algorithm, DkimKey};
use rm_store::DkimKeyRecord;
use time::OffsetDateTime;

/// A domain's signing key with its selector.
pub(crate) struct DomainKey {
    pub selector: String,
    pub key: DkimKey,
}

const ALGORITHMS: [Algorithm; 2] = [Algorithm::Rsa, Algorithm::Ed25519];

/// `rsa-20261127`: the algorithm and creation date, so a rotated key gets a
/// new selector and both can be published while mail signed with the old
/// one is still in flight.
fn selector(algorithm: Algorithm, now: i64) -> String {
    let date = OffsetDateTime::from_unix_timestamp(now)
        .map(|t| format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day()))
        .unwrap_or_else(|_| "0".into());
    let prefix = match algorithm {
        Algorithm::Rsa => "rsa",
        Algorithm::Ed25519 => "ed",
    };
    format!("{prefix}-{date}")
}

fn decode(record: &DkimKeyRecord) -> Result<DomainKey> {
    let algorithm = Algorithm::parse(&record.algorithm).map_err(|_| MailError::CorruptMeta)?;
    let der = STANDARD
        .decode(&record.private_key)
        .map_err(|_| MailError::CorruptMeta)?;
    let key = DkimKey::from_pkcs8(algorithm, der).map_err(|_| MailError::CorruptMeta)?;
    Ok(DomainKey {
        selector: record.selector.clone(),
        key,
    })
}

impl Mail {
    /// The domain's keys, RSA first, creating any that are missing. `None`
    /// if the domain is not one of ours.
    pub(crate) async fn dkim_keys(&self, domain: &str) -> Result<Option<Vec<DomainKey>>> {
        let domain = rm_core::normalize_address(domain);
        if !self.store.domain_exists(&domain).await? {
            return Ok(None);
        }
        let mut stored = self.store.dkim_keys(&domain).await?;
        let missing: Vec<_> = ALGORITHMS
            .into_iter()
            .filter(|a| !stored.iter().any(|r| r.algorithm == a.as_str()))
            .collect();
        if !missing.is_empty() {
            for algorithm in missing {
                // RSA generation is slow enough to stall the executor.
                let key = tokio::task::spawn_blocking(move || DkimKey::generate(algorithm))
                    .await
                    .map_err(|e| MailError::Random(e.to_string()))?
                    .map_err(|e| MailError::Random(e.to_string()))?;
                let now = unix_now();
                let record = DkimKeyRecord {
                    domain: domain.clone(),
                    algorithm: algorithm.as_str().into(),
                    selector: selector(algorithm, now),
                    private_key: STANDARD.encode(key.pkcs8()),
                    created_at: now,
                };
                self.store.add_dkim_key(record).await?;
                tracing::info!(%domain, algorithm = algorithm.as_str(), "created DKIM key");
            }
            // Another node may have won the race; use whatever was stored.
            stored = self.store.dkim_keys(&domain).await?;
        }
        let mut keys = stored.iter().map(decode).collect::<Result<Vec<_>>>()?;
        keys.sort_by_key(|k| k.key.algorithm() != Algorithm::Rsa);
        Ok(Some(keys))
    }

    /// The DKIM record to publish for `domain`, as `(selector, TXT value)`,
    /// for the RSA key every verifier understands. The record goes at
    /// `<selector>._domainkey.<domain>`. Creates the key if needed; `None`
    /// if the domain is not local.
    pub async fn dkim_dns_record(&self, domain: &str) -> Result<Option<(String, String)>> {
        Ok(self.dkim_dns_records(domain).await?.into_iter().next())
    }

    /// Every DKIM record for `domain`, RSA first. The Ed25519 one only
    /// matters once Ed25519 signing is turned on.
    pub async fn dkim_dns_records(&self, domain: &str) -> Result<Vec<(String, String)>> {
        let Some(keys) = self.dkim_keys(domain).await? else {
            return Ok(Vec::new());
        };
        keys.iter()
            .map(|k| {
                let txt = k.key.dns_record().map_err(|_| MailError::CorruptMeta)?;
                Ok((k.selector.clone(), txt))
            })
            .collect()
    }

    /// Returns `raw` with DKIM signatures for `domain` in front: RSA, plus
    /// Ed25519 when enabled. Unchanged if the domain is not local.
    pub(crate) async fn dkim_sign(&self, domain: &str, raw: Vec<u8>) -> Result<Vec<u8>> {
        let Some(keys) = self.dkim_keys(domain).await? else {
            return Ok(raw);
        };
        let ed25519 = self.policy.dkim_ed25519;
        let domain = rm_core::normalize_address(domain);
        tokio::task::spawn_blocking(move || {
            let mut headers = String::new();
            for k in keys
                .iter()
                .filter(|k| ed25519 || k.key.algorithm() == Algorithm::Rsa)
            {
                let header = k
                    .key
                    .sign(&domain, &k.selector, &raw)
                    .map_err(|e| MailError::Submission(format!("DKIM signing failed: {e}")))?;
                headers.push_str(&header);
            }
            let mut signed = headers.into_bytes();
            signed.extend_from_slice(&raw);
            Ok(signed)
        })
        .await
        .map_err(|e| MailError::Random(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_names_algorithm_and_date() {
        assert_eq!(selector(Algorithm::Rsa, 1_795_737_600), "rsa-20261127");
        assert_eq!(selector(Algorithm::Ed25519, 0), "ed-19700101");
    }
}
