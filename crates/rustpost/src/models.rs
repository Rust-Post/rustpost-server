//! `rustpost models fetch`: downloads a model's files from Hugging Face
//! for the content filter's local models (docs/classify.md 2). Run by the
//! operator, never by the server: the server only reads what is on disk.
//!
//! Every file is checked against the SHA-256 that Hugging Face lists for
//! it (large files) and against the repository's own `SHA256SUMS` when it
//! names the file; the sums are printed. The files come from the commit
//! the revision resolves to, written to `REVISION`, so a later push to the
//! repository cannot change a download halfway.

use anyhow::{Context, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

const HUB: &str = "https://huggingface.co";
/// The largest file fetched.
const MAX_FILE: u64 = 4 << 30;
/// Small files the model needs or that carry its terms.
const FILES: &[&str] = &[
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "LICENSE",
    "NOTICE",
    "README.md",
];

#[derive(Deserialize)]
struct Info {
    sha: String,
    siblings: Vec<Sibling>,
}

#[derive(Deserialize)]
struct Sibling {
    rfilename: String,
    size: Option<u64>,
    lfs: Option<Lfs>,
}

#[derive(Deserialize)]
struct Lfs {
    sha256: String,
}

fn valid_part(part: &str) -> bool {
    (1..=96).contains(&part.len())
        && !part.starts_with('.')
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `owner/name`.
pub fn valid_id(id: &str) -> bool {
    id.split_once('/')
        .is_some_and(|(owner, name)| valid_part(owner) && valid_part(name))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `SHA256SUMS` as `file → sum`.
fn parse_sums(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (sum, file) = line.split_once(char::is_whitespace)?;
            let file = file.trim().trim_start_matches('*');
            (sum.len() == 64).then(|| (file.to_owned(), sum.to_ascii_lowercase()))
        })
        .collect()
}

/// Downloads `id` at `revision` into `<root>/<name>`.
pub async fn fetch(id: &str, root: &Path, revision: &str, full: bool) -> anyhow::Result<()> {
    if !valid_id(id) {
        bail!("{id:?} is not a model id (owner/name)");
    }
    if !valid_part(revision) {
        bail!("{revision:?} is not a revision");
    }
    let name = id.split_once('/').map(|(_, n)| n).unwrap_or(id);
    let dir = root.join(name);
    let client = reqwest::Client::builder()
        .user_agent(concat!("rustpost/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let info: Info = client
        .get(format!(
            "{HUB}/api/models/{id}/revision/{revision}?blobs=true"
        ))
        .send()
        .await?
        .error_for_status()
        .with_context(|| format!("{id} at {revision}"))?
        .json()
        .await?;
    if info.sha.len() != 40 || !info.sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("Hugging Face answered an unexpected commit {:?}", info.sha);
    }
    let listed: HashMap<&str, &Sibling> = info
        .siblings
        .iter()
        .map(|s| (s.rfilename.as_str(), s))
        .collect();
    let onnx = if full {
        "onnx/model.onnx"
    } else {
        "onnx/model_quantized.onnx"
    };
    if !listed.contains_key(onnx) {
        bail!("{id} has no {onnx}");
    }
    std::fs::create_dir_all(dir.join("onnx"))
        .with_context(|| format!("cannot create {}", dir.display()))?;
    println!("{id} at commit {} into {}", info.sha, dir.display());

    let sums = match listed.get("SHA256SUMS") {
        Some(sibling) => {
            let path = download(&client, id, &info.sha, sibling, &dir).await?;
            parse_sums(&std::fs::read_to_string(&path)?)
        }
        None => HashMap::new(),
    };
    for file in FILES.iter().copied().chain([onnx]) {
        let Some(sibling) = listed.get(file) else {
            if file == "config.json" || file == "tokenizer.json" {
                bail!("{id} has no {file}");
            }
            continue;
        };
        let path = download(&client, id, &info.sha, sibling, &dir).await?;
        let sum = sha256_file(&path)?;
        if let Some(want) = sums.get(file)
            && *want != sum
        {
            let _ = std::fs::remove_file(&path);
            bail!("{file}: SHA-256 {sum} differs from SHA256SUMS ({want})");
        }
    }
    std::fs::write(dir.join("REVISION"), format!("{id} {}\n", info.sha))?;
    println!("done; set classify.modelDir to {}", root.display());
    Ok(())
}

fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hex(&hasher.finalize()))
}

/// Downloads one file to a temporary name, checks its size and the
/// SHA-256 Hugging Face lists, then renames it. Prints the sum.
async fn download(
    client: &reqwest::Client,
    id: &str,
    commit: &str,
    sibling: &Sibling,
    dir: &Path,
) -> anyhow::Result<PathBuf> {
    let file = &sibling.rfilename;
    if file.split('/').any(|part| !valid_part(part)) {
        bail!("refusing the file name {file:?}");
    }
    let size = sibling.size.unwrap_or(0);
    if size > MAX_FILE {
        bail!("{file} is larger than {MAX_FILE} bytes");
    }
    let target = dir.join(file);
    let partial = PathBuf::from(format!("{}.part", target.display()));
    let mut response = client
        .get(format!("{HUB}/{id}/resolve/{commit}/{file}"))
        .send()
        .await?
        .error_for_status()
        .with_context(|| file.clone())?;
    let mut out = std::fs::File::create(&partial)
        .with_context(|| format!("cannot write {}", partial.display()))?;
    let mut hasher = Sha256::new();
    let mut written: u64 = 0;
    while let Some(chunk) = response.chunk().await? {
        written += chunk.len() as u64;
        if written > MAX_FILE || (size > 0 && written > size) {
            drop(out);
            let _ = std::fs::remove_file(&partial);
            bail!("{file} is larger than announced");
        }
        hasher.update(&chunk);
        out.write_all(&chunk)?;
    }
    out.sync_all()?;
    drop(out);
    let sum = hex(&hasher.finalize());
    if size > 0 && written != size {
        let _ = std::fs::remove_file(&partial);
        bail!("{file}: {written} bytes, {size} announced");
    }
    if let Some(lfs) = &sibling.lfs
        && !lfs.sha256.eq_ignore_ascii_case(&sum)
    {
        let _ = std::fs::remove_file(&partial);
        bail!(
            "{file}: SHA-256 {sum} differs from the one Hugging Face lists ({})",
            lfs.sha256
        );
    }
    std::fs::rename(&partial, &target)?;
    println!("{sum}  {file}  {written} bytes");
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_sums_are_checked() {
        assert!(valid_id("Horizon-Labs/multilingual-zeroshot-small"));
        for bad in ["x", "a/b/c", "../x", "a/..", "a/.b", "a b/c", "/x", "a/"] {
            assert!(!valid_id(bad), "{bad}");
        }
        let sums = parse_sums(
            "3e5f7eebf8ddee141f092672ca5865b7741e64df974fbc68223c91da6cd74222  config.json\n\
             junk\n\
             0AC394942A086FB1C02BEB0FDE0357BF7F3BD739CA07AF7FA6C9FA11C9C05512 *onnx/model_quantized.onnx\n",
        );
        assert_eq!(sums.len(), 2);
        assert!(sums["onnx/model_quantized.onnx"].starts_with("0ac3"));
    }
}
