//! Labeled message sets and classification measures, for the evaluation
//! tool (`rustpost-spam-eval`) and tests (docs/spam-engine.md 14).
//!
//! A set is read from files: one message per `.eml` file, mailbox files
//! in mbox format (split on `From ` lines, `>From ` unescaped), and
//! directories (Maildir included) walked recursively.

use std::path::{Path, PathBuf};

/// The largest single message read; bigger files are skipped and counted.
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Loaded {
    pub messages: Vec<Vec<u8>>,
    /// Files that could not be read or were too large.
    pub skipped: Vec<(PathBuf, String)>,
}

/// Every message under `path`.
pub fn load(path: &Path, loaded: &mut Loaded) {
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(error) => {
            loaded.skipped.push((path.to_owned(), error.to_string()));
            return;
        }
    };
    if metadata.is_dir() {
        let mut entries: Vec<PathBuf> = match std::fs::read_dir(path) {
            Ok(entries) => entries.filter_map(|e| e.ok().map(|e| e.path())).collect(),
            Err(error) => {
                loaded.skipped.push((path.to_owned(), error.to_string()));
                return;
            }
        };
        // Sorted, so a run is reproducible.
        entries.sort();
        for entry in entries {
            let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "tmp" {
                continue;
            }
            load(&entry, loaded);
        }
        return;
    }
    if metadata.len() as usize > MAX_MESSAGE * 64 {
        loaded
            .skipped
            .push((path.to_owned(), "file too large".into()));
        return;
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            loaded.skipped.push((path.to_owned(), error.to_string()));
            return;
        }
    };
    if bytes.starts_with(b"From ") {
        for message in split_mbox(&bytes) {
            push(loaded, path, message);
        }
    } else {
        push(loaded, path, bytes);
    }
}

fn push(loaded: &mut Loaded, path: &Path, message: Vec<u8>) {
    if message.len() > MAX_MESSAGE {
        loaded
            .skipped
            .push((path.to_owned(), "message too large".into()));
    } else if !message.is_empty() {
        loaded.messages.push(crlf(&message));
    }
}

/// The messages of an mbox file: each starts after a `From ` line;
/// `>From ` at a line start loses one `>` (mboxrd).
pub fn split_mbox(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut messages = Vec::new();
    let mut current: Option<Vec<u8>> = None;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"From ") {
            if let Some(done) = current.take() {
                messages.push(done);
            }
            current = Some(Vec::new());
            continue;
        }
        let Some(message) = current.as_mut() else {
            continue;
        };
        let unquoted = line
            .iter()
            .position(|&b| b != b'>')
            .filter(|&n| n > 0 && line[n..].starts_with(b"From "))
            .map_or(line, |_| &line[1..]);
        message.extend_from_slice(unquoted);
    }
    if let Some(done) = current {
        messages.push(done);
    }
    messages
}

/// Line ends as CRLF, as mail arrives over SMTP.
pub fn crlf(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + message.len() / 40);
    let mut previous = 0u8;
    for &b in message {
        if b == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        previous = b;
    }
    out
}

/// Counts of a binary classification, spam being the positive class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Confusion {
    pub true_positive: u64,
    pub false_positive: u64,
    pub true_negative: u64,
    pub false_negative: u64,
}

impl Confusion {
    pub fn add(&mut self, spam: bool, predicted_spam: bool) {
        match (spam, predicted_spam) {
            (true, true) => self.true_positive += 1,
            (false, true) => self.false_positive += 1,
            (false, false) => self.true_negative += 1,
            (true, false) => self.false_negative += 1,
        }
    }

    fn ratio(a: u64, b: u64) -> Option<f64> {
        (b > 0).then(|| a as f64 / b as f64)
    }

    pub fn precision(&self) -> Option<f64> {
        Self::ratio(self.true_positive, self.true_positive + self.false_positive)
    }

    pub fn recall(&self) -> Option<f64> {
        Self::ratio(self.true_positive, self.true_positive + self.false_negative)
    }

    pub fn f1(&self) -> Option<f64> {
        let (p, r) = (self.precision()?, self.recall()?);
        (p + r > 0.0).then(|| 2.0 * p * r / (p + r))
    }

    pub fn false_positive_rate(&self) -> Option<f64> {
        Self::ratio(
            self.false_positive,
            self.false_positive + self.true_negative,
        )
    }

    pub fn false_negative_rate(&self) -> Option<f64> {
        Self::ratio(
            self.false_negative,
            self.false_negative + self.true_positive,
        )
    }

    pub fn accuracy(&self) -> Option<f64> {
        let total =
            self.true_positive + self.false_positive + self.true_negative + self.false_negative;
        Self::ratio(self.true_positive + self.true_negative, total)
    }
}

/// The `q` quantile (0..1) of `values` by the nearest-rank method; `None`
/// when empty. Sorts in place.
pub fn quantile(values: &mut [f64], q: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let rank = (q.clamp(0.0, 1.0) * values.len() as f64).ceil() as usize;
    Some(values[rank.saturating_sub(1).min(values.len() - 1)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbox_files_split_and_unquote() {
        let mbox = b"From a@b Mon Jan  1 00:00:00 2024\nSubject: one\n\n>From here\n>>From there\nbody\nFrom c@d Tue Jan  2 00:00:00 2024\nSubject: two\n\nx\n";
        let messages = split_mbox(mbox);
        assert_eq!(messages.len(), 2);
        assert_eq!(
            messages[0],
            b"Subject: one\n\nFrom here\n>From there\nbody\n"
        );
        assert_eq!(crlf(&messages[1]), b"Subject: two\r\n\r\nx\r\n");
    }

    #[test]
    fn measures_follow_their_definitions() {
        let mut c = Confusion::default();
        for (spam, predicted, n) in [
            (true, true, 8),
            (true, false, 2),
            (false, true, 1),
            (false, false, 89),
        ] {
            for _ in 0..n {
                c.add(spam, predicted);
            }
        }
        assert_eq!(c.precision(), Some(8.0 / 9.0));
        assert_eq!(c.recall(), Some(0.8));
        assert!((c.f1().unwrap() - 2.0 * (8.0 / 9.0) * 0.8 / (8.0 / 9.0 + 0.8)).abs() < 1e-12);
        assert_eq!(c.false_positive_rate(), Some(1.0 / 90.0));
        assert_eq!(c.false_negative_rate(), Some(0.2));
        assert_eq!(c.accuracy(), Some(0.97));
        assert_eq!(Confusion::default().precision(), None);
    }

    #[test]
    fn quantiles_use_nearest_rank() {
        let mut values: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(quantile(&mut values, 0.5), Some(50.0));
        assert_eq!(quantile(&mut values, 0.95), Some(95.0));
        assert_eq!(quantile(&mut values, 0.99), Some(99.0));
        assert_eq!(quantile(&mut [], 0.5), None);
    }

    #[test]
    fn directories_load_sorted_and_skip_hidden_files() {
        let dir = tempfile_dir();
        std::fs::write(dir.join("b.eml"), "Subject: b\n\nx\n").unwrap();
        std::fs::write(dir.join("a.eml"), "Subject: a\n\nx\n").unwrap();
        std::fs::write(dir.join(".hidden"), "Subject: h\n\nx\n").unwrap();
        let mut loaded = Loaded::default();
        load(&dir, &mut loaded);
        assert_eq!(loaded.messages.len(), 2);
        assert!(loaded.messages[0].starts_with(b"Subject: a\r\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rp-spam-dataset-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
