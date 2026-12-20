//! A scripted Rspamd for tests (feature `test-support`): a small HTTP/1.1
//! server on 127.0.0.1 that records every request and answers each path
//! as told. Not for production.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How to answer one request.
#[derive(Clone, Debug)]
pub enum Answer {
    /// HTTP status and JSON body.
    Json(u16, String),
    /// HTTP 200 with a plain text body (`/ping`).
    Text(String),
    /// Waits, then answers.
    Slow(Duration, Box<Answer>),
    /// Waits until every request holding the same barrier has arrived,
    /// then answers: requests sent one after another never all arrive, so
    /// the client's time limit runs out instead. Proves requests are sent
    /// at once without measuring time.
    Together(Arc<tokio::sync::Barrier>, Box<Answer>),
    /// HTTP 200 whose body is not JSON.
    Malformed,
    /// HTTP 200 with a body of this many bytes; with `declared`, its
    /// `Content-Length` says so up front, else it streams until closed.
    Huge { bytes: usize, declared: bool },
    /// Closes the connection without answering.
    Close,
    /// HTTP 307 to this URL.
    Redirect(String),
}

impl Answer {
    pub fn ok(json: serde_json::Value) -> Self {
        Answer::Json(200, json.to_string())
    }
}

/// One request as received.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    /// Names in lower case, in the order sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Default)]
struct Script {
    /// The answer of a path from now on.
    standing: BTreeMap<String, Answer>,
    /// Answers for the next requests of a path, before the standing one.
    queued: BTreeMap<String, VecDeque<Answer>>,
    requests: Vec<Recorded>,
}

pub struct FakeRspamd {
    addr: std::net::SocketAddr,
    script: Arc<Mutex<Script>>,
    task: tokio::task::JoinHandle<()>,
}

/// A clean answer for a ham message.
pub fn ham_reply() -> serde_json::Value {
    serde_json::json!({
        "is_skipped": false,
        "score": -0.5,
        "required_score": 15.0,
        "action": "no action",
        "symbols": {
            "MIME_GOOD": {"name": "MIME_GOOD", "score": -0.1, "metric_score": -0.1,
                          "description": "Known content-type", "options": ["text/plain"]},
            "R_SPF_ALLOW": {"name": "R_SPF_ALLOW", "score": -0.2, "metric_score": -0.2},
            "DMARC_POLICY_ALLOW": {"name": "DMARC_POLICY_ALLOW", "score": -0.5},
            "ARC_NA": {"name": "ARC_NA", "score": 0.0}
        },
        "messages": {}
    })
}

/// An answer for a spam message with symbols of several kinds.
pub fn spam_reply() -> serde_json::Value {
    serde_json::json!({
        "is_skipped": false,
        "score": 12.5,
        "required_score": 15.0,
        "action": "add header",
        "thresholds": {"reject": 15.0, "add header": 6.0},
        "symbols": {
            "BAYES_SPAM": {"name": "BAYES_SPAM", "score": 5.1, "description": "Message probably spam"},
            "R_SPF_FAIL": {"name": "R_SPF_FAIL", "score": 1.0},
            "FUZZY_DENIED": {"name": "FUZZY_DENIED", "score": 4.0,
                             "description": "Denied fuzzy hash", "options": ["1:abc:0.99:txt"]},
            "PHISHING": {"name": "PHISHING", "score": 2.5, "options": ["bank.example->evil.example"]},
            "MIME_GOOD": {"name": "MIME_GOOD", "score": -0.1},
            "ZERO": {"name": "ZERO", "score": 0.0}
        },
        "messages": {"smtp_message": "Spam detected"},
        "message-id": "x@example.com",
        "time_real": 0.12
    })
}

impl FakeRspamd {
    /// Answers `/checkv2` with [`ham_reply`], `/ping` with `pong`,
    /// `/stat` with a version and the learning endpoints with success,
    /// until told otherwise.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the fake Rspamd");
        let addr = listener.local_addr().expect("local address");
        let mut script = Script::default();
        script
            .standing
            .insert("/checkv2".into(), Answer::ok(ham_reply()));
        script
            .standing
            .insert("/ping".into(), Answer::Text("pong\r\n".into()));
        script.standing.insert(
            "/stat".into(),
            Answer::ok(serde_json::json!({"version": "3.13.2", "scanned": 0})),
        );
        for path in ["/learnspam", "/learnham"] {
            script.standing.insert(
                path.into(),
                Answer::ok(serde_json::json!({"success": true})),
            );
        }
        let script = Arc::new(Mutex::new(script));
        let serving = script.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, serving.clone()));
            }
        });
        Self { addr, script, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Answers every later request to `path` with `answer`.
    pub fn set(&self, path: &str, answer: Answer) {
        let mut script = self.script.lock().unwrap();
        script.standing.insert(path.into(), answer);
    }

    /// Answers the next request to `path` with `answer`, before the
    /// standing answer.
    pub fn push(&self, path: &str, answer: Answer) {
        let mut script = self.script.lock().unwrap();
        script
            .queued
            .entry(path.into())
            .or_default()
            .push_back(answer);
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.script.lock().unwrap().requests.clone()
    }

    pub fn count(&self, path: &str) -> usize {
        self.requests().iter().filter(|r| r.path == path).count()
    }

    /// Stops listening: new connections are refused.
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for FakeRspamd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A URL nothing listens on.
pub async fn refused_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    drop(listener);
    format!("http://{addr}")
}

async fn serve(mut stream: TcpStream, script: Arc<Mutex<Script>>) {
    let mut buffer = Vec::new();
    loop {
        let Some((request, used)) = read_request(&mut stream, &mut buffer).await else {
            return;
        };
        buffer.drain(..used);
        let answer = {
            let mut script = script.lock().unwrap();
            let path = request.path.clone();
            script.requests.push(request);
            let queued = script.queued.get_mut(&path).and_then(VecDeque::pop_front);
            queued
                .or_else(|| script.standing.get(&path).cloned())
                .unwrap_or(Answer::Json(404, r#"{"error":"unknown command"}"#.into()))
        };
        if !respond(&mut stream, answer).await {
            return;
        }
    }
}

/// Whether the connection stays open.
async fn respond(stream: &mut TcpStream, answer: Answer) -> bool {
    let mut answer = answer;
    let answer = loop {
        match answer {
            Answer::Slow(delay, next) => {
                tokio::time::sleep(delay).await;
                answer = *next;
            }
            Answer::Together(barrier, next) => {
                barrier.wait().await;
                answer = *next;
            }
            other => break other,
        }
    };
    let (status, content_type, body) = match answer {
        Answer::Json(status, body) => (status, "application/json", body.into_bytes()),
        Answer::Text(text) => (200, "text/plain", text.into_bytes()),
        Answer::Malformed => (200, "application/json", b"{\"score\": 1.0, \"act".to_vec()),
        Answer::Huge { bytes, declared } => {
            let head = if declared {
                format!(
                    "HTTP/1.1 200 OK\r\nServer: rspamd/3.13.2\r\nContent-Type: application/json\r\nContent-Length: {bytes}\r\n\r\n"
                )
            } else {
                "HTTP/1.1 200 OK\r\nServer: rspamd/3.13.2\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".to_owned()
            };
            if stream.write_all(head.as_bytes()).await.is_err() {
                return false;
            }
            let chunk = vec![b' '; 64 * 1024];
            let mut left = bytes;
            while left > 0 {
                let n = left.min(chunk.len());
                if stream.write_all(&chunk[..n]).await.is_err() {
                    return false;
                }
                left -= n;
            }
            return false;
        }
        Answer::Close => return false,
        Answer::Redirect(location) => {
            let head = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
            );
            return stream.write_all(head.as_bytes()).await.is_ok();
        }
        Answer::Slow(..) | Answer::Together(..) => unreachable!(),
    };
    let head = format!(
        "HTTP/1.1 {status} {}\r\nServer: rspamd/3.13.2\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        reason(status),
        body.len()
    );
    stream.write_all(head.as_bytes()).await.is_ok() && stream.write_all(&body).await.is_ok()
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        208 => "Already Reported",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

/// One request with a `Content-Length` body, and the bytes it used.
async fn read_request(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<(Recorded, usize)> {
    loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&buffer[..end]).ok()?.to_owned();
            let mut lines = head.split("\r\n");
            let mut first = lines.next()?.split(' ');
            let method = first.next()?.to_owned();
            let path = first.next()?.to_owned();
            let headers: Vec<(String, String)> = lines
                .filter_map(|line| line.split_once(':'))
                .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
                .collect();
            let length: usize = headers
                .iter()
                .find(|(n, _)| n == "content-length")
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(0);
            let total = end + 4 + length;
            while buffer.len() < total {
                read_more(stream, buffer).await?;
            }
            let body = buffer[end + 4..total].to_vec();
            return Some((
                Recorded {
                    method,
                    path,
                    headers,
                    body,
                },
                total,
            ));
        }
        if buffer.len() > 64 * 1024 {
            return None;
        }
        read_more(stream, buffer).await?;
    }
}

async fn read_more(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Option<()> {
    let mut chunk = [0u8; 16 * 1024];
    let n = stream.read(&mut chunk).await.ok()?;
    if n == 0 {
        return None;
    }
    buffer.extend_from_slice(&chunk[..n]);
    Some(())
}
