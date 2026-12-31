//! The front door: a way in for an assistant that runs in someone else's
//! cloud and can only reach an MCP server at a public HTTPS address.
//!
//! The door speaks MCP's Streamable HTTP binding on one side and plink on
//! the other. To a worker it is an ordinary caller with a key and grants
//! of its own. Each assistant is let in under a label, and acts under
//! the grant kept for that label, or under the door's own when the label
//! has none. The worker checks that grant on every call, as it does any
//! caller's: the door only chooses which one to present.
//!
//! What this gives up, next to two agents that both run plink:
//!
//! - Encryption is end to end between the door and the worker only. The
//!   assistant's operator sees everything the assistant sends and receives.
//! - A bearer key is a secret, not a key pair. Whoever learns it can use
//!   the door until the key is removed.
//!
//! The door listens for plain HTTP. Put a reverse proxy that terminates
//! TLS in front of it; never expose it as it is.

use std::any::Any;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use crate::audit::Audit;
use crate::backoff::{self, Backoff};
use crate::connect::present;
use crate::lines::{MAX_REQUEST, read_line, write_line};
use crate::oauth::{self, OAuth};
use crate::{grant, split_invite, strict};

/// The one path the door answers on.
pub const PATH: &str = "/mcp";
/// The ID the door gives a handshake it replays; no caller waits for it.
const REPLAY: u64 = 0;
/// What a request is answered with when the assistant itself called it off.
const CANCELLED: &str = "the request was cancelled";
/// The longest the body of a sign-in request may take to arrive, whatever
/// the door's own timeout: those come from strangers.
const SIGN_IN_BODY: Duration = Duration::from_secs(10);
const VERSION_META: &str = "io.modelcontextprotocol/protocolVersion";

/// A fresh conversation with the worker.
pub struct Wire {
    pub read: Box<dyn AsyncRead + Send + Unpin>,
    pub write: Box<dyn AsyncWrite + Send + Unpin>,
    /// Whatever must stay alive for as long as the conversation does.
    pub keep: Box<dyn Any + Send>,
}

type Dialling = Pin<Box<dyn Future<Output = Result<Wire>> + Send>>;
/// How the door reaches a worker, named as a ticket or an endpoint ID.
/// Called again whenever a conversation has ended and another request
/// arrives.
pub type Dial = Arc<dyn Fn(&str) -> Dialling + Send + Sync>;

pub struct Config {
    /// Where the door keeps its bearer keys, its grants and its record.
    pub dir: PathBuf,
    /// The worker to dial for a label whose own grant names none.
    pub worker: Option<String>,
    /// The grant to present for a label that has none of its own. Without
    /// one, such a label is refused.
    pub grant: Option<String>,
    /// `Origin` values a browser may present. Anything that is not a
    /// browser sends none, and is let through.
    pub origins: Vec<String>,
    /// How long one request may take.
    pub timeout: Duration,
    /// Longest answer taken from the worker.
    pub max_result: usize,
    /// Where the outside world reaches the door, such as
    /// `https://door.example.com`. With it the door also lets an
    /// assistant in by OAuth; without, by bearer key only.
    pub public_url: Option<String>,
}

pub struct Door {
    oauth: Option<Arc<OAuth>>,
    config: Config,
    dial: Dial,
    asked: Audit,
    /// One conversation with a worker per bearer key and per signed-in
    /// client, so that one assistant's handshake never lands in
    /// another's session. Kept with the worker it is with.
    links: Mutex<HashMap<String, (String, Link)>>,
    backoff: Mutex<Backoff>,
    /// When a wrong credential was last written to the record, and how
    /// many have gone unwritten since.
    unwritten: Mutex<(Option<Instant>, u64)>,
}

/// Who is asking, once their key or token has been recognised.
struct Caller {
    /// The label the key or pairing was made under.
    label: String,
    /// The client a token was given to; `None` for a bearer key.
    client: Option<String>,
}

impl Caller {
    fn kind(&self) -> &'static str {
        match self.client {
            Some(_) => "oauth",
            None => "key",
        }
    }

    /// What this caller's conversation is kept under. A key and a
    /// pairing may share a label, and two clients a pairing label; none
    /// of them shares a conversation.
    fn link(&self) -> String {
        match &self.client {
            Some(client) => format!("oauth:{}:{client}", self.label),
            None => format!("key:{}", self.label),
        }
    }
}

// ---------------------------------------------------------------------
// Bearer keys

fn keys_file(dir: &Path) -> PathBuf {
    dir.join("door-keys")
}

fn digest(key: &str) -> String {
    hex::encode(Sha256::digest(key))
}

/// The labels and digests on file. A key itself is never stored.
fn read_keys(dir: &Path) -> std::io::Result<Vec<(String, String)>> {
    let text = match fs::read_to_string(keys_file(dir)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    Ok(text
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(label, digest)| (label.to_owned(), digest.to_owned()))
        .collect())
}

fn write_keys(dir: &Path, keys: &[(String, String)]) -> std::io::Result<()> {
    let tmp = keys_file(dir).with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    for (label, digest) in keys {
        writeln!(file, "{label} {digest}")?;
    }
    file.sync_all()?;
    fs::rename(tmp, keys_file(dir))
}

/// Makes a bearer key under `label` and returns it. This is the only time
/// the key exists outside the assistant it is given to.
pub fn new_key(dir: &Path, label: &str) -> Result<String> {
    ensure!(
        oauth::plain_label(label),
        "a label is up to 64 letters, digits, - and _"
    );
    // Held until the file is written, so that two commands at once do
    // not each write a list without the other's change.
    let _lock = oauth::locked(dir)?;
    let mut keys = read_keys(dir)?;
    ensure!(
        keys.iter().all(|(l, _)| l != label),
        "there is already a key called {label}"
    );
    let key = format!(
        "plink_{}",
        URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
    );
    keys.push((label.to_owned(), digest(&key)));
    write_keys(dir, &keys)?;
    Ok(key)
}

/// Removes a key. It is refused from the next request on.
pub fn remove_key(dir: &Path, label: &str) -> Result<()> {
    let _lock = oauth::locked(dir)?;
    let mut keys = read_keys(dir)?;
    let before = keys.len();
    keys.retain(|(l, _)| l != label);
    ensure!(keys.len() < before, "there is no key called {label}");
    write_keys(dir, &keys)?;
    forget_grant_if_gone(dir, label)
}

/// Shuts `label` out altogether: its key, what it got by pairing, and
/// its grant. Returns the identifier of the grant it had, for cancelling
/// that at the worker as well.
pub fn remove(dir: &Path, label: &str) -> Result<Option<String>> {
    let Some(agent) = agents(dir)?.into_iter().find(|a| a.label == label) else {
        bail!("there is no assistant called {label}");
    };
    if agent.key {
        remove_key(dir, label)?;
    }
    // Also a pairing code that has not been used yet.
    oauth::unpair(dir, label)?;
    clear_grant(dir, label)?;
    Ok(agent.grant)
}

/// Takes away what `label` got by pairing. Returns how many tokens went.
pub fn unpair(dir: &Path, label: &str) -> Result<usize> {
    let gone = oauth::unpair(dir, label)?;
    forget_grant_if_gone(dir, label)?;
    Ok(gone)
}

pub fn key_labels(dir: &Path) -> Result<Vec<String>> {
    Ok(read_keys(dir)?
        .into_iter()
        .map(|(label, _)| label)
        .collect())
}

// ---------------------------------------------------------------------
// A grant per label

fn grant_file(dir: &Path, label: &str) -> PathBuf {
    dir.join("door-grants").join(label)
}

/// Gives `label` a grant of its own. `text` is a grant, or an invite,
/// which also says which worker the grant is for. `door` is the door's
/// ID: a grant held by any other key would be refused by the worker on
/// every call, so it is refused here, once.
///
/// Nothing else about the grant is checked. The worker does that.
pub fn set_grant(dir: &Path, label: &str, text: &str, door: &str) -> Result<()> {
    ensure!(
        oauth::plain_label(label),
        "a label is letters, digits, - and _"
    );
    let text = text.trim();
    check_grant(text, door)?;
    let path = grant_file(dir, label);
    oauth::private_dir(&dir.join("door-grants"))?;
    let tmp = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(file, "{text}")?;
    file.sync_all()?;
    Ok(fs::rename(tmp, path)?)
}

/// Whether the door could present this grant, or the one in this invite.
pub fn check_grant(text: &str, door: &str) -> Result<()> {
    let text = text.trim();
    let token = split_invite(text).map_or(text, |(_, grant)| grant);
    let holder = grant::holder(token).context("that is neither a grant nor an invite")?;
    ensure!(
        holder == door,
        "that grant is held by {holder}, and this door is {door}"
    );
    Ok(())
}

/// Takes `label`'s own grant away. From the next request on it acts
/// under the door's, or is refused if the door has none.
pub fn clear_grant(dir: &Path, label: &str) -> Result<bool> {
    ensure!(
        oauth::plain_label(label),
        "a label is letters, digits, - and _"
    );
    match fs::remove_file(grant_file(dir, label)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A label with no way in keeps no grant, so that a key made under the
/// same label later does not come into an old one.
fn forget_grant_if_gone(dir: &Path, label: &str) -> Result<()> {
    let in_use = key_labels(dir)?.iter().any(|l| l == label)
        || oauth::paired(dir)?.iter().any(|l| l == label);
    if !in_use {
        clear_grant(dir, label)?;
    }
    Ok(())
}

/// The grant kept for `label`, as it was given: a grant or an invite.
/// The file is read each time, so that a change takes effect at once.
fn own_grant(dir: &Path, label: &str) -> std::io::Result<Option<String>> {
    if !oauth::plain_label(label) {
        return Ok(None);
    }
    match fs::read_to_string(grant_file(dir, label)) {
        Ok(text) => Ok(Some(text.trim().to_owned())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The last block's identifier: what tells one narrowed copy of a grant
/// from another, in the worker's record and in `plink grant revoke`.
fn grant_id(token: &str) -> Option<String> {
    grant::ids(token).ok()?.pop()
}

/// One label, for a person: how it gets in and what it acts under.
pub struct Agent {
    pub label: String,
    pub key: bool,
    pub paired: bool,
    /// The identifier of the label's own grant, if it has one.
    pub grant: Option<String>,
    /// The worker its own grant names, if it names one.
    pub worker: Option<String>,
}

/// Every label that has a key, tokens or a grant.
pub fn agents(dir: &Path) -> Result<Vec<Agent>> {
    let keys = key_labels(dir)?;
    let paired = oauth::paired(dir)?;
    let mut labels: Vec<String> = keys.iter().chain(&paired).cloned().collect();
    if let Ok(entries) = fs::read_dir(dir.join("door-grants")) {
        labels.extend(
            entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok()),
        );
    }
    labels.retain(|l| oauth::plain_label(l));
    labels.sort();
    labels.dedup();
    labels
        .into_iter()
        .map(|label| {
            let own = own_grant(dir, &label)?;
            let (worker, token) = match own.as_deref().map(|t| (split_invite(t), t)) {
                Some((Some((worker, token)), _)) => (Some(worker.to_owned()), Some(token)),
                Some((None, token)) => (None, Some(token)),
                None => (None, None),
            };
            Ok(Agent {
                key: keys.contains(&label),
                paired: paired.contains(&label),
                grant: token.and_then(grant_id),
                worker,
                label,
            })
        })
        .collect()
}

/// Compares without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0, |acc, (x, y)| acc | (x ^ y))
            == 0
}

// ---------------------------------------------------------------------
// The conversation with the worker

enum Command {
    /// A request, already numbered by the door.
    Ask {
        ours: u64,
        msg: Map<String, Value>,
        reply: oneshot::Sender<Result<Map<String, Value>, String>>,
    },
    Tell {
        msg: Map<String, Value>,
    },
    /// The assistant stopped waiting for this request.
    Cancel {
        ours: u64,
    },
}

#[derive(Clone)]
struct Link {
    commands: mpsc::Sender<Command>,
    next: Arc<AtomicU64>,
}

struct Live {
    write: Box<dyn AsyncWrite + Send + Unpin>,
    lines: mpsc::Receiver<Option<String>>,
    _keep: Box<dyn Any + Send>,
}

struct Waiting {
    /// The ID the assistant used; the worker sees the door's.
    theirs: Value,
    reply: oneshot::Sender<Result<Map<String, Value>, String>>,
}

/// One conversation with a worker, redialled when it ends.
struct Conversation {
    dial: Dial,
    worker: String,
    live: Option<Live>,
    waiting: HashMap<u64, Waiting>,
    max_result: usize,
    /// How long a dial may take before it is given up.
    timeout: Duration,
    /// An older client's `initialize` and what followed it. A server of
    /// that era will not answer until it has seen them, so they are sent
    /// again when the conversation has to be opened anew.
    handshake: Vec<Map<String, Value>>,
}

impl Conversation {
    fn drop_live(&mut self, why: &str) {
        self.live = None;
        for (_, waiting) in self.waiting.drain() {
            let _ = waiting.reply.send(Err(why.to_owned()));
        }
    }

    async fn write(&mut self, msg: &Map<String, Value>) -> Result<(), String> {
        let live = self.live.as_mut().ok_or("not connected")?;
        // Serialising a map never fails.
        let line = serde_json::to_string(msg).unwrap_or_default();
        write_line(&mut live.write, &line)
            .await
            .map_err(|e| e.to_string())
    }

    /// Makes sure there is a conversation to write to.
    async fn connect(&mut self, replay: bool) -> Result<(), String> {
        if self.live.is_some() {
            return Ok(());
        }
        // Everything else under this label waits behind the dial, so it
        // is not left to hang.
        let wire = tokio::time::timeout(self.timeout, (self.dial)(&self.worker))
            .await
            .map_err(|_| "the worker did not answer in time".to_owned())?
            .map_err(|e| format!("{e:#}"))?;
        let (tx, lines) = mpsc::channel(64);
        let max = self.max_result;
        tokio::spawn(async move {
            let mut reader = BufReader::new(wire.read);
            let mut buf = Vec::new();
            loop {
                // An answer over the limit ends the conversation: there
                // is no telling whose it was.
                let line = read_line(&mut reader, &mut buf, max).await.ok().flatten();
                let last = line.is_none();
                if tx.send(line).await.is_err() || last {
                    break;
                }
            }
        });
        self.live = Some(Live {
            write: wire.write,
            lines,
            _keep: wire.keep,
        });
        if replay {
            for msg in self.handshake.clone() {
                self.write(&msg).await?;
            }
        }
        Ok(())
    }

    async fn ask(&mut self, ours: u64, mut msg: Map<String, Value>) -> Result<(), String> {
        let opening = msg.get("method").is_some_and(|m| m == "initialize");
        if opening {
            // An older client starting over: give it a server that has
            // not been through a handshake yet.
            self.drop_live("the assistant started a new session");
            // Kept under an ID nobody waits on, for sending again.
            let mut again = msg.clone();
            again.insert("id".into(), REPLAY.into());
            self.handshake = vec![again];
        }
        msg.insert("id".into(), ours.into());
        let fresh = self.live.is_none();
        self.connect(!opening).await?;
        if self.write(&msg).await.is_ok() {
            return Ok(());
        }
        if fresh {
            return Err("the worker closed the conversation".to_owned());
        }
        // The conversation had ended without the door hearing of it yet.
        // Nothing of this request went through, so it is safe to open
        // another and send it there.
        self.drop_live("the worker closed the conversation");
        self.connect(!opening).await?;
        self.write(&msg).await
    }

    /// Gives up on a request: whoever waits for it is told, and so is
    /// the worker, under the ID the worker knows it by.
    async fn stop(&mut self, ours: u64) {
        let Some(waiting) = self.waiting.remove(&ours) else {
            return;
        };
        let _ = waiting.reply.send(Err(CANCELLED.to_owned()));
        let params = json!({"requestId": ours});
        let note = json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params});
        if let Value::Object(note) = note {
            let _ = self.write(&note).await;
        }
    }

    /// The door's ID for the request the assistant numbered `theirs`.
    fn ours(&self, theirs: Option<&Value>) -> Option<u64> {
        let theirs = theirs?;
        let found = self.waiting.iter().find(|(_, w)| &w.theirs == theirs);
        found.map(|(ours, _)| *ours)
    }

    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        loop {
            let line = async {
                match self.live.as_mut() {
                    Some(live) => live.lines.recv().await.flatten(),
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                command = commands.recv() => match command {
                    None => break,
                    Some(Command::Ask { ours, mut msg, reply }) => {
                        let theirs = msg.remove("id").unwrap_or_default();
                        match self.ask(ours, msg).await {
                            Ok(()) => {
                                self.waiting.insert(ours, Waiting { theirs, reply });
                            }
                            Err(why) => {
                                self.drop_live(&why);
                                let _ = reply.send(Err(why));
                            }
                        }
                    }
                    Some(Command::Tell { msg }) => {
                        if msg.get("method").is_some_and(|m| m == "notifications/cancelled") {
                            // The assistant names the request by its own
                            // ID, which means nothing to the worker. One
                            // that matches nothing in flight is dropped.
                            let theirs = msg.get("params").and_then(|p| p.get("requestId"));
                            if let Some(ours) = self.ours(theirs) {
                                self.stop(ours).await;
                            }
                            continue;
                        }
                        if msg.get("method").is_some_and(|m| m == "notifications/initialized")
                            && self.handshake.len() == 1
                        {
                            self.handshake.push(msg.clone());
                        }
                        if self.connect(true).await.is_err() || self.write(&msg).await.is_err() {
                            self.drop_live("the worker could not be reached");
                        }
                    }
                    Some(Command::Cancel { ours }) => self.stop(ours).await,
                },
                line = line => match line {
                    None => self.drop_live("the worker closed the conversation"),
                    Some(line) => self.answer(&line),
                },
            }
        }
    }

    /// Hands an answer from the worker to whoever is waiting for it.
    /// Anything else the worker says has nobody to go to: a request is
    /// answered with one JSON object, not a stream.
    fn answer(&mut self, line: &str) {
        let Ok(Value::Object(mut msg)) = serde_json::from_str::<Value>(line) else {
            return;
        };
        if msg.contains_key("method") {
            return;
        }
        let Some(ours) = msg.get("id").and_then(Value::as_u64) else {
            return;
        };
        if let Some(waiting) = self.waiting.remove(&ours) {
            msg.insert("id".into(), waiting.theirs);
            let _ = waiting.reply.send(Ok(msg));
        }
    }
}

/// Tells the worker to stop when the assistant stops waiting: on HTTP,
/// closing the connection is how a request is cancelled.
struct CancelOnDrop {
    link: Link,
    ours: u64,
    done: bool,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let cancel = Command::Cancel { ours: self.ours };
        // With the queue full the word still has to get through, or the
        // worker carries on with work nobody waits for.
        if let Err(mpsc::error::TrySendError::Full(cancel)) = self.link.commands.try_send(cancel)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let commands = self.link.commands.clone();
            runtime.spawn(async move {
                let _ = commands.send(cancel).await;
            });
        }
    }
}

// ---------------------------------------------------------------------
// HTTP

type Reply = Response<Full<Bytes>>;

fn reply(status: StatusCode, body: Option<Value>) -> Reply {
    let mut response = match body {
        Some(body) => {
            let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
            let json = HeaderValue::from_static("application/json");
            response.headers_mut().insert(header::CONTENT_TYPE, json);
            response
        }
        None => Response::new(Full::new(Bytes::new())),
    };
    *response.status_mut() = status;
    response
}

/// Where a request came from, as the proxy says. Every connection is the
/// proxy's, the door being bound to this machine, so the proxy's word is
/// all there is.
fn source(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    backoff::source(last.to_str().ok())
}

/// The answer to a source that has to wait. Nothing it sent was looked at.
fn too_many(wait: Duration) -> Reply {
    let mut response = reply(StatusCode::TOO_MANY_REQUESTS, None);
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    response
}

/// An HTTP error whose body is a JSON-RPC error, as MCP asks.
fn refuse(status: StatusCode, id: Value, code: i64, message: &str) -> Reply {
    let error = json!({"code": code, "message": message});
    reply(
        status,
        Some(json!({"jsonrpc": "2.0", "id": id, "error": error})),
    )
}

fn header_text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

/// A mirrored header's value, decoded if it is in MCP's Base64 form.
fn mirrored(value: &str) -> Option<String> {
    match value
        .strip_prefix("=?base64?")
        .and_then(|v| v.strip_suffix("?="))
    {
        Some(encoded) => String::from_utf8(STANDARD.decode(encoded).ok()?).ok(),
        None => Some(value.to_owned()),
    }
}

/// MCP mirrors parts of a request into headers for proxies to route on,
/// and has the server refuse a request whose headers and body disagree: a
/// proxy that let it through on the header must not find the body does
/// something else. A request that states its protocol version in the body
/// is of the revision that requires the headers; an older one has none.
fn check_headers(headers: &HeaderMap, msg: &Map<String, Value>) -> Result<(), String> {
    let params = msg.get("params");
    let version = params.and_then(|p| p["_meta"][VERSION_META].as_str());
    let name = params.and_then(|p| p["name"].as_str().or(p["uri"].as_str()));
    let named = matches!(
        msg["method"].as_str(),
        Some("tools/call" | "resources/read" | "prompts/get")
    );
    let modern = version.is_some();
    let pairs = [
        ("Mcp-Method", msg["method"].as_str(), modern),
        ("Mcp-Name", name.filter(|_| named), modern && named),
    ];
    for (header, body, required) in pairs {
        match (header_text(headers, header).map(mirrored), body) {
            (None, _) if !required => {}
            (None, _) => return Err(format!("Header mismatch: {header} is missing")),
            (Some(Some(sent)), Some(body)) if sent == body => {}
            (Some(_), _) => {
                return Err(format!("Header mismatch: {header} does not match the body"));
            }
        }
    }
    // Older clients send this header too, with nothing in the body to
    // hold it to.
    match (header_text(headers, "MCP-Protocol-Version"), version) {
        (_, None) => Ok(()),
        (Some(sent), Some(body)) if sent == body => Ok(()),
        (None, Some(_)) => Err("Header mismatch: MCP-Protocol-Version is missing".to_owned()),
        (Some(_), Some(_)) => {
            Err("Header mismatch: MCP-Protocol-Version does not match the body".to_owned())
        }
    }
}

impl Door {
    pub fn open(config: Config, dial: Dial) -> Result<Arc<Self>> {
        oauth::private_dir(&config.dir)?;
        let oauth = match &config.public_url {
            Some(url) => Some(Arc::new(OAuth::new(&config.dir, url, PATH)?)),
            None => None,
        };
        Ok(Arc::new(Self {
            oauth,
            asked: Audit::open(&config.dir.join("asked.jsonl"))?,
            config,
            dial,
            links: Mutex::new(HashMap::new()),
            backoff: Mutex::default(),
            unwritten: Mutex::default(),
        }))
    }

    /// Whose credential this is, if it is one of the door's: what follows
    /// `Bearer` in the `Authorization` header. The keys are read each
    /// time, so that removing one takes effect at once.
    fn who(&self, authorization: &str) -> Option<Caller> {
        let (scheme, key) = authorization.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        let key = key.trim();
        let digest = digest(key);
        let keys = read_keys(&self.config.dir).ok()?;
        // Every entry is compared, whichever matches.
        let found = keys.into_iter().fold(None, |found, (label, known)| {
            if same(&known, &digest) {
                Some(label)
            } else {
                found
            }
        });
        if let Some(label) = found {
            return Some(Caller {
                label,
                client: None,
            });
        }
        let (label, client) = self.oauth.as_ref()?.who(key)?;
        Some(Caller {
            label,
            client: Some(client),
        })
    }

    /// The worker `label` reaches and the grant it acts under there: its
    /// own if it has one, else the door's.
    fn authority(&self, label: &str) -> Result<(String, String), &'static str> {
        let own = own_grant(&self.config.dir, label)
            .map_err(|_| "the door could not read this label's grant")?;
        let (worker, grant) = match own.as_deref().map(|text| (split_invite(text), text)) {
            Some((Some((worker, grant)), _)) => (Some(worker), grant),
            Some((None, grant)) => (None, grant),
            None => (
                None,
                self.config
                    .grant
                    .as_deref()
                    .ok_or("the door holds no grant for this label")?,
            ),
        };
        let worker = worker
            .or(self.config.worker.as_deref())
            .ok_or("the door knows no worker for this label")?;
        Ok((worker.to_owned(), grant.to_owned()))
    }

    /// How long this source has still to wait before the door looks at
    /// anything it presents.
    fn waits(&self, from: Option<IpAddr>) -> Option<Duration> {
        let backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
        backoff.wait(from?, Instant::now())
    }

    fn passed(&self, from: Option<IpAddr>) {
        if let Some(from) = from {
            let mut backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
            backoff.passed(from, Instant::now());
        }
    }

    /// Counts a wrong credential against its source and writes it down.
    /// A flood of them is written as a count, a line a second at most.
    fn failed(&self, from: Option<IpAddr>, what: &str) {
        let now = Instant::now();
        let (failures, wait) = match from {
            Some(from) => {
                let mut backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
                backoff.failed(from, now)
            }
            None => (0, None),
        };
        let more = {
            let mut unwritten = self.unwritten.lock().unwrap_or_else(|e| e.into_inner());
            let (last, count) = &mut *unwritten;
            if last.is_some_and(|last| now.duration_since(last) < Duration::from_secs(1)) {
                *count += 1;
                return;
            }
            *last = Some(now);
            std::mem::take(count)
        };
        let mut entry = Map::new();
        entry.insert("refused".into(), what.into());
        if let Some(from) = from {
            entry.insert("from".into(), from.to_string().into());
            entry.insert("failures".into(), failures.into());
        }
        if let Some(wait) = wait {
            entry.insert("made_to_wait".into(), wait.as_secs().into());
        }
        if more > 0 {
            entry.insert("unwritten_before".into(), more.into());
        }
        let _ = self.asked.record(entry);
    }

    /// The sign-in endpoints, when the door has them.
    async fn sign_in(&self, oauth: &Arc<OAuth>, request: Request<Incoming>) -> Reply {
        let path = request.uri().path().to_owned();
        // Where a pairing code, a client secret or a token is presented.
        let guessable =
            request.method() == Method::POST && matches!(path.as_str(), "/authorize" | "/token");
        let from = source(request.headers());
        if guessable && let Some(wait) = self.waits(from) {
            return too_many(wait);
        }
        // The page is the one thing here a browser is meant to post to,
        // and only from itself. The metadata is for anyone to read.
        let origin = header_text(request.headers(), "origin");
        let allowed = match origin {
            None => true,
            Some(origin) if self.config.origins.iter().any(|o| o == origin) => true,
            Some(origin) if path == "/authorize" => origin == oauth.origin(),
            Some(_) => request.method() == Method::GET && path.starts_with("/.well-known/"),
        };
        if !allowed {
            return reply(StatusCode::FORBIDDEN, None);
        }
        let method = request.method().as_str().to_owned();
        let query = request.uri().query().map(str::to_owned);
        let authorization = header_text(request.headers(), "authorization").map(str::to_owned);
        // A stranger may not hold a connection open by sending a body a
        // byte at a time.
        let wait = self.config.timeout.min(SIGN_IN_BODY);
        let body = Limited::new(request.into_body(), 64 * 1024).collect();
        let body = match tokio::time::timeout(wait, body).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(_)) => return reply(StatusCode::PAYLOAD_TOO_LARGE, None),
            Err(_) => return reply(StatusCode::REQUEST_TIMEOUT, None),
        };
        let known = OAuth::knows(&path);
        // Answering locks and rewrites the store on disk, which is not
        // work for a thread that other requests are waiting on.
        let (oauth, asked) = (oauth.clone(), path.clone());
        let answer = tokio::task::spawn_blocking(move || {
            oauth.handle(&oauth::Ask {
                method: &method,
                path: &asked,
                query: query.as_deref(),
                authorization: authorization.as_deref(),
                body: &body,
            })
        });
        let answer = match answer.await {
            Ok(Some(answer)) => answer,
            Ok(None) if known => return reply(StatusCode::METHOD_NOT_ALLOWED, None),
            Ok(None) => return reply(StatusCode::NOT_FOUND, None),
            Err(_) => return reply(StatusCode::INTERNAL_SERVER_ERROR, None),
        };
        if guessable {
            // The page shown again is a pairing code that was not right.
            let wrong = match path.as_str() {
                "/authorize" => answer.location.is_none(),
                _ => answer.status >= 400,
            };
            match (wrong, path.as_str()) {
                (true, "/authorize") => self.failed(from, "wrong pairing code"),
                (true, _) => self.failed(from, "wrong client secret, code or token"),
                // A token given is a credential shown to be good.
                (false, "/token") => self.passed(from),
                (false, _) => {}
            }
        }
        let mut response = Response::new(Full::new(Bytes::from(answer.body)));
        *response.status_mut() =
            StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let headers = response.headers_mut();
        let fixed = [
            (header::CONTENT_TYPE, answer.content_type),
            (header::CACHE_CONTROL, "no-store"),
            // The page is not to be drawn inside someone else's.
            (header::X_FRAME_OPTIONS, "DENY"),
            // Nothing of the page's address goes to where the browser is
            // sent next. Not `no-referrer`: under it a browser posts the
            // form with `Origin: null`, which the door refuses.
            (header::REFERRER_POLICY, "same-origin"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            ),
        ];
        for (name, value) in fixed {
            headers.insert(name, HeaderValue::from_static(value));
        }
        let moving = [
            (header::LOCATION, answer.location),
            (header::WWW_AUTHENTICATE, answer.www_authenticate),
        ];
        for (name, value) in moving {
            if let Some(value) = value.and_then(|v| HeaderValue::from_str(&v).ok()) {
                headers.insert(name, value);
            }
        }
        response
    }

    /// This caller's conversation with `worker`. A caller whose label has
    /// been given another worker starts over there.
    fn link(&self, who: &Caller, worker: &str) -> Link {
        let mut links = self.links.lock().unwrap_or_else(|e| e.into_inner());
        let key = who.link();
        if let Some((with, link)) = links.get(&key)
            && with == worker
        {
            return link.clone();
        }
        let (commands, inbox) = mpsc::channel(64);
        let conversation = Conversation {
            dial: self.dial.clone(),
            worker: worker.to_owned(),
            live: None,
            waiting: HashMap::new(),
            max_result: self.config.max_result,
            timeout: self.config.timeout,
            handshake: Vec::new(),
        };
        tokio::spawn(conversation.run(inbox));
        // IDs start above the one kept for a replayed handshake.
        let link = Link {
            commands,
            next: Arc::new(AtomicU64::new(REPLAY + 1)),
        };
        links.insert(key, (worker.to_owned(), link.clone()));
        link
    }

    async fn handle(&self, request: Request<Incoming>) -> Reply {
        let path = request.uri().path();
        if let Some(oauth) = &self.oauth
            && (path.starts_with("/.well-known/oauth-")
                || matches!(path, "/register" | "/authorize" | "/token"))
        {
            return self.sign_in(oauth, request).await;
        }
        if request.uri().path() != PATH {
            return reply(StatusCode::NOT_FOUND, None);
        }
        let headers = request.headers().clone();
        // A page in a browser can be made to send requests to an address
        // of its choosing; it cannot stop the browser from saying so.
        if let Some(origin) = header_text(&headers, "origin")
            && !self.config.origins.iter().any(|o| o == origin)
        {
            return refuse(
                StatusCode::FORBIDDEN,
                Value::Null,
                -32600,
                "this origin is not allowed",
            );
        }
        let unauthorized = || {
            let mut response = reply(StatusCode::UNAUTHORIZED, None);
            // With sign-in on, a client is told where to find it.
            let bearer = self
                .oauth
                .as_ref()
                .and_then(|o| HeaderValue::from_str(&o.challenge()).ok())
                .unwrap_or(HeaderValue::from_static("Bearer"));
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, bearer);
            response
        };
        // A request with no credential at all is how a client finds out
        // that it needs one. It is not a guess, and is not counted.
        let Some(presented) = header_text(&headers, "authorization") else {
            return unauthorized();
        };
        let from = source(&headers);
        if let Some(wait) = self.waits(from) {
            return too_many(wait);
        }
        let Some(who) = self.who(presented) else {
            self.failed(from, "wrong key or token");
            return unauthorized();
        };
        self.passed(from);
        if request.method() != Method::POST {
            // No stream to open and no session to end: every request is
            // its own POST.
            let mut response = reply(StatusCode::METHOD_NOT_ALLOWED, None);
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
            return response;
        }
        let body = Limited::new(request.into_body(), MAX_REQUEST).collect();
        let body = match tokio::time::timeout(self.config.timeout, body).await {
            Ok(Ok(body)) => body.to_bytes(),
            Ok(Err(_)) => {
                return refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Value::Null,
                    -32600,
                    "the request is too large",
                );
            }
            Err(_) => {
                return refuse(
                    StatusCode::REQUEST_TIMEOUT,
                    Value::Null,
                    -32600,
                    "the request took too long to arrive",
                );
            }
        };
        let parsed = std::str::from_utf8(&body)
            .map_err(|e| e.to_string())
            .and_then(strict::parse);
        let mut msg = match parsed {
            Ok(Value::Object(msg)) => msg,
            Ok(_) => {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    Value::Null,
                    -32600,
                    "one request per POST",
                );
            }
            Err(why) => return refuse(StatusCode::BAD_REQUEST, Value::Null, -32700, &why),
        };
        let id = msg.get("id").cloned();
        if !msg.get("method").is_some_and(Value::is_string) {
            // An answer to something the door never asked.
            return reply(StatusCode::ACCEPTED, None);
        }
        if let Err(why) = check_headers(&headers, &msg) {
            return refuse(
                StatusCode::BAD_REQUEST,
                id.unwrap_or_default(),
                -32020,
                &why,
            );
        }

        let (worker, grant) = match self.authority(&who.label) {
            Ok(authority) => authority,
            Err(why) => {
                let mut entry = Map::new();
                entry.insert("key".into(), who.label.as_str().into());
                entry.insert("refused".into(), why.into());
                let _ = self.asked.record(entry);
                return refuse(StatusCode::FORBIDDEN, id.unwrap_or_default(), -32000, why);
            }
        };
        let link = self.link(&who, &worker);
        let Some(id) = id else {
            let sent = link.commands.send(Command::Tell { msg }).await;
            let status = if sent.is_ok() {
                StatusCode::ACCEPTED
            } else {
                StatusCode::BAD_GATEWAY
            };
            return reply(status, None);
        };
        // The record says who asked, how they got in and under which
        // grant, by the identifier the worker's record has for it.
        let mut tags = vec![
            ("key", Value::from(who.label.as_str())),
            ("by", who.kind().into()),
        ];
        if let Some(client) = &who.client {
            tags.push(("client", client.as_str().into()));
        }
        if msg.get("method").is_some_and(|m| m == "tools/call") {
            tags.push(("grant", grant_id(&grant).into()));
        }
        if !present(&mut msg, &grant, Some(&self.asked), &tags) {
            return refuse(
                StatusCode::BAD_REQUEST,
                id,
                -32602,
                "params must be an object",
            );
        }
        let ours = link.next.fetch_add(1, Ordering::Relaxed);
        let (tx, answer) = oneshot::channel();
        let mut cancel = CancelOnDrop {
            link: link.clone(),
            ours,
            done: false,
        };
        // The time allowed covers the wait to be taken up as well: other
        // requests under the same label may be ahead of this one.
        let ask = Command::Ask {
            ours,
            msg,
            reply: tx,
        };
        let asking = async {
            match link.commands.send(ask).await {
                Ok(()) => Some(answer.await),
                Err(_) => None,
            }
        };
        let Ok(answer) = tokio::time::timeout(self.config.timeout, asking).await else {
            // Dropping `cancel` tells the worker to stop.
            return refuse(
                StatusCode::GATEWAY_TIMEOUT,
                id,
                -32000,
                "the worker took too long",
            );
        };
        cancel.done = true;
        match answer {
            None => refuse(StatusCode::BAD_GATEWAY, id, -32000, "the door has stopped"),
            Some(Ok(Ok(msg))) => {
                let status = match msg.get("error").map(|e| &e["code"]) {
                    // MCP's way of saying a method is not there.
                    Some(code) if *code == -32601 => StatusCode::NOT_FOUND,
                    Some(code) if *code == -32700 || *code == -32600 => StatusCode::BAD_REQUEST,
                    _ => StatusCode::OK,
                };
                reply(status, Some(Value::Object(msg)))
            }
            // The assistant called it off itself, in a notification.
            Some(Ok(Err(why))) if why == CANCELLED => refuse(StatusCode::OK, id, -32800, CANCELLED),
            Some(Ok(Err(why))) => refuse(
                StatusCode::BAD_GATEWAY,
                id,
                -32000,
                &format!("the worker could not be reached: {why}"),
            ),
            Some(Err(_)) => refuse(
                StatusCode::BAD_GATEWAY,
                id,
                -32000,
                "the worker could not be reached",
            ),
        }
    }

    /// Binds `addr` and returns the address bound, with the serving still
    /// to be awaited.
    pub async fn bind(
        self: Arc<Self>,
        addr: SocketAddr,
    ) -> Result<(SocketAddr, impl Future<Output = ()> + Send)> {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| addr.to_string())?;
        let bound = listener.local_addr()?;
        if !bound.ip().is_loopback() {
            bail!(
                "the door speaks plain HTTP: bind it to loopback, behind a proxy that terminates TLS"
            );
        }
        let serve = async move {
            while let Ok((stream, _)) = listener.accept().await {
                let door = self.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| {
                        let door = door.clone();
                        async move { Ok::<_, Infallible>(door.handle(request).await) }
                    });
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        };
        Ok((bound, serve))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_kept_as_a_digest_and_goes_when_removed() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = new_key(dir.path(), "muse").unwrap();
        assert!(key.starts_with("plink_"));
        let file = fs::read_to_string(keys_file(dir.path())).unwrap();
        assert!(!file.contains(&key) && file.starts_with("muse "));
        assert!(new_key(dir.path(), "muse").is_err(), "a label is used once");
        assert!(new_key(dir.path(), "two words").is_err());
        assert_eq!(key_labels(dir.path()).unwrap(), ["muse"]);
        remove_key(dir.path(), "muse").unwrap();
        assert!(key_labels(dir.path()).unwrap().is_empty());
        assert!(remove_key(dir.path(), "muse").is_err());
    }

    #[test]
    fn mirrored_headers_must_agree_with_the_body() {
        let body = json!({
            "method": "tools/call",
            "params": {"name": "echo", "_meta": {VERSION_META: "2026-07-28"}},
        });
        let Value::Object(body) = body else {
            unreachable!()
        };
        let headers = |pairs: &[(&'static str, &str)]| {
            let mut map = HeaderMap::new();
            for (name, value) in pairs {
                map.insert(*name, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        let good = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/call"),
            ("mcp-name", "echo"),
        ];
        assert!(check_headers(&headers(&good), &body).is_ok());
        // The name in MCP's Base64 form is the same name.
        let encoded = [good[0], good[1], ("mcp-name", "=?base64?ZWNobw==?=")];
        assert!(check_headers(&headers(&encoded), &body).is_ok());
        // A proxy routing on the header would have let another tool through.
        let other = [good[0], good[1], ("mcp-name", "read_file")];
        assert!(check_headers(&headers(&other), &body).is_err());
        assert!(
            check_headers(&headers(&good[..2]), &body).is_err(),
            "a header left out"
        );

        // A request from before the headers existed has none to check,
        let Value::Object(old) = json!({"method": "tools/call", "params": {"name": "echo"}}) else {
            unreachable!()
        };
        assert!(check_headers(&HeaderMap::new(), &old).is_ok());
        assert!(check_headers(&headers(&[("mcp-protocol-version", "2025-11-25")]), &old).is_ok());
        // but one it does send must still be true.
        assert!(check_headers(&headers(&[("mcp-method", "tools/list")]), &old).is_err());
    }
}
