//! The gate: the one part of plink that is not somebody else's protocol.
//!
//! A session is one MCP conversation with one caller. The gate reads each
//! request, checks it against the grant presented with it, and passes what
//! is allowed to the MCP server it wraps. A request that is not allowed
//! never reaches the server, and the server is not even started until a
//! request has been allowed.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use biscuit_auth::PublicKey;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};

use crate::audit::{Audit, summary};
use crate::brain::Sandbox;
use crate::client::Remote;
use crate::grant::{Block, Call, Grant, MAX_TOKEN, content_blocks, written_len};
use crate::ledger::{self, Ledger};
use crate::lines::{MAX_BRAIN_REQUEST, read_line, too_long, write_line};
use crate::server::text_result;
use crate::{GRANT_META, PEER_META, strict};

/// Requests that call no tool and are passed on under any valid grant.
const PASSED: [&str; 4] = ["initialize", "ping", "server/discover", "tools/list"];
/// Verified grants kept, by hash of the token.
const CACHE: usize = 256;
/// Most text taken from a worker's model as the answer to a task.
const MAX_ANSWER: u64 = 1 << 20;
/// The most a model's files may come to. As text they grow by a third,
/// and must still fit in an answer.
const MAX_TASK_OUT: usize = 16 << 20;
/// Most entries looked at in a model's `out` directory.
const MAX_LISTED: usize = 1024;
/// Most of what a model writes to its standard error that is shown.
const MAX_MODEL_LOG: usize = 16 << 10;
/// JSON-RPC error code for a request the gate refuses outright.
const REFUSED: i64 = -32001;
/// JSON-RPC error code for a request that was allowed and then got no
/// answer from the server behind the gate.
const FAILED: i64 = -32000;
/// Requests and tasks one caller may have under way at once. The gate
/// stops reading from a caller that has this many.
const MAX_IN_FLIGHT: usize = 64;
/// Bytes that may wait for the server to read them before the gate stops
/// reading from the caller.
const BACKLOG: usize = 1 << 20;
/// Arguments longer than this, written out, are recorded as a digest.
const MAX_RECORDED: usize = 64 << 10;
/// Refusals recorded each minute for peers that hold no grant, over all
/// of them. The rest are counted and not written.
const UNHELD_PER_MINUTE: u32 = 60;
/// Conversations a worker has room for at once: see `Gate::seat`.
pub const MAX_SESSIONS: usize = 256;
/// Conversations one peer may have at once.
pub const MAX_PEER_SESSIONS: usize = 16;

pub struct Config {
    /// Where the worker keeps its ledger, revoked list and record.
    pub dir: PathBuf,
    /// This worker's endpoint ID, which a grant may be limited to.
    pub worker: String,
    /// The owners whose grants this worker honours.
    pub owners: Vec<PublicKey>,
    /// The command that starts the MCP server behind the gate.
    pub server: Vec<String>,
    /// The command that runs the worker's model on a delegated task.
    pub brain: Option<Vec<String>>,
    pub brain_timeout: Duration,
    /// Longest answer taken from the server behind the gate.
    pub max_result: usize,
    /// Longest request taken from a caller.
    pub max_request: usize,
    /// What the worker's model may see of this machine.
    pub sandbox: Sandbox,
}

/// How long a gate waits for the others in a conversation.
#[derive(Clone, Debug)]
pub struct Limits {
    /// For the server behind the gate to answer one request, and for a
    /// caller to take an answer it is being sent.
    pub call: Duration,
    /// For a caller with nothing under way to ask for something more.
    pub idle: Duration,
    /// The same, for a caller that has not yet had a request allowed. No
    /// server is running for it, so this only frees the connection.
    pub unproven: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            call: Duration::from_secs(10 * 60),
            idle: Duration::from_secs(60 * 60),
            unproven: Duration::from_secs(5 * 60),
        }
    }
}

/// Refusals recorded for peers with no grant, in the minute under way.
struct Strangers {
    since: std::time::Instant,
    recorded: u32,
    skipped: u64,
}

pub struct Gate {
    config: Config,
    limits: Limits,
    ledger: Mutex<Ledger>,
    grants: Mutex<HashMap<[u8; 32], Arc<Grant>>>,
    audit: Audit,
    /// Conversations seated: in all, and for each peer.
    seats: Mutex<(usize, HashMap<String, usize>)>,
    strangers: Mutex<Strangers>,
}

/// A place taken by one conversation, given back when dropped.
pub struct Seat {
    gate: Arc<Gate>,
    peer: String,
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut seats = lock(&self.gate.seats);
        seats.0 = seats.0.saturating_sub(1);
        if let Some(n) = seats.1.get_mut(&self.peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                seats.1.remove(&self.peer);
            }
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// A time that far ahead, or a year ahead where that cannot be written.
fn after(at: Instant, wait: Duration) -> Instant {
    at.checked_add(wait)
        .unwrap_or_else(|| at + Duration::from_secs(365 * 24 * 60 * 60))
}

/// Where a request came from, and so where its answer goes.
#[derive(Clone, PartialEq)]
enum Origin {
    Caller,
    /// The worker's model, working on a task for the caller.
    Brain {
        task: u64,
        conn: u64,
    },
}

/// What came of reading one line.
enum Read {
    Line(String),
    /// A line over the size limit, already thrown away.
    TooLong,
    /// A line that is not text, already thrown away.
    Garbled,
    /// The other side finished.
    End,
    /// The other side was lost before it finished.
    Lost,
}

enum Event {
    BrainOpen {
        task: u64,
        conn: u64,
        tx: mpsc::Sender<String>,
    },
    Brain {
        task: u64,
        conn: u64,
        read: Read,
    },
    BrainDone {
        task: u64,
        result: Result<Vec<Value>, String>,
    },
}

/// What a session's loop turns to next.
enum Next {
    Server(Read),
    Event(Event),
    Caller(Read),
    /// The server has caught up, or a time limit has come.
    Look,
}

/// A request passed to the server and not yet answered.
struct Pending {
    origin: Origin,
    /// The ID the request arrived with. The server sees one of the gate's.
    id: Value,
    list: bool,
    /// When the gate stops waiting for the answer.
    due: Instant,
}

/// One connection from a worker's model to its task's socket.
struct Conn {
    tx: mpsc::Sender<String>,
    open: bool,
    pending: usize,
}

struct Task {
    /// The caller's request that started the task.
    id: Value,
    /// The caller's grant, which the model's calls are checked against.
    token: Option<String>,
    conns: HashMap<u64, Conn>,
    /// The model's run, stopped when the task is dropped.
    _run: StopOnDrop,
}

/// What waits for the server behind the gate to read it.
#[derive(Default)]
struct Backlog {
    bytes: AtomicUsize,
    drained: Notify,
}

/// The MCP server behind the gate, for one conversation. Dropping it
/// stops the server.
struct Server {
    _child: Child,
    /// Lines for its standard input. They are written by a task of their
    /// own, so that the session never waits on a server that is itself
    /// waiting to be read.
    stdin: mpsc::UnboundedSender<String>,
    lines: mpsc::Receiver<Read>,
    backlog: Arc<Backlog>,
    _reader: StopOnDrop,
    _writer: StopOnDrop,
}

struct Session<W> {
    gate: Arc<Gate>,
    peer: String,
    events: mpsc::Sender<Event>,
    out: W,
    /// Started by the first request that is allowed.
    server: Option<Server>,
    next: u64,
    pending: HashMap<u64, Pending>,
    tasks: HashMap<u64, Task>,
    caller_open: bool,
    /// A request on this conversation has been allowed.
    proven: bool,
    /// The server has been told that its client is ready.
    initialized: bool,
    /// When the caller last asked for something or was told something.
    touched: Instant,
}

/// One request, as it is judged and recorded.
#[derive(Default)]
struct Ask {
    peer: String,
    via: &'static str,
    method: String,
    token: Option<String>,
    tool: Option<String>,
    arguments: Value,
    /// A reason to refuse that needs no grant to find, used once the
    /// grant is known to be the peer's.
    veto: Option<String>,
}

impl Gate {
    pub fn open(config: Config) -> Result<Arc<Self>> {
        Self::open_with(config, Limits::default())
    }

    /// As `open`, with time limits other than the usual ones.
    pub fn open_with(config: Config, limits: Limits) -> Result<Arc<Self>> {
        ensure!(!config.server.is_empty(), "no MCP server command was given");
        // The record and the ledger say who asked for what.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config.dir)?;
        Ok(Arc::new(Self {
            ledger: Mutex::new(Ledger::open(&config.dir)?),
            grants: Mutex::new(HashMap::new()),
            audit: Audit::open(&config.dir.join("audit.jsonl"))?,
            seats: Mutex::new((0, HashMap::new())),
            strangers: Mutex::new(Strangers {
                since: std::time::Instant::now(),
                recorded: 0,
                skipped: 0,
            }),
            config,
            limits,
        }))
    }

    /// Takes a place for one conversation with `peer`, or `None` when the
    /// worker has `MAX_SESSIONS` under way or the peer `MAX_PEER_SESSIONS`.
    /// Whoever accepts connections holds the seat for as long as the
    /// conversation lasts.
    pub fn seat(self: &Arc<Self>, peer: &str) -> Option<Seat> {
        let mut seats = lock(&self.seats);
        let theirs = seats.1.get(peer).copied().unwrap_or(0);
        if seats.0 >= MAX_SESSIONS || theirs >= MAX_PEER_SESSIONS {
            return None;
        }
        seats.0 += 1;
        seats.1.insert(peer.to_owned(), theirs + 1);
        Some(Seat {
            gate: self.clone(),
            peer: peer.to_owned(),
        })
    }

    /// The verified grant for a token. Only the signatures and the chain of
    /// holders are remembered; everything that can change is checked on
    /// every call.
    fn grant(&self, token: &str) -> Result<Arc<Grant>, String> {
        if token.len() > MAX_TOKEN {
            return Err(format!("the grant is longer than {MAX_TOKEN} characters"));
        }
        let key: [u8; 32] = Sha256::digest(token).into();
        if let Some(grant) = lock(&self.grants).get(&key) {
            return Ok(grant.clone());
        }
        // Checked with no lock held: a grant that is slow to check holds
        // up nobody else.
        let grant = Grant::verify(token, &self.config.owners).map_err(|e| format!("{e:#}"))?;
        let grant = Arc::new(grant);
        let mut grants = lock(&self.grants);
        if grants.len() >= CACHE {
            grants.clear();
        }
        grants.insert(key, grant.clone());
        Ok(grant)
    }

    /// The grant `peer` presented, if it is a grant of this worker's
    /// owners, `peer` is its holder and no block of it is revoked.
    fn held(&self, peer: &str, token: Option<&str>) -> Result<Arc<Grant>, String> {
        let grant = self.grant(token.ok_or("no grant was presented")?)?;
        if grant.holder.id != peer {
            return Err("the grant is held by another key".to_owned());
        }
        let revoked = ledger::revoked(&self.config.dir)
            .map_err(|e| format!("the revoked list could not be read: {e}"))?;
        if grant.ids.iter().any(|id| revoked.contains(id)) {
            return Err("the grant has been revoked".to_owned());
        }
        Ok(grant)
    }

    fn budget_keys(grant: &Grant) -> Vec<String> {
        grant
            .budgets
            .iter()
            .map(|b| Ledger::key(&b.block, &b.id))
            .collect()
    }

    /// Decides one request under a grant its sender holds. A tool call
    /// that is allowed is charged to the grant's budgets, on disk, before
    /// this returns.
    ///
    /// The ledger is locked to set the call aside and again to charge it,
    /// and not while the grant's checks run: until it is charged or let
    /// go the call counts as spent, so two calls at once cannot both take
    /// the last of a budget.
    fn decide(&self, grant: &Grant, tool: Option<&str>, arguments: &Value) -> Result<(), String> {
        let keys = Self::budget_keys(grant);
        let charged = tool.is_some() && !keys.is_empty();
        let counts = if keys.is_empty() {
            Vec::new()
        } else if charged {
            lock(&self.ledger).hold(&keys)
        } else {
            lock(&self.ledger).spent(&keys)
        };
        let spent = grant
            .budgets
            .iter()
            .map(|b| b.id.clone())
            .zip(counts)
            .collect();
        let verdict = grant.authorize(&Call {
            worker: &self.config.worker,
            tool,
            arguments,
            spent: &spent,
        });
        if charged {
            let mut ledger = lock(&self.ledger);
            match &verdict {
                Ok(()) => ledger
                    .charge(&keys)
                    .map_err(|e| format!("the budget could not be recorded: {e}"))?,
                Err(_) => ledger.release(&keys),
            }
        }
        verdict
    }

    /// Whether there is room in this minute's record for one more
    /// refusal of a peer that holds no grant. `Some` carries how many
    /// went unrecorded since the last one that was.
    fn room_for_a_stranger(&self) -> Option<u64> {
        let mut strangers = lock(&self.strangers);
        if strangers.since.elapsed() >= Duration::from_secs(60) {
            strangers.since = std::time::Instant::now();
            strangers.recorded = 0;
        }
        if strangers.recorded >= UNHELD_PER_MINUTE {
            strangers.skipped += 1;
            return None;
        }
        strangers.recorded += 1;
        Some(std::mem::take(&mut strangers.skipped))
    }

    /// Writes the decision to the worker's record. A decision that cannot
    /// be recorded becomes a refusal.
    ///
    /// `held` says whether the peer holds a grant of this worker's. One
    /// that does not has no claim on the worker's disk: what it asked for
    /// is recorded as a digest, and only so many times a minute.
    fn record(
        &self,
        ask: &Ask,
        held: bool,
        verdict: Result<Arc<Grant>, String>,
    ) -> Result<Arc<Grant>, String> {
        let mut entry = Map::new();
        if !held {
            match self.room_for_a_stranger() {
                None => return verdict,
                Some(0) => {}
                Some(skipped) => {
                    entry.insert("unrecorded".into(), skipped.into());
                }
            }
        }
        let name = |text: &str| -> Value {
            if held {
                text.into()
            } else {
                text.chars().take(64).collect::<String>().into()
            }
        };
        entry.insert("peer".into(), ask.peer.as_str().into());
        entry.insert("via".into(), ask.via.into());
        entry.insert("method".into(), name(&ask.method));
        if let Some(tool) = &ask.tool {
            entry.insert("tool".into(), name(tool));
            let whole = held && written_len(&ask.arguments) <= MAX_RECORDED;
            let arguments = if whole {
                ask.arguments.clone()
            } else {
                summary(&ask.arguments)
            };
            entry.insert("arguments".into(), arguments);
        }
        match &verdict {
            Ok(grant) => {
                entry.insert("decision".into(), "allowed".into());
                entry.insert("grant".into(), grant.ids.clone().into());
            }
            Err(why) => {
                entry.insert("decision".into(), "refused".into());
                entry.insert("reason".into(), why.as_str().into());
            }
        }
        match self.audit.record(entry) {
            Ok(()) => verdict,
            Err(e) => {
                // It was charged, and now it will not run.
                if let (Ok(grant), Some(_)) = (&verdict, &ask.tool) {
                    let _ = lock(&self.ledger).refund(&Self::budget_keys(grant));
                }
                Err(format!("the worker's record could not be written: {e}"))
            }
        }
    }

    /// Decides one request and records the decision.
    fn judge(&self, ask: &Ask) -> Result<Arc<Grant>, String> {
        let held = self.held(&ask.peer, ask.token.as_deref());
        let verdict = match (&held, &ask.veto) {
            (Err(why), _) => Err(why.clone()),
            (Ok(_), Some(veto)) => Err(veto.clone()),
            (Ok(grant), None) => self
                .decide(grant, ask.tool.as_deref(), &ask.arguments)
                .map(|()| grant.clone()),
        };
        self.record(ask, held.is_ok(), verdict)
    }

    /// `judge`, off the threads that carry conversations: it reads and
    /// writes files, and a grant's checks may take a while.
    async fn rule(self: &Arc<Self>, ask: Ask) -> (Result<Arc<Grant>, String>, Ask) {
        let gate = self.clone();
        let judged = tokio::task::spawn_blocking(move || {
            let verdict = gate.judge(&ask);
            (verdict, ask)
        });
        judged.await.unwrap_or_else(|_| {
            let why = "the grant could not be checked".to_owned();
            (Err(why), Ask::default())
        })
    }

    /// Serves one MCP conversation with `peer`, whose key the transport has
    /// already authenticated. Returns when the caller has finished and
    /// everything it asked for is answered, or when the caller has been
    /// silent for too long.
    pub async fn session<R, W>(self: Arc<Self>, peer: String, reader: R, writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (events, mut inbox) = mpsc::channel(64);
        // Room for one line: with the one being read and the one being
        // handled, that is all of a caller's requests the gate holds.
        let (lines, mut caller) = mpsc::channel(1);
        // Stopped when the session ends, so that the caller's stream is
        // let go of then and not at the next line it sends.
        let _caller = StopOnDrop(pump(reader, lines, self.config.max_request, true, |r| r));
        let mut session = Session {
            gate: self,
            peer,
            events,
            out: writer,
            server: None,
            next: 0,
            pending: HashMap::new(),
            tasks: HashMap::new(),
            caller_open: true,
            proven: false,
            initialized: false,
            touched: Instant::now(),
        };
        let outcome = session.run(&mut caller, &mut inbox).await;
        // Stops the models and the server, however the session ended.
        session.tasks.clear();
        session.server = None;
        let _ = timeout(Duration::from_secs(5), session.out.shutdown()).await;
        outcome
    }

    /// Runs one tool call as `peer` under `token`, exactly as if it had
    /// arrived on a connection. This is how a task that came by letter runs.
    pub async fn call_once(
        self: &Arc<Self>,
        peer: &str,
        token: &str,
        tool: &str,
        arguments: Value,
    ) -> Result<Value> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        let (far_read, far_write) = tokio::io::split(far);
        let session = tokio::spawn(self.clone().session(peer.to_owned(), far_read, far_write));
        let (near_read, near_write) = tokio::io::split(near);
        let mut remote = Remote::new(near_read, near_write, Some(token.to_owned()));
        // The session holds a call to the server and a task for the model
        // to their own limits. This is for whatever those do not cover.
        let limit = self
            .limits
            .call
            .saturating_add(self.config.brain_timeout)
            .saturating_add(Duration::from_secs(30));
        let Ok(result) = timeout(limit, remote.call(tool, arguments)).await else {
            session.abort();
            bail!("the call to {tool:?} was not answered within {limit:?}");
        };
        drop(remote);
        session.await??;
        result
    }
}

struct StopOnDrop(JoinHandle<()>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads lines from `reader` into a channel until it ends.
///
/// With `hold`, room in the channel is taken before a line is read, so
/// that no line is held here while the session is busy with another.
/// That suits a channel with one reader of its own. On a channel shared
/// by many, a reader waiting for a line would keep the others out.
fn pump<R, T>(
    reader: R,
    lines: mpsc::Sender<T>,
    max: usize,
    hold: bool,
    wrap: impl Fn(Read) -> T + Send + 'static,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    T: Send + 'static,
{
    tokio::spawn(async move {
        let mut reader = BufReader::new(reader);
        let mut buf = Vec::new();
        loop {
            let room = if hold {
                match lines.reserve().await {
                    Ok(room) => Some(room),
                    Err(_) => break,
                }
            } else {
                None
            };
            let read = match read_line(&mut reader, &mut buf, max).await {
                Ok(Some(line)) => Read::Line(line),
                Ok(None) => Read::End,
                // A line over the limit, or one that is not text, has
                // been skipped, and the next can still be read.
                Err(e) if too_long(&e) => Read::TooLong,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Read::Garbled,
                Err(_) => Read::Lost,
            };
            let last = matches!(read, Read::End | Read::Lost);
            match room {
                Some(room) => {
                    room.send(wrap(read));
                }
                None => {
                    if lines.send(wrap(read)).await.is_err() {
                        break;
                    }
                }
            }
            if last {
                break;
            }
        }
    })
}

/// A line from the server, or never if there is no server.
async fn server_line(lines: Option<&mut mpsc::Receiver<Read>>) -> Read {
    match lines {
        Some(lines) => lines.recv().await.unwrap_or(Read::End),
        None => std::future::pending().await,
    }
}

fn task_tool() -> Value {
    json!({
        "name": "task",
        "description": "Hands a whole task to this worker's own model. The model may use \
                        only the tools your grant covers, and its calls count against your budget. \
                        Files and earlier conversation go in \"content\" as MCP content blocks \
                        (text, image, audio, resource); files the model makes come back the same way.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {"type": "string"},
                "content": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["prompt"],
        },
    })
}

/// Takes the grant out of a request, along with anything under the key the
/// gate itself fills in.
fn take_grant(msg: &mut Map<String, Value>) -> Option<String> {
    let meta = msg.get_mut("params")?.get_mut("_meta")?.as_object_mut()?;
    meta.remove(PEER_META);
    match meta.remove(GRANT_META) {
        Some(Value::String(token)) => Some(token),
        _ => None,
    }
}

fn via(origin: &Origin) -> &'static str {
    match origin {
        Origin::Caller => "caller",
        Origin::Brain { .. } => "task",
    }
}

impl<W: AsyncWrite + Unpin> Session<W> {
    async fn run(
        &mut self,
        caller: &mut mpsc::Receiver<Read>,
        inbox: &mut mpsc::Receiver<Event>,
    ) -> Result<()> {
        while !self.finished() {
            // A caller with much under way, or whose requests the server
            // has yet to read, is not read from: it waits, and the gate
            // holds no more of what it sends.
            let backlog = self.server.as_ref().map(|s| s.backlog.clone());
            let waiting = backlog
                .as_ref()
                .is_some_and(|b| b.bytes.load(Ordering::Relaxed) > BACKLOG);
            let busy = self.pending.len() + self.tasks.len() >= MAX_IN_FLIGHT;
            let listen = self.caller_open && !waiting && !busy;
            let wake = self.wake();
            let next = {
                let lines = self.server.as_mut().map(|s| &mut s.lines);
                tokio::select! {
                    biased;
                    read = server_line(lines) => Next::Server(read),
                    Some(event) = inbox.recv() => Next::Event(event),
                    read = caller.recv(), if listen => Next::Caller(read.unwrap_or(Read::End)),
                    () = async {
                        match &backlog {
                            Some(backlog) => backlog.drained.notified().await,
                            None => std::future::pending().await,
                        }
                    }, if waiting => Next::Look,
                    () = tokio::time::sleep_until(wake) => Next::Look,
                }
            };
            match next {
                Next::Server(Read::Line(line)) => self.answer(&line).await?,
                Next::Server(Read::TooLong) => {
                    // An answer over the limit cannot be pinned on one
                    // request, so everything waiting is told.
                    let max = self.gate.config.max_result;
                    eprintln!(
                        "plink: an answer longer than {max} bytes was dropped (--max-result-mb)"
                    );
                    let why =
                        format!("the answer was longer than the {max} bytes this worker passes on");
                    self.fail_all(&why).await?
                }
                Next::Server(Read::Garbled) => {
                    self.fail_all("the server behind the gate answered with something unreadable")
                        .await?
                }
                Next::Server(Read::End | Read::Lost) => {
                    self.fail_all("the server behind the gate stopped").await?;
                    break;
                }
                Next::Caller(Read::Line(line)) => {
                    self.touched = Instant::now();
                    self.request(Origin::Caller, &line).await?
                }
                Next::Caller(Read::TooLong) => self.too_long(&Origin::Caller).await?,
                Next::Caller(Read::Garbled) => {
                    let why = "REFUSED: a request that is not UTF-8";
                    self.error(&Origin::Caller, Value::Null, -32700, why)
                        .await?
                }
                Next::Caller(Read::End) => self.caller_open = false,
                // Nobody is left to answer, so nothing more is done or
                // charged on the caller's account.
                Next::Caller(Read::Lost) => break,
                Next::Event(Event::BrainOpen { task, conn, tx }) => {
                    if let Some(task) = self.tasks.get_mut(&task) {
                        task.conns.insert(
                            conn,
                            Conn {
                                tx,
                                open: true,
                                pending: 0,
                            },
                        );
                    }
                }
                Next::Event(Event::Brain { task, conn, read }) => {
                    let origin = Origin::Brain { task, conn };
                    match read {
                        Read::Line(line) => self.request(origin, &line).await?,
                        Read::TooLong => self.too_long(&origin).await?,
                        Read::Garbled => {
                            let why = "REFUSED: a request that is not UTF-8";
                            self.error(&origin, Value::Null, -32700, why).await?
                        }
                        Read::End | Read::Lost => {
                            if let Some(c) = self.conn(task, conn) {
                                c.open = false;
                            }
                            self.settle(task, conn);
                        }
                    }
                }
                Next::Event(Event::BrainDone { task, result }) => {
                    self.finish_task(task, result).await?
                }
                Next::Look => {
                    if self.overdue().await? {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    /// The caller has closed its side and has nothing left to be told.
    fn finished(&self) -> bool {
        !self.caller_open
            && self.tasks.is_empty()
            && self.pending.values().all(|p| p.origin != Origin::Caller)
    }

    /// With nothing under way, when the caller has been silent too long.
    fn idle_at(&self) -> Option<Instant> {
        let limits = &self.gate.limits;
        let wait = if self.proven {
            limits.idle
        } else {
            limits.unproven
        };
        (self.pending.is_empty() && self.tasks.is_empty()).then(|| after(self.touched, wait))
    }

    /// When the session next has a time limit to look at.
    fn wake(&self) -> Instant {
        let due = self.pending.values().map(|p| p.due).min();
        [due, self.idle_at()]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or_else(|| after(Instant::now(), Duration::from_secs(60 * 60)))
    }

    /// Acts on the time limits that have come. `true` when the caller has
    /// been silent for so long that the session is over.
    async fn overdue(&mut self) -> Result<bool> {
        let now = Instant::now();
        if self.pending.values().any(|p| p.due <= now) {
            // A server that has stopped answering is not asked again: the
            // next request that is allowed starts another.
            let limit = self.gate.limits.call;
            eprintln!(
                "plink: the server behind the gate did not answer within {limit:?} and was stopped"
            );
            self.server = None;
            let why = format!("the server behind the gate did not answer within {limit:?}");
            self.fail_all(&why).await?;
            self.touched = Instant::now();
            return Ok(false);
        }
        Ok(self.idle_at().is_some_and(|at| at <= now))
    }

    fn conn(&mut self, task: u64, conn: u64) -> Option<&mut Conn> {
        self.tasks.get_mut(&task)?.conns.get_mut(&conn)
    }

    /// Closes a model's connection once it has stopped asking and has been
    /// told everything.
    fn settle(&mut self, task: u64, conn: u64) {
        if self
            .conn(task, conn)
            .is_some_and(|c| !c.open && c.pending == 0)
            && let Some(task) = self.tasks.get_mut(&task)
        {
            task.conns.remove(&conn);
        }
    }

    /// Notes that a request from `origin` is no longer waiting.
    fn answered(&mut self, origin: &Origin) {
        if let Origin::Brain { task, conn } = *origin {
            if let Some(c) = self.conn(task, conn) {
                c.pending = c.pending.saturating_sub(1);
            }
            self.settle(task, conn);
        }
    }

    async fn send(&mut self, to: &Origin, msg: Value) -> Result<()> {
        let line = msg.to_string();
        match to {
            Origin::Caller => {
                // A caller that asks and does not read is not waited on
                // for ever.
                let limit = self.gate.limits.call;
                match timeout(limit, write_line(&mut self.out, &line)).await {
                    Ok(sent) => sent.context("the caller went away"),
                    Err(_) => bail!("the caller took no answer for {limit:?}"),
                }
            }
            Origin::Brain { task, conn } => {
                // A model that does not read its answers loses them.
                if let Some(c) = self.conn(*task, *conn) {
                    let _ = c.tx.try_send(line);
                }
                Ok(())
            }
        }
    }

    async fn reply(&mut self, to: &Origin, id: Value, result: Value) -> Result<()> {
        self.send(to, json!({"jsonrpc": "2.0", "id": id, "result": result}))
            .await
    }

    async fn error(&mut self, to: &Origin, id: Value, code: i64, message: &str) -> Result<()> {
        let error = json!({"code": code, "message": message});
        self.send(to, json!({"jsonrpc": "2.0", "id": id, "error": error}))
            .await
    }

    async fn too_long(&mut self, origin: &Origin) -> Result<()> {
        let max = match origin {
            Origin::Caller => self.gate.config.max_request,
            Origin::Brain { .. } => MAX_BRAIN_REQUEST,
        };
        let why = format!("REFUSED: a request longer than {max} bytes");
        self.error(origin, Value::Null, -32600, &why).await
    }

    /// Tells everyone waiting on the server that no answer is coming.
    async fn fail_all(&mut self, why: &str) -> Result<()> {
        let waiting: Vec<Pending> = self.pending.drain().map(|(_, p)| p).collect();
        for pending in waiting {
            self.error(&pending.origin, pending.id, FAILED, why).await?;
            self.answered(&pending.origin);
        }
        Ok(())
    }

    /// Starts the server behind the gate. Only a request that has been
    /// allowed comes this far.
    fn start(&self) -> Result<Server> {
        let config = &self.gate.config;
        let (command, args) = config.server.split_first().context("no server command")?;
        // The child is killed when the session lets go of it.
        let mut child = Command::new(command)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {command}"))?;
        let mut stdin = child.stdin.take().context("the server has no stdin")?;
        let stdout = child.stdout.take().context("the server has no stdout")?;
        let (tx, lines) = mpsc::channel(1);
        let reader = pump(stdout, tx, config.max_result, true, |r| r);
        let (queue, mut queued) = mpsc::unbounded_channel::<String>();
        let backlog = Arc::new(Backlog::default());
        let behind = backlog.clone();
        let writer = tokio::spawn(async move {
            while let Some(line) = queued.recv().await {
                let sent = write_line(&mut stdin, &line).await;
                behind.bytes.fetch_sub(line.len(), Ordering::Relaxed);
                behind.drained.notify_one();
                if sent.is_err() {
                    break;
                }
            }
        });
        Ok(Server {
            _child: child,
            stdin: queue,
            lines,
            backlog,
            _reader: StopOnDrop(reader),
            _writer: StopOnDrop(writer),
        })
    }

    /// Queues one line for the server, starting it if need be.
    fn queue(&mut self, line: String) -> Result<()> {
        let server = match self.server.take() {
            Some(server) => server,
            None => self.start()?,
        };
        let server = self.server.insert(server);
        server
            .backlog
            .bytes
            .fetch_add(line.len(), Ordering::Relaxed);
        // If the server has gone, its closed output says so next.
        let _ = server.stdin.send(line);
        Ok(())
    }

    /// Handles one line from the caller or from a worker's model.
    async fn request(&mut self, origin: Origin, line: &str) -> Result<()> {
        let mut msg = match strict::parse(line) {
            Ok(Value::Object(msg)) => msg,
            Ok(_) => {
                return self
                    .error(&origin, Value::Null, -32600, "not a request")
                    .await;
            }
            Err(e) => {
                let why = format!("REFUSED: {e}");
                return self.error(&origin, Value::Null, -32700, &why).await;
            }
        };
        let Some(method) = msg.get("method").and_then(Value::as_str).map(str::to_owned) else {
            return Ok(()); // callers do not send answers
        };
        let presented = take_grant(&mut msg);
        let token = match &origin {
            Origin::Caller => presented,
            Origin::Brain { task, .. } => self.tasks.get(task).and_then(|t| t.token.clone()),
        };
        let Some(id) = msg.get("id").cloned() else {
            return self.notification(&origin, &method, token, &msg).await;
        };
        if !(id.is_string() || id.is_number()) {
            return self
                .error(&origin, Value::Null, -32600, "not a request")
                .await;
        }
        // The caller is held back by not being read. A model is told.
        if origin != Origin::Caller && self.pending.len() >= 2 * MAX_IN_FLIGHT {
            let why = "REFUSED: too many requests are waiting for an answer";
            return self.error(&origin, id, FAILED, why).await;
        }

        if method == "tools/call" {
            return self.call(origin, id, token, msg).await;
        }
        let passed = PASSED.contains(&method.as_str());
        let ask = Ask {
            peer: self.peer.clone(),
            via: via(&origin),
            method: method.clone(),
            token,
            tool: None,
            arguments: json!({}),
            veto: (!passed).then(|| "plink does not pass this method".to_owned()),
        };
        match self.gate.rule(ask).await.0 {
            Ok(_) => {
                self.proven = true;
                self.forward(origin, id, msg, method == "tools/list")
            }
            Err(why) => {
                let code = if passed { REFUSED } else { -32601 };
                self.error(&origin, id, code, &format!("REFUSED: {why}"))
                    .await
            }
        }
    }

    async fn call(
        &mut self,
        origin: Origin,
        id: Value,
        token: Option<String>,
        mut msg: Map<String, Value>,
    ) -> Result<()> {
        let name = msg
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str);
        let Some(tool) = name.map(str::to_owned) else {
            return self
                .error(&origin, id, -32602, "tools/call needs a tool name")
                .await;
        };
        // Taken out, not copied: they may be as long as a request may be.
        let arguments = msg
            .get_mut("params")
            .and_then(|p| p.get_mut("arguments"))
            .map_or_else(|| json!({}), Value::take);
        let brain = self.gate.config.brain.clone().filter(|_| tool == "task");

        // What is wrong with a task whatever the grant says. It is found
        // before the grant is charged for a task that will not run.
        let mut blocks = Vec::new();
        let veto = if brain.is_none() {
            None
        } else if origin != Origin::Caller {
            Some("a task cannot start another task".to_owned())
        } else if !arguments["prompt"].is_string() {
            Some("task needs a string \"prompt\"".to_owned())
        } else {
            match content_blocks(&arguments) {
                Ok(read) => {
                    blocks = read;
                    None
                }
                Err(why) => Some(why),
            }
        };
        let ask = Ask {
            peer: self.peer.clone(),
            via: via(&origin),
            method: "tools/call".to_owned(),
            token,
            tool: Some(tool),
            arguments,
            veto,
        };
        let (verdict, ask) = self.gate.rule(ask).await;
        if let Err(why) = verdict {
            // Refused as a tool result, so the caller's model reads why.
            let result = text_result(&format!("REFUSED: {why}"), true);
            return self.reply(&origin, id, result).await;
        }
        self.proven = true;
        if let Some(brain) = brain {
            let prompt = ask.arguments["prompt"].as_str().unwrap_or_default();
            self.start_task(id, ask.token, brain, prompt.to_owned(), blocks);
            return Ok(());
        }
        if let Some(Value::Object(params)) = msg.get_mut("params") {
            params.insert("arguments".into(), ask.arguments);
            // A model's request need not have an object here, or anything.
            let meta = params.entry("_meta").or_insert_with(|| json!({}));
            if !meta.is_object() {
                *meta = json!({});
            }
            meta[PEER_META] = self.peer.as_str().into();
        }
        self.forward(origin, id, msg, false)
    }

    /// Handles a message that wants no answer. What reaches the server is
    /// written by the gate: nothing of the sender's own is passed on.
    async fn notification(
        &mut self,
        origin: &Origin,
        method: &str,
        token: Option<String>,
        msg: &Map<String, Value>,
    ) -> Result<()> {
        match method {
            "notifications/initialized" => {
                if self.initialized {
                    return Ok(());
                }
                // As for a request: no grant, no server.
                let (gate, peer) = (self.gate.clone(), self.peer.clone());
                let held = move || gate.held(&peer, token.as_deref()).is_ok();
                if !tokio::task::spawn_blocking(held).await.unwrap_or(false) {
                    return Ok(());
                }
                self.initialized = true;
                self.proven = true;
                let ready = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
                self.queue(ready.to_string())
            }
            "notifications/cancelled" => {
                let theirs = msg.get("params").and_then(|p| p.get("requestId"));
                let Some(theirs) = theirs else { return Ok(()) };
                // A cancelled task stops the worker's model; no answer follows.
                let task = self
                    .tasks
                    .iter()
                    .find(|(_, t)| t.id == *theirs)
                    .map(|(k, _)| *k);
                if let (Some(task), Origin::Caller) = (task, origin) {
                    self.tasks.remove(&task);
                    return Ok(());
                }
                // The caller names its own request ID; the server knows the gate's.
                let ours = self
                    .pending
                    .iter()
                    .find(|(_, p)| p.origin == *origin && p.id == *theirs);
                let Some((&ours, _)) = ours else {
                    return Ok(());
                };
                let cancel = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": ours},
                });
                self.queue(cancel.to_string())
            }
            _ => Ok(()),
        }
    }

    /// Passes a request to the server under an ID of the gate's own, so
    /// that the caller's requests and a model's cannot be confused.
    fn forward(
        &mut self,
        origin: Origin,
        id: Value,
        mut msg: Map<String, Value>,
        list: bool,
    ) -> Result<()> {
        self.next += 1;
        msg.insert("id".into(), self.next.into());
        self.queue(Value::Object(msg).to_string())?;
        if let Origin::Brain { task, conn } = origin
            && let Some(c) = self.conn(task, conn)
        {
            c.pending += 1;
        }
        let due = after(Instant::now(), self.gate.limits.call);
        let pending = Pending {
            origin,
            id,
            list,
            due,
        };
        self.pending.insert(self.next, pending);
        Ok(())
    }

    /// Handles one line from the MCP server.
    async fn answer(&mut self, line: &str) -> Result<()> {
        let Ok(Value::Object(mut msg)) = serde_json::from_str::<Value>(line) else {
            return Ok(());
        };
        if msg.contains_key("method") {
            let Some(id) = msg.get("id") else {
                // A notification about a request in flight.
                return self.send(&Origin::Caller, Value::Object(msg)).await;
            };
            // Older revisions let a server ask its client things. plink
            // carries no such requests.
            let error =
                json!({"code": -32601, "message": "plink carries no requests from a server"});
            let refusal = json!({"jsonrpc": "2.0", "id": id, "error": error});
            return self.queue(refusal.to_string());
        }
        let Some(pending) = msg
            .get("id")
            .and_then(Value::as_u64)
            .and_then(|id| self.pending.remove(&id))
        else {
            return Ok(());
        };
        msg.insert("id".into(), pending.id);
        if pending.list
            && self.gate.config.brain.is_some()
            && let Some(tools) = msg.get_mut("result").and_then(|r| r.get_mut("tools"))
            && let Some(tools) = tools.as_array_mut()
        {
            tools.push(task_tool());
        }
        self.touched = Instant::now();
        self.send(&pending.origin, Value::Object(msg)).await?;
        self.answered(&pending.origin);
        Ok(())
    }

    fn start_task(
        &mut self,
        id: Value,
        token: Option<String>,
        brain: Vec<String>,
        prompt: String,
        blocks: Vec<Block>,
    ) {
        self.next += 1;
        let task = self.next;
        let limit = self.gate.config.brain_timeout;
        let sandbox = self.gate.config.sandbox.clone();
        let events = self.events.clone();
        let run = tokio::spawn(async move {
            let result = brain_run(task, &brain, &sandbox, prompt, blocks, limit, &events)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = events.send(Event::BrainDone { task, result }).await;
        });
        let conns = HashMap::new();
        self.tasks.insert(
            task,
            Task {
                id,
                token,
                conns,
                _run: StopOnDrop(run),
            },
        );
    }

    async fn finish_task(&mut self, task: u64, result: Result<Vec<Value>, String>) -> Result<()> {
        let Some(task) = self.tasks.remove(&task) else {
            return Ok(());
        };
        let result = match result {
            Ok(content) => json!({"content": content, "isError": false, "resultType": "complete"}),
            Err(why) => text_result(&format!("the task failed: {why}"), true),
        };
        self.touched = Instant::now();
        self.reply(&Origin::Caller, task.id, result).await
    }
}

/// A directory only this user can enter, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let name = format!("plink-{}", hex::encode(rand::random::<[u8; 8]>()));
        // In full, because the model is confined by path.
        let path = std::env::temp_dir().canonicalize()?.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

/// Makes every directory under `dir` one its owner can empty again. Links
/// are left alone.
fn unlock(dir: &Path) {
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            unlock(&entry.path());
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // The model is stopped by now. It may have left a directory that
        // cannot be entered, and what it started may have been writing
        // as it died: so a second try, after undoing the first.
        let mut removed = std::fs::remove_dir_all(&self.0);
        if removed.is_err() {
            unlock(&self.0);
            removed = std::fs::remove_dir_all(&self.0);
        }
        if let Err(e) = removed {
            eprintln!(
                "plink: could not remove {}, which holds what a caller sent with a task: {e}",
                self.0.display()
            );
        }
    }
}

/// The file ending for a media type the caller sent. The name of a file
/// is never the caller's to choose.
fn ending(kind: &str) -> &'static str {
    match kind {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "application/pdf" => "pdf",
        "application/json" => "json",
        "text/markdown" => "md",
        "text/csv" => "csv",
        "audio/wav" => "wav",
        "audio/mpeg" => "mp3",
        k if k.starts_with("text/") => "txt",
        _ => "bin",
    }
}

/// A file the model left to be sent back, as an MCP content block.
fn block_of(name: &str, bytes: Vec<u8>) -> Value {
    use base64::Engine;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let ext = name
        .rsplit_once('.')
        .map_or("", |(_, e)| e)
        .to_ascii_lowercase();
    let (kind, media) = match ext.as_str() {
        "png" => ("image", "image/png"),
        "jpg" | "jpeg" => ("image", "image/jpeg"),
        "gif" => ("image", "image/gif"),
        "webp" => ("image", "image/webp"),
        "wav" => ("audio", "audio/wav"),
        "mp3" => ("audio", "audio/mpeg"),
        "pdf" => ("resource", "application/pdf"),
        "json" => ("resource", "application/json"),
        "md" => ("resource", "text/markdown"),
        "csv" => ("resource", "text/csv"),
        "txt" => ("resource", "text/plain"),
        _ => ("resource", "application/octet-stream"),
    };
    if kind != "resource" {
        return json!({"type": kind, "mimeType": media, "data": b64(&bytes)});
    }
    let uri = format!("file:///out/{name}");
    let resource = match String::from_utf8(bytes) {
        Ok(text) if media != "application/pdf" => {
            json!({"uri": uri, "mimeType": media, "text": text})
        }
        Ok(text) => json!({"uri": uri, "mimeType": media, "blob": b64(text.as_bytes())}),
        Err(e) => json!({"uri": uri, "mimeType": media, "blob": b64(e.as_bytes())}),
    };
    json!({"type": "resource", "resource": resource})
}

/// Opens `name` in `dir` itself: not what a link of that name points to,
/// and without waiting on a pipe that nobody writes to.
fn open_at(dir: &File, name: &CStr, flags: libc::c_int) -> std::io::Result<File> {
    let flags = flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `name` is a C string that outlives the call.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the descriptor was just opened and is nobody else's.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// The plain names in an open directory, in order.
fn plain_names(dir: File) -> Result<Vec<CString>> {
    let fd = dir.into_raw_fd();
    // SAFETY: the descriptor is open and ours. On success the stream owns
    // it and closedir closes it.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let e = std::io::Error::last_os_error();
        // SAFETY: on failure the descriptor is still ours to close.
        drop(unsafe { File::from_raw_fd(fd) });
        return Err(e.into());
    }
    let mut names = Vec::new();
    let mut over = false;
    loop {
        // SAFETY: the stream is open and used by this thread alone.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: the entry is valid until the next readdir, and its name
        // ends in a zero byte.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        let plain = !bytes.is_empty()
            && bytes.len() <= 100
            && bytes[0] != b'.'
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b));
        if plain {
            if names.len() == MAX_LISTED {
                over = true;
                break;
            }
            names.push(name.to_owned());
        }
    }
    // SAFETY: the stream is open and not used again.
    unsafe { libc::closedir(stream) };
    ensure!(
        !over,
        "the model left more than {MAX_LISTED} things in out/"
    );
    names.sort();
    Ok(names)
}

/// The files the model left in `out`, in order of name. `work` is the
/// directory the model started in, as the gate opened it before the model
/// ran.
///
/// The model could do as it liked in there, so nothing is reached by
/// name: `out` is opened inside `work` and each file inside `out`, never
/// through a link, and what is opened is looked at before it is read.
/// Only plain files with plain names count.
fn collect_out(work: &File) -> Result<Vec<Value>> {
    let out = open_at(work, c"out", libc::O_DIRECTORY)
        .context("out/ is no longer the directory the model was given")?;
    let mut files = Vec::new();
    for name in plain_names(out.try_clone()?)? {
        let file = match open_at(&out, &name, 0) {
            Ok(file) => file,
            // A link, a socket, or something that has gone since.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ELOOP | libc::ENXIO | libc::ENOENT)
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e).context("opening a file the model left"),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            continue;
        }
        ensure!(files.len() < 16, "the model left more than 16 files");
        files.push((name, file, meta.len()));
    }
    let over = || anyhow!("the model left more than {MAX_TASK_OUT} bytes of files");
    let mut left = MAX_TASK_OUT as u64;
    let mut blocks = Vec::new();
    for (name, file, len) in files {
        if len > left {
            return Err(over());
        }
        // The length was a moment ago; the read is bounded whatever it
        // is by now.
        let mut bytes = Vec::with_capacity(len as usize);
        file.take(left + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > left {
            return Err(over());
        }
        left -= bytes.len() as u64;
        blocks.push(block_of(&name.to_string_lossy(), bytes));
    }
    Ok(blocks)
}

/// Shows the operator what a model wrote to its standard error, a little
/// of it and with nothing in it that a terminal would act on. The rest is
/// read and dropped, so that the model is not left waiting.
fn log_model(stderr: ChildStderr) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        let mut buf = Vec::new();
        let mut left = MAX_MODEL_LOG;
        loop {
            let line = match read_line(&mut reader, &mut buf, 1024).await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
                Err(_) => break,
            };
            if left == 0 {
                continue;
            }
            let shown: String = line
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            eprintln!("plink: the worker's model: {shown}");
            left = left.saturating_sub(line.len() + 1);
            if left == 0 {
                eprintln!("plink: the worker's model wrote more, which is not shown");
            }
        }
    });
}

/// Runs the worker's model on one task: the prompt on its standard input,
/// its answer on its standard output, and `PLINK_MCP_SOCKET` naming a
/// socket that speaks MCP and leads back to the gate.
///
/// The model starts in an empty directory of its own. What the caller
/// attached is in `in/`, named by the gate; what the model leaves in
/// `out/` goes back with its answer.
async fn brain_run(
    task: u64,
    command: &[String],
    sandbox: &Sandbox,
    mut prompt: String,
    blocks: Vec<Block>,
    limit: Duration,
    events: &mpsc::Sender<Event>,
) -> Result<Vec<Value>> {
    let scratch = Scratch::new()?;
    let socket = scratch.0.join("mcp.sock");
    let listener = UnixListener::bind(&socket)?;
    let work = scratch.0.join("work");
    std::fs::create_dir_all(work.join("in"))?;
    std::fs::create_dir(work.join("out"))?;
    // Opened now, while it is certainly the directory just made. What the
    // model leaves is looked for from here and not by name.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&work)?;
    if !blocks.is_empty() {
        prompt.push_str("\n\nAttached, in the directory you start in:\n");
    }
    for (i, block) in blocks.iter().enumerate() {
        let name = format!("in/{:02}.{}", i + 1, ending(&block.kind));
        std::fs::write(work.join(&name), &block.bytes)?;
        prompt.push_str(&format!(
            "- {name} ({}, {} bytes)\n",
            block.kind,
            block.bytes.len()
        ));
    }
    drop(blocks);
    let (program, args) = command.split_first().context("no brain command")?;
    let mut command = sandbox.command(program, args, &work);
    command
        .env("PLINK_MCP_SOCKET", &socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Dropped when the task ends, however it ends, taking with it
    // whatever the model started.
    let mut running = sandbox
        .spawn(command, &scratch.0)
        .with_context(|| format!("starting {program}"))?;
    let child = &mut running.child;
    let mut stdin = child.stdin.take().context("the model has no stdin")?;
    let stdout = child.stdout.take().context("the model has no stdout")?;
    if let Some(stderr) = child.stderr.take() {
        log_model(stderr);
    }
    // A model that never reads its prompt is its own business, and is
    // not waited on.
    let _feed = StopOnDrop(tokio::spawn(async move {
        let _ = stdin.write_all(prompt.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }));

    let accept = async {
        let mut conn = 0;
        while let Ok((stream, _)) = listener.accept().await {
            conn += 1;
            let (read, mut write) = stream.into_split();
            let (tx, mut answers) = mpsc::channel::<String>(64);
            if events
                .send(Event::BrainOpen { task, conn, tx })
                .await
                .is_err()
            {
                break;
            }
            tokio::spawn(async move {
                while let Some(line) = answers.recv().await {
                    if write_line(&mut write, &line).await.is_err() {
                        break;
                    }
                }
                let _ = write.shutdown().await;
            });
            let wrap = move |read| Event::Brain { task, conn, read };
            pump(read, events.clone(), MAX_BRAIN_REQUEST, false, wrap);
        }
    };
    let work = async {
        // One byte more than is taken, so that an answer over the limit
        // is known for what it is and not cut short or waited out.
        let mut answer = Vec::new();
        let mut stdout = stdout.take(MAX_ANSWER + 1);
        stdout
            .read_to_end(&mut answer)
            .await
            .context("reading the model's answer")?;
        drop(stdout);
        ensure!(
            answer.len() as u64 <= MAX_ANSWER,
            "the worker's model answered with more than {MAX_ANSWER} bytes"
        );
        let answer = String::from_utf8(answer)
            .ok()
            .context("the worker's model answered with something that is not text")?;
        // Whatever the model started is stopped before its files are read.
        let status = running.finished().await?;
        ensure!(status.success(), "the worker's model stopped with {status}");
        let files = tokio::task::spawn_blocking(move || collect_out(&held))
            .await
            .context("collecting what the model left")??;
        let mut content = vec![json!({"type": "text", "text": answer.trim_end()})];
        content.extend(files);
        Ok(content)
    };
    tokio::select! {
        done = timeout(limit, work) => {
            done.map_err(|_| anyhow!("the worker's model took longer than {limit:?}"))?
        }
        () = accept => Err(anyhow!("the task's socket closed")),
    }
}
