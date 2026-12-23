//! The gate: the one part of plink that is not somebody else's protocol.
//!
//! A session is one MCP conversation with one caller. The gate reads each
//! request, checks it against the grant presented with it, and passes what
//! is allowed to the MCP server it wraps. A request that is not allowed
//! never reaches the server.

use std::collections::HashMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use biscuit_auth::PublicKey;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::process::{ChildStdin, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::audit::Audit;
use crate::brain::Sandbox;
use crate::client::Remote;
use crate::grant::{Block, Call, Grant, content_blocks};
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
/// JSON-RPC error code for a request the gate refuses outright.
const REFUSED: i64 = -32001;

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

pub struct Gate {
    config: Config,
    ledger: Mutex<Ledger>,
    grants: Mutex<HashMap<[u8; 32], Arc<Grant>>>,
    audit: Audit,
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

enum Event {
    /// A line from the caller; `None` when the caller has finished.
    Caller(Option<String>),
    /// A request over the size limit, already thrown away.
    TooLong(Origin),
    /// A line from the MCP server; `None` when it has gone.
    Server(Option<String>),
    BrainOpen {
        task: u64,
        conn: u64,
        tx: mpsc::Sender<String>,
    },
    Brain {
        task: u64,
        conn: u64,
        line: Option<String>,
    },
    BrainDone {
        task: u64,
        result: Result<Vec<Value>, String>,
    },
}

/// A request passed to the server and not yet answered.
struct Pending {
    origin: Origin,
    /// The ID the request arrived with. The server sees one of the gate's.
    id: Value,
    list: bool,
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
    run: JoinHandle<()>,
}

struct Session<W> {
    gate: Arc<Gate>,
    peer: String,
    events: mpsc::Sender<Event>,
    out: W,
    server: ChildStdin,
    next: u64,
    pending: HashMap<u64, Pending>,
    tasks: HashMap<u64, Task>,
    caller_open: bool,
}

impl Gate {
    pub fn open(config: Config) -> Result<Arc<Self>> {
        ensure!(!config.server.is_empty(), "no MCP server command was given");
        std::fs::create_dir_all(&config.dir)?;
        Ok(Arc::new(Self {
            ledger: Mutex::new(Ledger::open(&config.dir)?),
            grants: Mutex::new(HashMap::new()),
            audit: Audit::open(&config.dir.join("audit.jsonl"))?,
            config,
        }))
    }

    /// The verified grant for a token. Only the signatures and the chain of
    /// holders are remembered; everything that can change is checked on
    /// every call.
    fn grant(&self, token: &str) -> Result<Arc<Grant>, String> {
        let key: [u8; 32] = Sha256::digest(token).into();
        let mut grants = self.grants.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(grant) = grants.get(&key) {
            return Ok(grant.clone());
        }
        let grant = Grant::verify(token, &self.config.owners).map_err(|e| format!("{e:#}"))?;
        let grant = Arc::new(grant);
        if grants.len() >= CACHE {
            grants.clear();
        }
        grants.insert(key, grant.clone());
        Ok(grant)
    }

    /// Decides one request from `peer`. A tool call that is allowed is
    /// charged to the grant's budgets, on disk, before this returns.
    fn decide(
        &self,
        peer: &str,
        token: Option<&str>,
        tool: Option<&str>,
        arguments: &Value,
    ) -> Result<Arc<Grant>, String> {
        let grant = self.grant(token.ok_or("no grant was presented")?)?;
        if grant.holder.id != peer {
            return Err("the grant is held by another key".to_owned());
        }
        let revoked = ledger::revoked(&self.config.dir)
            .map_err(|e| format!("the revoked list could not be read: {e}"))?;
        if grant.ids.iter().any(|id| revoked.contains(id)) {
            return Err("the grant has been revoked".to_owned());
        }
        let mut ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        let spent = ledger.spent(grant.root(), &grant.budgets);
        grant.authorize(&Call {
            worker: &self.config.worker,
            tool,
            arguments,
            spent: &spent,
        })?;
        if tool.is_some() {
            ledger
                .charge(grant.root(), &grant.budgets)
                .map_err(|e| format!("the budget could not be recorded: {e}"))?;
        }
        Ok(grant)
    }

    /// Writes the decision to the worker's record. A decision that cannot
    /// be recorded becomes a refusal.
    fn record(
        &self,
        peer: &str,
        origin: &Origin,
        method: &str,
        call: Option<(&str, &Value)>,
        verdict: Result<Arc<Grant>, String>,
    ) -> Result<Arc<Grant>, String> {
        let mut entry = Map::new();
        entry.insert("peer".into(), peer.into());
        let via = if *origin == Origin::Caller {
            "caller"
        } else {
            "task"
        };
        entry.insert("via".into(), via.into());
        entry.insert("method".into(), method.into());
        if let Some((tool, arguments)) = call {
            entry.insert("tool".into(), tool.into());
            entry.insert("arguments".into(), arguments.clone());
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
            Err(e) => Err(format!("the worker's record could not be written: {e}")),
        }
    }

    /// Serves one MCP conversation with `peer`, whose key the transport has
    /// already authenticated. Returns when the caller has finished and
    /// everything it asked for is answered.
    pub async fn session<R, W>(self: Arc<Self>, peer: String, reader: R, writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (command, args) = self
            .config
            .server
            .split_first()
            .context("no server command")?;
        // The child is killed when this function returns, however it returns.
        let mut child = Command::new(command)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("starting {command}"))?;
        let server = child.stdin.take().context("the server has no stdin")?;
        let stdout = child.stdout.take().context("the server has no stdout")?;

        let (events, mut inbox) = mpsc::channel(256);
        // Stopped when the session ends, so that the caller's stream is
        // let go of then and not at the next line it sends.
        let max_result = self.config.max_result;
        let _caller = StopOnDrop(pump(
            reader,
            events.clone(),
            self.config.max_request,
            Event::Caller,
            || Some(Event::TooLong(Origin::Caller)),
        ));
        let _server = StopOnDrop(pump(
            stdout,
            events.clone(),
            max_result,
            Event::Server,
            || None,
        ));
        let mut session = Session {
            gate: self,
            peer,
            events,
            out: writer,
            server,
            next: 0,
            pending: HashMap::new(),
            tasks: HashMap::new(),
            caller_open: true,
        };
        let outcome = session.run(&mut inbox).await;
        for task in session.tasks.values() {
            task.run.abort();
        }
        let _ = session.out.shutdown().await;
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
        let result = remote.call(tool, arguments).await;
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

/// Reads lines from `reader` into the session's inbox until it ends.
fn pump<R>(
    reader: R,
    events: mpsc::Sender<Event>,
    max: usize,
    wrap: impl Fn(Option<String>) -> Event + Send + 'static,
    long: impl Fn() -> Option<Event> + Send + 'static,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut reader = BufReader::new(reader);
        let mut buf = Vec::new();
        loop {
            let (event, last) = match read_line(&mut reader, &mut buf, max).await {
                Ok(Some(line)) => (wrap(Some(line)), false),
                // A line over the limit has been skipped. Whoever sent a
                // request is told; an answer has nobody it can be pinned
                // on, so the stream ends as if it had closed.
                Err(e) if too_long(&e) => match long() {
                    Some(event) => (event, false),
                    None => {
                        eprintln!(
                            "plink: an answer longer than {max} bytes was dropped (--max-result-mb)"
                        );
                        (wrap(None), true)
                    }
                },
                Ok(None) | Err(_) => (wrap(None), true),
            };
            if events.send(event).await.is_err() || last {
                break;
            }
        }
    })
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

impl<W: AsyncWrite + Unpin> Session<W> {
    async fn run(&mut self, inbox: &mut mpsc::Receiver<Event>) -> Result<()> {
        while !self.finished() {
            let Some(event) = inbox.recv().await else {
                break;
            };
            match event {
                Event::Caller(Some(line)) => self.request(Origin::Caller, &line).await?,
                Event::Caller(None) => self.caller_open = false,
                Event::TooLong(origin) => {
                    let max = match origin {
                        Origin::Caller => self.gate.config.max_request,
                        Origin::Brain { .. } => MAX_BRAIN_REQUEST,
                    };
                    let why = format!("REFUSED: a request longer than {max} bytes");
                    self.error(&origin, Value::Null, -32600, &why).await?
                }
                Event::Server(Some(line)) => self.answer(&line).await?,
                Event::Server(None) => break,
                Event::BrainOpen { task, conn, tx } => {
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
                Event::Brain {
                    task,
                    conn,
                    line: Some(line),
                } => self.request(Origin::Brain { task, conn }, &line).await?,
                Event::Brain {
                    task,
                    conn,
                    line: None,
                } => {
                    if let Some(c) = self.conn(task, conn) {
                        c.open = false;
                    }
                    self.settle(task, conn);
                }
                Event::BrainDone { task, result } => self.finish_task(task, result).await?,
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

    async fn send(&mut self, to: &Origin, msg: Value) -> Result<()> {
        let line = msg.to_string();
        match to {
            Origin::Caller => write_line(&mut self.out, &line)
                .await
                .context("the caller went away"),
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
            return self.notification(&origin, &method, msg).await;
        };
        if !(id.is_string() || id.is_number()) {
            return self
                .error(&origin, Value::Null, -32600, "not a request")
                .await;
        }

        if method == "tools/call" {
            return self.call(origin, id, token, msg).await;
        }
        let passed = PASSED.contains(&method.as_str());
        let verdict = if passed {
            self.gate
                .decide(&self.peer, token.as_deref(), None, &json!({}))
        } else {
            Err("plink does not pass this method".to_owned())
        };
        match self
            .gate
            .record(&self.peer, &origin, &method, None, verdict)
        {
            Ok(_) => self.forward(origin, id, msg, method == "tools/list").await,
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
        let params = msg.get("params");
        let name = params.and_then(|p| p.get("name")).and_then(Value::as_str);
        let Some(tool) = name.map(str::to_owned) else {
            return self
                .error(&origin, id, -32602, "tools/call needs a tool name")
                .await;
        };
        let arguments = params
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let brain = self.gate.config.brain.clone().filter(|_| tool == "task");
        let prompt = arguments["prompt"].as_str();

        let mut blocks = Vec::new();
        let verdict = if brain.is_some() && origin != Origin::Caller {
            Err("a task cannot start another task".to_owned())
        } else if brain.is_some() && prompt.is_none() {
            Err("task needs a string \"prompt\"".to_owned())
        } else {
            let verdict = self
                .gate
                .decide(&self.peer, token.as_deref(), Some(&tool), &arguments);
            match (&verdict, &brain) {
                (Ok(_), Some(_)) => match content_blocks(&arguments) {
                    Ok(read) => {
                        blocks = read;
                        verdict
                    }
                    Err(why) => Err(why),
                },
                _ => verdict,
            }
        };
        let call = Some((tool.as_str(), &arguments));
        match self
            .gate
            .record(&self.peer, &origin, "tools/call", call, verdict)
        {
            // Refused as a tool result, so the caller's model reads why.
            Err(why) => {
                let result = text_result(&format!("REFUSED: {why}"), true);
                self.reply(&origin, id, result).await
            }
            Ok(_) => match (brain, prompt) {
                (Some(brain), Some(prompt)) => {
                    self.start_task(id, token, brain, prompt.to_owned(), blocks);
                    Ok(())
                }
                _ => {
                    msg["params"]["_meta"][PEER_META] = self.peer.as_str().into();
                    self.forward(origin, id, msg, false).await
                }
            },
        }
    }

    async fn notification(
        &mut self,
        origin: &Origin,
        method: &str,
        mut msg: Map<String, Value>,
    ) -> Result<()> {
        match method {
            "notifications/initialized" => {}
            "notifications/cancelled" => {
                let theirs = msg.get("params").and_then(|p| p.get("requestId")).cloned();
                let Some(theirs) = theirs else { return Ok(()) };
                // A cancelled task stops the worker's model; no answer follows.
                let task = self
                    .tasks
                    .iter()
                    .find(|(_, t)| t.id == theirs)
                    .map(|(k, _)| *k);
                if let (Some(task), Origin::Caller) = (task, origin) {
                    if let Some(task) = self.tasks.remove(&task) {
                        task.run.abort();
                    }
                    return Ok(());
                }
                // The caller names its own request ID; the server knows the gate's.
                let ours = self
                    .pending
                    .iter()
                    .find(|(_, p)| p.origin == *origin && p.id == theirs);
                let Some((&ours, _)) = ours else {
                    return Ok(());
                };
                msg["params"]["requestId"] = ours.into();
            }
            _ => return Ok(()),
        }
        write_line(&mut self.server, &Value::Object(msg).to_string())
            .await
            .context("the server behind the gate went away")
    }

    /// Passes a request to the server under an ID of the gate's own, so
    /// that the caller's requests and a model's cannot be confused.
    async fn forward(
        &mut self,
        origin: Origin,
        id: Value,
        mut msg: Map<String, Value>,
        list: bool,
    ) -> Result<()> {
        self.next += 1;
        msg.insert("id".into(), self.next.into());
        if let Origin::Brain { task, conn } = origin
            && let Some(c) = self.conn(task, conn)
        {
            c.pending += 1;
        }
        self.pending.insert(self.next, Pending { origin, id, list });
        write_line(&mut self.server, &Value::Object(msg).to_string())
            .await
            .context("the server behind the gate went away")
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
            return write_line(&mut self.server, &refusal.to_string())
                .await
                .context("the server behind the gate went away");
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
        self.send(&pending.origin, Value::Object(msg)).await?;
        if let Origin::Brain { task, conn } = pending.origin {
            if let Some(c) = self.conn(task, conn) {
                c.pending -= 1;
            }
            self.settle(task, conn);
        }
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
            let result = brain_run(task, &brain, &sandbox, &prompt, blocks, limit, &events)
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
                run,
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

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

/// The files the model left in `out`, in order of name. Only plain files
/// with plain names count: a link is not followed.
fn collect_out(out: &std::path::Path) -> Result<Vec<Value>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(out)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let plain = name.len() <= 100
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if plain && entry.path().symlink_metadata()?.is_file() {
            names.push(name);
        }
    }
    names.sort();
    ensure!(names.len() <= 16, "the model left more than 16 files");
    let mut total = 0;
    let mut blocks = Vec::new();
    for name in names {
        let bytes = std::fs::read(out.join(&name))?;
        total += bytes.len();
        ensure!(
            total <= MAX_TASK_OUT,
            "the model left more than {MAX_TASK_OUT} bytes of files"
        );
        blocks.push(block_of(&name, bytes));
    }
    Ok(blocks)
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
    prompt: &str,
    blocks: Vec<Block>,
    limit: Duration,
    events: &mpsc::Sender<Event>,
) -> Result<Vec<Value>> {
    let scratch = Scratch::new()?;
    let socket = scratch.0.join("mcp.sock");
    let listener = UnixListener::bind(&socket)?;
    let work = scratch.0.join("work");
    let out = work.join("out");
    std::fs::create_dir_all(work.join("in"))?;
    std::fs::create_dir(&out)?;
    let mut prompt = prompt.to_owned();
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
    let prompt = prompt.as_str();
    let (program, args) = command.split_first().context("no brain command")?;
    let mut command = sandbox.command(program, args, &work);
    command
        .env("PLINK_MCP_SOCKET", &socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    // Dropped when the task ends, however it ends, taking with it
    // whatever the model started.
    let mut running = sandbox
        .spawn(&mut command, &scratch.0)
        .with_context(|| format!("starting {program}"))?;
    let child = &mut running.child;
    let mut stdin = child.stdin.take().context("the model has no stdin")?;
    let stdout = child.stdout.take().context("the model has no stdout")?;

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
            let line = move |line| Event::Brain { task, conn, line };
            let long = move || Some(Event::TooLong(Origin::Brain { task, conn }));
            pump(read, events.clone(), MAX_BRAIN_REQUEST, line, long);
        }
    };
    let work = async {
        let mut answer = String::new();
        let feed = async {
            // A model that never reads its prompt is its own business.
            let _ = stdin.write_all(prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
            drop(stdin);
        };
        let mut stdout = stdout.take(MAX_ANSWER);
        let (_, read) = tokio::join!(feed, stdout.read_to_string(&mut answer));
        read.context("reading the model's answer")?;
        let status = child.wait().await?;
        ensure!(status.success(), "the worker's model stopped with {status}");
        let mut content = vec![json!({"type": "text", "text": answer.trim_end()})];
        content.extend(collect_out(&out)?);
        Ok(content)
    };
    tokio::select! {
        done = tokio::time::timeout(limit, work) => {
            done.map_err(|_| anyhow!("the worker's model took longer than {limit:?}"))?
        }
        () = accept => Err(anyhow!("the task's socket closed")),
    }
}
