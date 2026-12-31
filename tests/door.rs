//! The front door, with the test as a hosted assistant: plain HTTP in,
//! a real gate and real tools behind. One test at the end runs the worker
//! and the door as processes joined by iroh.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use biscuit_auth::PrivateKey;
use plink::door::{self, Dial, Door, Wire};
use plink::gate::{Config, Gate};
use plink::grant::{self, Holder, Terms};
use reqwest::{Client, Response, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::task::JoinHandle;

const PLINK: &str = env!("CARGO_BIN_EXE_plink");

struct World {
    dir: TempDir,
    /// How many conversations the door has opened with the worker.
    dials: Arc<AtomicUsize>,
    /// The worker's side of the latest conversation.
    session: Arc<Mutex<Option<JoinHandle<()>>>>,
    url: String,
    key: String,
    http: Client,
}

struct Options<'a> {
    tools: &'a [&'a str],
    brain: Option<String>,
    origins: &'a [&'a str],
    timeout: Duration,
    public_url: Option<&'a str>,
    /// How many of the first dials reach nobody and never return.
    stalled_dials: usize,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            tools: &["echo"],
            brain: None,
            origins: &[],
            timeout: Duration::from_secs(30),
            public_url: None,
            stalled_dials: 0,
        }
    }
}

impl World {
    async fn new(options: Options<'_>) -> Self {
        let dir = TempDir::new().unwrap();
        let files = dir.path().join("files");
        fs::create_dir(&files).unwrap();
        fs::write(files.join("notes.txt"), "field notes\n").unwrap();

        let owner = PrivateKey::new();
        let door_id = PrivateKey::new().public().to_bytes_hex();
        let gate = Gate::open(Config {
            dir: dir.path().join("worker"),
            worker: PrivateKey::new().public().to_bytes_hex(),
            owners: vec![owner.public()],
            server: vec![
                PLINK.into(),
                "toolbox".into(),
                "--files".into(),
                files.display().to_string(),
            ],
            brain: options
                .brain
                .map(|script| vec!["sh".into(), "-c".into(), script]),
            brain_timeout: Duration::from_secs(30),
            max_result: plink::lines::MAX_RESULT,
            max_request: plink::lines::MAX_REQUEST,
            sandbox: plink::brain::Sandbox {
                unsandboxed: true,
                ..Default::default()
            },
        })
        .unwrap();
        let terms = Terms {
            tools: options.tools.iter().map(|t| t.to_string()).collect(),
            ..Terms::default()
        };
        let grant = grant::issue(&owner, &Holder::of_endpoint(&door_id).unwrap(), &terms).unwrap();

        // In place of iroh: each dial is a fresh session with the gate,
        // as the door's key.
        let dials = Arc::new(AtomicUsize::new(0));
        let session = Arc::new(Mutex::new(None));
        let stalled = options.stalled_dials;
        let dial: Dial = {
            let (dials, session) = (dials.clone(), session.clone());
            Arc::new(move || {
                let (gate, door_id) = (gate.clone(), door_id.clone());
                let (dials, session) = (dials.clone(), session.clone());
                Box::pin(async move {
                    if dials.fetch_add(1, Ordering::SeqCst) < stalled {
                        std::future::pending::<()>().await;
                    }
                    // One pipe each way, like the two halves of a QUIC
                    // stream: either side closing its half is seen at once.
                    let (write, far_read) = tokio::io::duplex(1 << 20);
                    let (far_write, read) = tokio::io::duplex(1 << 20);
                    let running = tokio::spawn(async move {
                        let _ = gate.session(door_id, far_read, far_write).await;
                    });
                    *session.lock().unwrap() = Some(running);
                    Ok(Wire {
                        read: Box::new(read),
                        write: Box::new(write),
                        keep: Box::new(()),
                    })
                })
            })
        };

        let door_dir = dir.path().join("door");
        let key = door::new_key(&door_dir, "muse").unwrap();
        let config = door::Config {
            dir: door_dir,
            grant,
            origins: options.origins.iter().map(|o| o.to_string()).collect(),
            timeout: options.timeout,
            max_result: plink::lines::MAX_RESULT,
            public_url: options.public_url.map(str::to_owned),
        };
        let (bound, serve) = Door::open(config, dial)
            .unwrap()
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        tokio::spawn(serve);
        let url = format!("http://{bound}{}", door::PATH);
        Self {
            dir,
            dials,
            session,
            url,
            key,
            http: client(),
        }
    }

    fn door_dir(&self) -> PathBuf {
        self.dir.path().join("door")
    }

    /// The door's address without a path.
    fn base(&self) -> &str {
        self.url.trim_end_matches(door::PATH)
    }

    /// What the door's own record holds, one entry per tool call.
    fn asked(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.door_dir().join("asked.jsonl")).unwrap_or_default();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// What the worker's gate recorded.
    fn record(&self) -> Vec<Value> {
        let text =
            fs::read_to_string(self.dir.path().join("worker/audit.jsonl")).unwrap_or_default();
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    async fn post_as(&self, key: &str, body: &Value, headers: &[(&str, &str)]) -> Response {
        let mut request = self
            .http
            .post(&self.url)
            .bearer_auth(key)
            .header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(body.to_string()).send().await.unwrap()
    }

    async fn post(&self, body: &Value) -> Response {
        self.post_as(&self.key, body, &[]).await
    }

    /// One tool call; the HTTP status and the text of the result.
    async fn call(&self, tool: &str, arguments: Value) -> (StatusCode, String) {
        let response = self
            .post(&request(
                7,
                "tools/call",
                json!({"name": tool, "arguments": arguments}),
            ))
            .await;
        let status = response.status();
        let body: Value = response.json_value().await;
        assert_eq!(
            body["id"], 7,
            "the assistant's own request ID comes back: {body}"
        );
        (
            status,
            body["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    }
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

trait JsonBody {
    async fn json_value(self) -> Value;
}

impl JsonBody for Response {
    async fn json_value(self) -> Value {
        serde_json::from_str(&self.text().await.unwrap()).expect("a JSON body")
    }
}

#[tokio::test]
async fn a_key_holder_calls_under_the_doors_grant_and_nobody_else_gets_in() {
    let w = World::new(Options::default()).await;
    let body = request(
        1,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hi"}}),
    );

    let none = w
        .http
        .post(&w.url)
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(none.headers()["www-authenticate"], "Bearer");
    assert_eq!(
        w.post_as("plink_not-a-key", &body, &[]).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        w.post_as("", &body, &[]).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(w.record().is_empty(), "none of that reached the worker");

    assert_eq!(
        w.call("echo", json!({"text": "over http"})).await,
        (StatusCode::OK, "over http".to_owned())
    );
    // The door's grant covers echo and nothing else, whoever holds the key.
    let (status, refusal) = w.call("read_file", json!({"path": "notes.txt"})).await;
    assert!(
        status == StatusCode::OK && refusal.starts_with("REFUSED"),
        "{refusal}"
    );

    let record = w.record();
    assert_eq!(record.len(), 2);
    assert_eq!(
        (&record[0]["decision"], &record[1]["decision"]),
        (&json!("allowed"), &json!("refused"))
    );
    // What the assistant sent in place of a grant does not travel on.
    let sneaky = json!({"name": "read_file", "arguments": {"path": "notes.txt"}, "_meta": {"plink/grant": "mine"}});
    let reply: Value = w
        .post(&request(2, "tools/call", sneaky))
        .await
        .json_value()
        .await;
    assert!(
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("REFUSED")
    );

    // The door's own record says which key asked.
    let asked = fs::read_to_string(w.door_dir().join("asked.jsonl")).unwrap();
    assert_eq!(asked.lines().count(), 3);
    assert!(
        asked.lines().all(|l| l.contains(r#""key":"muse""#)),
        "{asked}"
    );

    door::remove_key(&w.door_dir(), "muse").unwrap();
    assert_eq!(w.post(&body).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_door_speaks_mcp_over_http_and_nothing_looser() {
    let w = World::new(Options {
        origins: &["https://app.example"],
        ..Options::default()
    })
    .await;
    let listing = request(1, "tools/list", json!({}));

    // Every request is its own POST; there is no stream to GET.
    let get = w.http.get(&w.url).bearer_auth(&w.key).send().await.unwrap();
    assert_eq!(
        (get.status(), &get.headers()["allow"]),
        (StatusCode::METHOD_NOT_ALLOWED, &"POST".parse().unwrap())
    );
    let elsewhere = w
        .http
        .post(w.url.replace("/mcp", "/"))
        .bearer_auth(&w.key)
        .send()
        .await
        .unwrap();
    assert_eq!(elsewhere.status(), StatusCode::NOT_FOUND);

    let listed = w.post(&listing).await;
    assert_eq!(listed.headers()["content-type"], "application/json");
    let listed: Value = listed.json_value().await;
    assert_eq!(listed["result"]["tools"][0]["name"], "echo");

    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(w.post(&notification).await.status(), StatusCode::ACCEPTED);

    let batch = json!([listing, listing]);
    assert_eq!(w.post(&batch).await.status(), StatusCode::BAD_REQUEST);
    let twice = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}"#;
    let twice = w
        .http
        .post(&w.url)
        .bearer_auth(&w.key)
        .body(twice)
        .send()
        .await
        .unwrap();
    assert_eq!(twice.status(), StatusCode::BAD_REQUEST);
    assert_eq!(twice.json_value().await["error"]["code"], -32700);

    // A method the gate does not pass is, to MCP over HTTP, not found.
    let unknown = w.post(&request(3, "resources/list", json!({}))).await;
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(unknown.json_value().await["error"]["code"], -32601);

    let huge = request(
        4,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "x".repeat(plink::lines::MAX_REQUEST)}}),
    );
    assert_eq!(w.post(&huge).await.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // A web page that has learnt the key still says where it is from.
    let page = w
        .post_as(&w.key, &listing, &[("origin", "https://evil.example")])
        .await;
    assert_eq!(page.status(), StatusCode::FORBIDDEN);
    let allowed = w
        .post_as(&w.key, &listing, &[("origin", "https://app.example")])
        .await;
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[tokio::test]
async fn headers_that_disagree_with_the_body_are_refused() {
    let w = World::new(Options::default()).await;
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28"});
    let body = request(
        1,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hi"}, "_meta": meta}),
    );
    let good = [
        ("mcp-protocol-version", "2026-07-28"),
        ("mcp-method", "tools/call"),
        ("mcp-name", "echo"),
    ];

    assert_eq!(
        w.post_as(&w.key, &body, &good).await.status(),
        StatusCode::OK
    );
    // A proxy that lets "tools/list" through would have passed this call.
    let lying = [good[0], ("mcp-method", "tools/list"), good[2]];
    let refused = w.post_as(&w.key, &body, &lying).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let refused: Value = refused.json_value().await;
    assert_eq!(
        (&refused["error"]["code"], &refused["id"]),
        (&json!(-32020), &json!(1))
    );
    assert_eq!(
        w.post_as(&w.key, &body, &good[..2]).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        w.record().len(),
        1,
        "only the honest request reached the worker"
    );
}

#[tokio::test]
async fn an_older_clients_handshake_is_replayed_when_the_worker_comes_back() {
    let w = World::new(Options::default()).await;
    let initialize = request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    );
    let opened: Value = w.post(&initialize).await.json_value().await;
    assert_eq!(opened["result"]["protocolVersion"], "2025-11-25");
    let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    assert_eq!(w.post(&initialized).await.status(), StatusCode::ACCEPTED);
    assert_eq!(w.call("echo", json!({"text": "one"})).await.1, "one");
    assert_eq!(
        w.dials.load(Ordering::SeqCst),
        1,
        "one conversation for all three"
    );

    // The worker goes away and the assistant, which has no idea, carries on.
    let session = w.session.lock().unwrap().take().unwrap();
    session.abort();
    let _ = session.await;
    assert_eq!(
        w.call("echo", json!({"text": "two"})).await,
        (StatusCode::OK, "two".to_owned())
    );
    assert_eq!(w.dials.load(Ordering::SeqCst), 2);
    let methods: Vec<_> = w
        .record()
        .iter()
        .map(|e| e["method"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        methods,
        ["initialize", "tools/call", "initialize", "tools/call"]
    );

    // An assistant that starts over gets a server that has not been
    // through a handshake, not the old one a second time.
    assert_eq!(w.post(&initialize).await.status(), StatusCode::OK);
    assert_eq!(w.dials.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn each_key_has_its_own_conversation() {
    let w = World::new(Options::default()).await;
    let second = door::new_key(&w.door_dir(), "other-assistant").unwrap();
    let body = request(
        1,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hi"}}),
    );
    for _ in 0..2 {
        assert_eq!(w.post(&body).await.status(), StatusCode::OK);
        assert_eq!(
            w.post_as(&second, &body, &[]).await.status(),
            StatusCode::OK
        );
    }
    assert_eq!(w.dials.load(Ordering::SeqCst), 2);
    let asked = fs::read_to_string(w.door_dir().join("asked.jsonl")).unwrap();
    assert_eq!(asked.matches("other-assistant").count(), 2);
}

/// A worker's model that takes two seconds and then leaves a mark.
fn slow_brain(mark: &Path) -> String {
    format!("sleep 2; echo done > {}; echo finished", mark.display())
}

#[tokio::test]
async fn hanging_up_stops_the_work() {
    let dir = TempDir::new().unwrap();
    let mark = dir.path().join("mark");
    let w = World::new(Options {
        tools: &["task"],
        brain: Some(slow_brain(&mark)),
        ..Options::default()
    })
    .await;
    let task = request(
        1,
        "tools/call",
        json!({"name": "task", "arguments": {"prompt": "go"}}),
    );

    // Left alone, the task finishes and leaves its mark.
    let done: Value = w.post(&task).await.json_value().await;
    assert_eq!(done["result"]["content"][0]["text"], "finished");
    assert!(mark.exists());
    fs::remove_file(&mark).unwrap();

    // The assistant gives up after half a second and closes the connection.
    let gave_up = tokio::time::timeout(Duration::from_millis(500), w.post(&task)).await;
    assert!(gave_up.is_err());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !mark.exists(),
        "the worker's model was stopped before it finished"
    );
}

#[tokio::test]
async fn a_request_that_takes_too_long_is_given_up_and_stopped() {
    let dir = TempDir::new().unwrap();
    let mark = dir.path().join("mark");
    let options = Options {
        tools: &["task"],
        brain: Some(slow_brain(&mark)),
        timeout: Duration::from_millis(500),
        ..Options::default()
    };
    let w = World::new(options).await;
    let task = request(
        1,
        "tools/call",
        json!({"name": "task", "arguments": {"prompt": "go"}}),
    );
    let late = w.post(&task).await;
    assert_eq!(late.status(), StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(late.json_value().await["id"], 1);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!mark.exists());
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts a plink process and reads the ready line it prints.
fn start(args: &[&str]) -> (Running, Value) {
    let mut child = Command::new(PLINK)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    (
        Running(child),
        serde_json::from_str(&line).expect("a ready line"),
    )
}

fn plink(args: &[&str]) -> String {
    let out = Command::new(PLINK).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "plink {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[tokio::test]
async fn an_assistant_reaches_a_worker_through_the_door_over_iroh() {
    let dir = TempDir::new().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let owner = plink(&["grant", "keygen", "--out", &path("owner.key")]);
    let door_id = plink(&["id", "--dir", &path("door")]);

    // The worker admits the door's key and no other.
    let (_worker, worker) = start(&[
        "serve",
        "--dir",
        &path("worker"),
        "--bind",
        "127.0.0.1:0",
        "--trust",
        &owner,
        "--allow",
        &door_id,
        "--",
        PLINK,
        "toolbox",
    ]);
    let (worker_id, ticket) = (
        worker["id"].as_str().unwrap(),
        worker["ticket"].as_str().unwrap(),
    );
    let grant = plink(&[
        "grant",
        "issue",
        "--key",
        &path("owner.key"),
        "--to",
        &door_id,
        "--worker",
        worker_id,
        "--tool",
        "echo",
        "--calls",
        "1",
    ]);
    fs::write(path("door.grant"), grant).unwrap();
    let key = plink(&["door", "key", "new", "muse", "--dir", &path("door")]);
    assert_eq!(
        plink(&["door", "key", "list", "--dir", &path("door")]),
        "muse"
    );

    let (_door, door) = start(&[
        "door",
        "run",
        ticket,
        "--dir",
        &path("door"),
        "--bind",
        "127.0.0.1:0",
        "--grant",
        &path("door.grant"),
        "--listen",
        "127.0.0.1:0",
    ]);
    assert_eq!(door["id"], door_id.as_str());
    let url = format!(
        "http://{}{}",
        door["listen"].as_str().unwrap(),
        door["path"].as_str().unwrap()
    );

    let http = client();
    let call = |text: &str| {
        let body = request(
            1,
            "tools/call",
            json!({"name": "echo", "arguments": {"text": text}}),
        );
        let sending = http
            .post(&url)
            .bearer_auth(&key)
            .body(body.to_string())
            .send();
        async move { sending.await.unwrap().json_value().await["result"]["content"][0]["text"].clone() }
    };
    assert_eq!(call("through the door").await, "through the door");
    // The door's grant was for one call.
    assert!(call("again").await.as_str().unwrap().starts_with("REFUSED"));

    plink(&["door", "key", "remove", "muse", "--dir", &path("door")]);
    let gone = http
        .post(&url)
        .bearer_auth(&key)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn the_door_will_not_serve_plain_http_to_the_world() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("door");
    let ticket = {
        let key = iroh::SecretKey::generate().public();
        iroh_tickets::endpoint::EndpointTicket::new(iroh::EndpointAddr::new(key)).to_string()
    };
    let grant = dir.path().join("door.grant");
    fs::write(&grant, "x").unwrap();
    let out = Command::new(PLINK)
        .args([
            "door",
            "run",
            &ticket,
            "--bind",
            "127.0.0.1:0",
            "--listen",
            "0.0.0.0:0",
            "--dir",
        ])
        .arg(&state)
        .arg("--grant")
        .arg(&grant)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("loopback"));
}

/// An HTTP client. reqwest is built here without a TLS provider of its
/// own, and wants one named even to speak plain HTTP.
fn client() -> Client {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Client::new()
}

#[tokio::test]
async fn an_answer_the_size_of_a_file_comes_back_over_http() {
    let w = World::new(Options {
        tools: &["read_file"],
        ..Options::default()
    })
    .await;
    let big = "0123456789abcdef".repeat(3 * 65536);
    fs::write(w.dir.path().join("files/big.txt"), &big).unwrap();
    let (status, back) = w.call("read_file", json!({"path": "big.txt"})).await;
    assert!(
        status == StatusCode::OK && back == big,
        "{} bytes came back",
        back.len()
    );
}

// ---------------------------------------------------------------------
// Signing in with OAuth

const PUBLIC: &str = "https://door.test";
const BACK: &str = "https://assistant.test/callback";

/// A client as an assistant's cloud would run one, against a door that
/// believes it is reached at `PUBLIC`.
struct SignIn<'a> {
    w: &'a World,
    http: Client,
    client_id: String,
    secret: Option<String>,
    verifier: String,
}

fn challenge(verifier: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier))
}

fn pairs(url: &str) -> std::collections::HashMap<String, String> {
    let url = reqwest::Url::parse(url).unwrap();
    url.query_pairs().into_owned().collect()
}

impl World {
    async fn signing_in() -> Self {
        World::new(Options {
            public_url: Some(PUBLIC),
            ..Options::default()
        })
        .await
    }

    /// The door's address for a path the metadata gave under `PUBLIC`.
    fn at(&self, public: &str) -> String {
        let path = public
            .strip_prefix(PUBLIC)
            .expect("an address of the door's");
        format!("{}{path}", self.url.trim_end_matches(door::PATH))
    }

    async fn register(&self, meta: Value) -> Response {
        let url = self.at(&format!("{PUBLIC}/register"));
        self.http.post(url).json(&meta).send().await.unwrap()
    }

    fn pair(&self, label: &str) -> String {
        plink::oauth::pair(&self.door_dir(), label).unwrap()
    }
}

impl<'a> SignIn<'a> {
    async fn new(w: &'a World, method: &str) -> SignIn<'a> {
        let meta = json!({"client_name": "Test assistant", "redirect_uris": [BACK], "token_endpoint_auth_method": method});
        let response = w.register(meta).await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let made: Value = response.json_value().await;
        SignIn {
            w,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            client_id: made["client_id"].as_str().unwrap().to_owned(),
            secret: made["client_secret"].as_str().map(str::to_owned),
            verifier: "a-verifier-that-is-long-enough-to-be-one-0123456789".to_owned(),
        }
    }

    fn authorize_url(&self, extra: &[(&str, &str)]) -> String {
        let challenge = challenge(&self.verifier);
        let mut query = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", BACK),
            ("state", "xyz"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        for (name, value) in extra {
            query.retain(|(n, _)| n != name);
            if !value.is_empty() {
                query.push((name, value));
            }
        }
        let mut url = reqwest::Url::parse(&self.w.at(&format!("{PUBLIC}/authorize"))).unwrap();
        url.query_pairs_mut().extend_pairs(query);
        url.into()
    }

    /// Types `pairing` into the page; where the browser is sent, if anywhere.
    async fn approve(&self, url: &str, pairing: &str) -> (StatusCode, Option<String>, String) {
        let form = [("pairing", pairing), ("answer", "yes")];
        let response = self.http.post(url).form(&form).send().await.unwrap();
        let location = response
            .headers()
            .get("location")
            .map(|l| l.to_str().unwrap().to_owned());
        (response.status(), location, response.text().await.unwrap())
    }

    /// Signs in as `label`; the authorization code.
    async fn code(&self, label: &str) -> String {
        let (status, location, _) = self
            .approve(&self.authorize_url(&[]), &self.w.pair(label))
            .await;
        assert_eq!(status, StatusCode::FOUND);
        let back = pairs(&location.unwrap());
        assert_eq!(back["state"], "xyz");
        assert_eq!(
            back["iss"], PUBLIC,
            "RFC 9207: the client is told who answered"
        );
        back["code"].clone()
    }

    async fn token(&self, form: &[(&str, &str)]) -> (StatusCode, Value) {
        let mut form = form.to_vec();
        form.push(("client_id", &self.client_id));
        if let Some(secret) = &self.secret {
            form.push(("client_secret", secret));
        }
        let url = self.w.at(&format!("{PUBLIC}/token"));
        let response = self.http.post(url).form(&form).send().await.unwrap();
        (response.status(), response.json_value().await)
    }

    async fn exchange(&self, code: &str, verifier: &str) -> (StatusCode, Value) {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", BACK),
            ("code_verifier", verifier),
        ];
        self.token(&form).await
    }

    async fn tokens(&self, label: &str) -> (String, String) {
        let (status, body) = self.exchange(&self.code(label).await, &self.verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["token_type"].as_str().unwrap().to_lowercase(),
            "bearer"
        );
        (
            body["access_token"].as_str().unwrap().to_owned(),
            body["refresh_token"].as_str().unwrap().to_owned(),
        )
    }
}

async fn echo_as(w: &World, token: &str) -> StatusCode {
    let call = request(
        3,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hi"}}),
    );
    w.post_as(token, &call, &[]).await.status()
}

#[tokio::test]
async fn an_assistant_finds_its_way_from_a_refusal_to_a_token_and_in() {
    let w = World::signing_in().await;

    // Turned away, and told where to look.
    let refused = w
        .post_as("nothing", &request(1, "tools/list", json!({})), &[])
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let told = refused.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .to_owned();
    let resource_doc = format!("{PUBLIC}/.well-known/oauth-protected-resource");
    assert!(
        told.contains(&format!("resource_metadata=\"{resource_doc}\"")),
        "{told}"
    );

    let resource: Value = w
        .http
        .get(w.at(&resource_doc))
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(resource["resource"], format!("{PUBLIC}/mcp"));
    assert_eq!(resource["authorization_servers"], json!([PUBLIC]));
    let server_doc = w.at(&format!("{PUBLIC}/.well-known/oauth-authorization-server"));
    let server: Value = w
        .http
        .get(server_doc)
        .send()
        .await
        .unwrap()
        .json_value()
        .await;
    assert_eq!(server["issuer"], PUBLIC);
    assert_eq!(server["code_challenge_methods_supported"], json!(["S256"]));
    for endpoint in [
        "authorization_endpoint",
        "token_endpoint",
        "registration_endpoint",
    ] {
        assert!(server[endpoint].as_str().unwrap().starts_with(PUBLIC));
    }

    let s = SignIn::new(&w, "none").await;
    assert!(s.secret.is_none());
    let page = s
        .http
        .get(s.authorize_url(&[("resource", &format!("{PUBLIC}/mcp"))]))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()["x-frame-options"], "DENY");
    let page = page.text().await.unwrap();
    assert!(
        page.contains("Test assistant") && page.contains("assistant.test"),
        "{page}"
    );

    let (access, refresh) = s.tokens("gemini").await;
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);
    assert_eq!(w.record().last().unwrap()["decision"], "allowed");
    let asked = fs::read_to_string(w.door_dir().join("asked.jsonl")).unwrap();
    assert!(
        asked.lines().last().unwrap().contains("\"key\":\"gemini\""),
        "{asked}"
    );
    let stored = fs::read_to_string(w.door_dir().join("door-oauth.json")).unwrap();
    assert!(
        !stored.contains(&access) && !stored.contains(&refresh),
        "only digests are kept"
    );

    // A refresh gives a new pair and spends the old one.
    let (status, fresh) = s
        .token(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)])
        .await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    let (access2, refresh2) = (
        fresh["access_token"].as_str().unwrap(),
        fresh["refresh_token"].as_str().unwrap(),
    );
    assert_eq!(echo_as(&w, access2).await, StatusCode::OK);
    assert_eq!(echo_as(&w, &access).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        echo_as(&w, refresh2).await,
        StatusCode::UNAUTHORIZED,
        "a refresh token is not a way in"
    );

    // Unpairing shuts it out at once, refresh and all.
    assert_eq!(plink::oauth::unpair(&w.door_dir(), "gemini").unwrap(), 1);
    assert_eq!(echo_as(&w, access2).await, StatusCode::UNAUTHORIZED);
    let (status, _) = s
        .token(&[("grant_type", "refresh_token"), ("refresh_token", refresh2)])
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // The bearer key is as it was.
    assert_eq!(echo_as(&w, &w.key).await, StatusCode::OK);
}

#[tokio::test]
async fn without_a_pairing_code_the_page_gives_nothing() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    let url = s.authorize_url(&[]);
    let real = w.pair("gemini");

    for wrong in ["", "00000-00000-00000-00000", "' OR 1=1 --"] {
        let (status, location, page) = s.approve(&url, wrong).await;
        assert_eq!((status, location), (StatusCode::OK, None), "{wrong}");
        assert!(page.contains("not one the door is waiting for"));
    }
    // Refusing sends the browser back with an error and no code.
    let refuse = [("pairing", real.as_str()), ("answer", "no")];
    let response = s.http.post(&url).form(&refuse).send().await.unwrap();
    let back = pairs(response.headers()["location"].to_str().unwrap());
    assert!(back.contains_key("error") && !back.contains_key("code"));

    // The code works once: a second client that saw it typed gets nothing.
    let (status, location, _) = s.approve(&url, &real).await;
    assert!(status == StatusCode::FOUND && location.unwrap().contains("code="));
    let (status, location, _) = s.approve(&url, &real).await;
    assert_eq!((status, location), (StatusCode::OK, None));

    // A page elsewhere cannot post the form for the owner.
    let form = [("pairing", w.pair("gemini")), ("answer", "yes".to_owned())];
    let foreign = s
        .http
        .post(&url)
        .header("origin", "https://evil.test")
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let own = s
        .http
        .post(&url)
        .header("origin", PUBLIC)
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn a_sign_in_cannot_be_bent_towards_someone_else() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;

    // An address the client never registered: no redirect at all, or the
    // door would be a way to bounce a browser anywhere.
    for extra in [
        [("redirect_uri", "https://evil.test/callback")],
        [("redirect_uri", "https://assistant.test/callback/../other")],
        [("client_id", "plinkc_nobody")],
    ] {
        let (status, location, _) = s.approve(&s.authorize_url(&extra), &w.pair("gemini")).await;
        assert_eq!(
            (status, location),
            (StatusCode::BAD_REQUEST, None),
            "{extra:?}"
        );
    }
    // A token for some other server.
    let (status, location, _) = s
        .approve(
            &s.authorize_url(&[("resource", "https://other.test/mcp")]),
            &w.pair("gemini"),
        )
        .await;
    assert_eq!((status, location), (StatusCode::BAD_REQUEST, None));
    // No PKCE, or the kind that proves nothing: no code comes back.
    for extra in [
        [("code_challenge", "")],
        [("code_challenge_method", "plain")],
    ] {
        let (_, location, _) = s.approve(&s.authorize_url(&extra), &w.pair("gemini")).await;
        assert!(
            location.is_none_or(|l| !pairs(&l).contains_key("code")),
            "{extra:?}"
        );
    }

    // Registration: only TLS or this machine, and a name is only text.
    for bad in [
        "http://evil.test/cb",
        "javascript:alert(1)",
        "https://ok.test/cb#x",
    ] {
        let response = w.register(json!({"redirect_uris": [bad]})).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(
        w.register(json!({"redirect_uris": []})).await.status(),
        StatusCode::BAD_REQUEST
    );
    let named = json!({"client_name": "<script>alert(1)</script>", "redirect_uris": [BACK], "token_endpoint_auth_method": "none"});
    let id = w.register(named).await.json_value().await["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let page = s
        .http
        .get(s.authorize_url(&[("client_id", &id)]))
        .send()
        .await
        .unwrap();
    let csp = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_owned();
    let page = page.text().await.unwrap();
    assert!(
        !page.contains("<script>")
            && page.contains("&lt;script&gt;")
            && csp.contains("default-src 'none'")
    );
}

#[tokio::test]
async fn a_code_is_no_use_to_anyone_but_the_client_that_asked() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;

    // Stolen on its way back through the browser, without the verifier.
    let code = s.code("gemini").await;
    let (status, body) = s
        .exchange(
            &code,
            "some-other-verifier-of-a-plausible-length-0123456789",
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.get("access_token").is_none());

    // Taken to the token endpoint by another registered client.
    let code = s.code("gemini").await;
    let mut thief = SignIn::new(&w, "none").await;
    thief.verifier = s.verifier.clone();
    let (status, body) = thief.exchange(&code, &s.verifier).await;
    assert!(
        status != StatusCode::OK && body.get("access_token").is_none(),
        "{body}"
    );

    // Used twice.
    let code = s.code("gemini").await;
    assert_eq!(s.exchange(&code, &s.verifier).await.0, StatusCode::OK);
    assert_eq!(
        s.exchange(&code, &s.verifier).await.0,
        StatusCode::BAD_REQUEST
    );

    // Asked for some other server at the token endpoint.
    let code = s.code("gemini").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", BACK),
        ("code_verifier", s.verifier.as_str()),
        ("resource", "https://other.test/mcp"),
    ];
    let (status, body) = s.token(&form).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_target"))
    );

    // A token made up, or from a door that is not this one.
    for made_up in [
        "plinkat_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "",
        "Bearer",
    ] {
        assert_eq!(echo_as(&w, made_up).await, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_client_with_a_secret_must_show_it() {
    let w = World::signing_in().await;
    let mut s = SignIn::new(&w, "client_secret_post").await;
    let real = s.secret.clone().expect("it asked for a secret");
    let stored = fs::read_to_string(w.door_dir().join("door-oauth.json")).unwrap();
    assert!(!stored.contains(&real), "kept as a digest");

    let code = s.code("claude").await;
    s.secret = Some("plinkcs_wrong".to_owned());
    assert_ne!(s.exchange(&code, &s.verifier).await.0, StatusCode::OK);
    let code = s.code("claude").await;
    s.secret = None;
    assert_ne!(
        s.exchange(&code, &s.verifier).await.0,
        StatusCode::OK,
        "nor with none at all"
    );

    s.secret = Some(real);
    let (access, refresh) = s.tokens("claude").await;
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);
    // The secret is asked for again at a refresh.
    let (status, _) = s
        .token(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)])
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn strangers_registering_cannot_push_out_a_client_that_is_paired() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    let (access, refresh) = s.tokens("gemini").await;
    let mut turned_away = 0;
    for i in 0..80 {
        let meta = json!({"client_name": format!("flood {i}"), "redirect_uris": [BACK]});
        let response = w.register(meta).await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            turned_away += 1;
            let told: Value = response.json_value().await;
            assert!(told["error"].is_string(), "{told}");
        } else {
            assert_eq!(response.status(), StatusCode::CREATED);
        }
    }
    // Eighty in a row is more than a minute's worth, or two minutes'.
    assert!(turned_away >= 40, "{turned_away} were turned away");
    let stored: Value =
        serde_json::from_slice(&fs::read(w.door_dir().join("door-oauth.json")).unwrap()).unwrap();
    assert!(
        stored["clients"].as_object().unwrap().len() <= 64,
        "what strangers can fill is bounded"
    );
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);
    let (status, _) = s
        .token(&[("grant_type", "refresh_token"), ("refresh_token", &refresh)])
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_door_without_a_public_address_has_no_sign_in() {
    let w = World::new(Options::default()).await;
    let base = w.url.trim_end_matches(door::PATH).to_owned();
    for path in [
        "/.well-known/oauth-authorization-server",
        "/authorize",
        "/register",
        "/token",
    ] {
        let status = w
            .http
            .get(format!("{base}{path}"))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let refused = w
        .post_as("nothing", &request(1, "tools/list", json!({})), &[])
        .await;
    assert_eq!(refused.headers()["www-authenticate"], "Bearer");
}

// ---------------------------------------------------------------------
// What a review found

#[tokio::test]
async fn the_approval_form_is_posted_as_a_browser_posts_it() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    let url = s.authorize_url(&[]);

    // Under `no-referrer` a browser posts the form with `Origin: null`,
    // and the owner could never say yes.
    let page = s.http.get(&url).send().await.unwrap();
    assert_eq!(page.headers()["referrer-policy"], "same-origin");

    let form = [("pairing", w.pair("gemini")), ("answer", "yes".to_owned())];
    let post = |origin: &'static str| {
        let sending = s.http.post(&url).header("origin", origin).form(&form);
        async move { sending.send().await.unwrap().status() }
    };
    // A sandboxed frame or a page that hides where it is from says
    // `null`, and is not the door's own page.
    assert_eq!(post("null").await, StatusCode::FORBIDDEN);
    assert_eq!(post(PUBLIC).await, StatusCode::FOUND);
}

#[tokio::test]
async fn a_client_may_name_itself_in_the_header_and_in_the_body() {
    let w = World::signing_in().await;
    // RFC 7591: a client that does not say gets `client_secret_basic`.
    let s = SignIn::new(&w, "client_secret_basic").await;
    let secret = s.secret.clone().expect("it was given a secret");
    let exchange = |code: String, named: &str| {
        let form = [
            ("grant_type", "authorization_code".to_owned()),
            ("code", code),
            ("redirect_uri", BACK.to_owned()),
            ("code_verifier", s.verifier.clone()),
            ("client_id", named.to_owned()),
        ];
        let sending = s
            .http
            .post(w.at(&format!("{PUBLIC}/token")))
            .basic_auth(&s.client_id, Some(&secret))
            .form(&form);
        async move {
            let response = sending.send().await.unwrap();
            (response.status(), response.json_value().await)
        }
    };

    let (status, body) = exchange(s.code("claude").await, &s.client_id).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["access_token"].as_str().unwrap();
    assert_eq!(echo_as(&w, access).await, StatusCode::OK);

    // Two names that disagree are not sorted out in the client's favour.
    let other = SignIn::new(&w, "none").await;
    let (status, body) = exchange(s.code("claude").await, &other.client_id).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid_client")),
        "{body}"
    );
}

#[tokio::test]
async fn strangers_registering_cannot_push_out_a_client_that_is_signing_in() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    let file = w.door_dir().join("door-oauth.json");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    // As if strangers had registered 63 more, `at` seconds into the day.
    let strangers = |at: i64| {
        let mut stored: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        for i in 0..63 {
            stored["clients"][format!("plinkc_stranger{i}")] =
                json!({"name": "stranger", "redirects": [BACK], "secret": null, "at": at});
        }
        fs::write(&file, stored.to_string()).unwrap();
    };
    let clients = || {
        let stored: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        stored["clients"].as_object().unwrap().len()
    };
    let meta = json!({"client_name": "one more", "redirect_uris": [BACK]});

    // Full of clients that have all just registered: the next is told to
    // come back, and nobody is forgotten for it.
    strangers(now + 5);
    let full = w.register(meta.clone()).await;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(full.headers()["content-type"], "application/json");
    assert_eq!(full.json_value().await["error"], "too_many_clients");
    assert_eq!(clients(), 64);
    // The client that registered first, and holds nothing yet, finishes.
    let (access, _) = s.tokens("gemini").await;
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);

    // Clients that registered an hour ago and never signed in make room.
    strangers(now - 3600);
    assert_eq!(w.register(meta).await.status(), StatusCode::CREATED);
    assert_eq!(clients(), 64);
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);
}

#[tokio::test]
async fn an_assistant_cancels_a_request_by_its_own_number_for_it() {
    let dir = TempDir::new().unwrap();
    let mark = dir.path().join("mark");
    let w = World::new(Options {
        tools: &["task"],
        brain: Some(slow_brain(&mark)),
        ..Options::default()
    })
    .await;
    // The door numbers what it sends on from 1; the assistant says 41.
    let task = request(
        41,
        "tools/call",
        json!({"name": "task", "arguments": {"prompt": "go"}}),
    );
    let cancel =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 41}});
    let (answer, cancelled) = tokio::join!(w.post(&task), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        w.post(&cancel).await.status()
    });
    assert_eq!(cancelled, StatusCode::ACCEPTED);
    let answer: Value = answer.json_value().await;
    assert_eq!(answer["id"], 41);
    assert_eq!(answer["error"]["code"], -32800, "{answer}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!mark.exists(), "the worker's model was stopped");

    // A number that is nobody's request cancels nothing.
    let stray =
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}});
    let (answer, _) = tokio::join!(w.post(&task), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        w.post(&stray).await.status()
    });
    let answer: Value = answer.json_value().await;
    assert_eq!(answer["result"]["content"][0]["text"], "finished");
}

#[tokio::test]
async fn a_dial_that_reaches_nobody_does_not_hold_up_the_next_request() {
    let w = World::new(Options {
        timeout: Duration::from_millis(500),
        stalled_dials: 1,
        ..Options::default()
    })
    .await;
    let echo = request(
        7,
        "tools/call",
        json!({"name": "echo", "arguments": {"text": "hi"}}),
    );
    assert_eq!(w.post(&echo).await.status(), StatusCode::GATEWAY_TIMEOUT);
    // The first dial is given up too, and the next request dials again.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        w.call("echo", json!({"text": "second try"})).await,
        (StatusCode::OK, "second try".to_owned())
    );
    assert_eq!(w.dials.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_key_and_a_pairing_of_one_name_are_two_callers() {
    let w = World::signing_in().await;
    let key = door::new_key(&w.door_dir(), "gemini").unwrap();
    let first = SignIn::new(&w, "none").await;
    let second = SignIn::new(&w, "none").await;
    let (token, _) = first.tokens("gemini").await;
    let (other, _) = second.tokens("gemini").await;

    let initialize = request(
        1,
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": {}}),
    );
    for caller in [&key, &token, &other] {
        assert_eq!(
            w.post_as(caller, &initialize, &[]).await.status(),
            StatusCode::OK
        );
        assert_eq!(echo_as(&w, caller).await, StatusCode::OK);
    }
    assert_eq!(
        w.dials.load(Ordering::SeqCst),
        3,
        "one conversation each, and nobody's handshake ended another's"
    );

    // The record says which of them asked.
    let asked = w.asked();
    assert_eq!(asked.len(), 3);
    assert!(asked.iter().all(|e| e["key"] == "gemini"), "{asked:?}");
    assert_eq!(
        (&asked[0]["kind"], &asked[0]["client"]),
        (&json!("key"), &Value::Null)
    );
    assert_eq!(
        (&asked[1]["kind"], &asked[1]["client"]),
        (&json!("oauth"), &json!(first.client_id))
    );
    assert_eq!(asked[2]["client"], second.client_id.as_str());

    // Removing the key leaves the pairing, and the other way about.
    door::remove_key(&w.door_dir(), "gemini").unwrap();
    assert_eq!(echo_as(&w, &key).await, StatusCode::UNAUTHORIZED);
    assert_eq!(echo_as(&w, &token).await, StatusCode::OK);
}

#[tokio::test]
async fn a_spent_refresh_token_used_again_takes_its_successors_with_it() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    let (_, stolen) = s.tokens("gemini").await;
    let s = &s;
    let refresh = |token: String| async move {
        s.token(&[("grant_type", "refresh_token"), ("refresh_token", &token)])
            .await
    };

    // Whoever uses it first, thief or client, gets a new pair.
    let (status, fresh) = refresh(stolen.clone()).await;
    assert_eq!(status, StatusCode::OK, "{fresh}");
    let (status, newer) = refresh(fresh["refresh_token"].as_str().unwrap().to_owned()).await;
    assert_eq!(status, StatusCode::OK, "{newer}");
    let access = newer["access_token"].as_str().unwrap();
    assert_eq!(echo_as(&w, access).await, StatusCode::OK);

    // The other one's turn: refused, and the door cannot tell which of
    // the two is the client, so what came of the token goes as well.
    let (status, _) = refresh(stolen).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a refresh token works once"
    );
    assert_eq!(echo_as(&w, access).await, StatusCode::UNAUTHORIZED);
    let (status, _) = refresh(newer["refresh_token"].as_str().unwrap().to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another client under the same label is not touched by any of it,
    // and a made-up token costs nobody anything.
    let bystander = SignIn::new(&w, "none").await;
    let (theirs, _) = bystander.tokens("gemini").await;
    let (status, _) = refresh("plinkrt_0000.made-up".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(echo_as(&w, &theirs).await, StatusCode::OK);
}

#[tokio::test]
async fn unpairing_also_ends_a_sign_in_that_is_half_way() {
    let w = World::signing_in().await;
    let s = SignIn::new(&w, "none").await;
    // The owner said yes, thought better of it, and the client still
    // holds a code.
    let code = s.code("gemini").await;
    plink::oauth::unpair(&w.door_dir(), "gemini").unwrap();
    let (status, body) = s.exchange(&code, &s.verifier).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant")),
        "{body}"
    );
    assert!(plink::oauth::paired(&w.door_dir()).unwrap().is_empty());

    // Pairing again afterwards works as it always did.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (access, _) = s.tokens("gemini").await;
    assert_eq!(echo_as(&w, &access).await, StatusCode::OK);
}

#[test]
fn keys_made_at_the_same_moment_are_all_kept_and_kept_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let door_dir = dir.path().join("door");
    let labels: Vec<String> = (0..16).map(|i| format!("key-{i:02}")).collect();
    std::thread::scope(|scope| {
        for label in &labels {
            let door_dir = &door_dir;
            scope.spawn(move || door::new_key(door_dir, label).unwrap());
        }
    });
    let mut kept = door::key_labels(&door_dir).unwrap();
    kept.sort();
    assert_eq!(kept, labels);
    std::thread::scope(|scope| {
        for label in &labels[..8] {
            let door_dir = &door_dir;
            scope.spawn(move || door::remove_key(door_dir, label).unwrap());
        }
        scope.spawn(|| door::new_key(&door_dir, "late").unwrap());
    });
    let mut kept = door::key_labels(&door_dir).unwrap();
    kept.sort();
    let mut left = labels[8..].to_vec();
    left.push("late".to_owned());
    assert_eq!(kept, left);

    // The directory holds a record of what was asked; it is the owner's.
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&door_dir), 0o700);
    assert_eq!(mode(&door_dir.join("door-keys")), 0o600);
    plink::oauth::pair(&door_dir, "gemini").unwrap();
    assert_eq!(mode(&door_dir.join("door-oauth.json")), 0o600);

    // A label is as long for a key as for a pairing.
    assert!(door::new_key(&door_dir, &"a".repeat(64)).is_ok());
    assert!(door::new_key(&door_dir, &"a".repeat(65)).is_err());
}

#[tokio::test]
async fn the_issuer_is_the_public_address_as_a_browser_spells_it() {
    let w = World::new(Options {
        public_url: Some("https://Door.Test:443/"),
        ..Options::default()
    })
    .await;
    let doc = format!("{}/.well-known/oauth-authorization-server", w.base());
    let server: Value = w.http.get(doc).send().await.unwrap().json_value().await;
    assert_eq!(server["issuer"], PUBLIC);
    assert_eq!(server["token_endpoint"], format!("{PUBLIC}/token"));
    let doc = format!("{}/.well-known/oauth-protected-resource", w.base());
    let resource: Value = w.http.get(doc).send().await.unwrap().json_value().await;
    assert_eq!(resource["resource"], format!("{PUBLIC}/mcp"));

    // The door's own page, posting to itself, is known for what it is.
    let s = SignIn::new(&w, "none").await;
    let form = [("pairing", w.pair("gemini")), ("answer", "yes".to_owned())];
    let own = s
        .http
        .post(s.authorize_url(&[]))
        .header("origin", PUBLIC)
        .form(&form)
        .send()
        .await
        .unwrap();
    assert_eq!(own.status(), StatusCode::FOUND);
    let back = pairs(own.headers()["location"].to_str().unwrap());
    assert_eq!(back["iss"], PUBLIC);
}

#[tokio::test]
async fn a_body_that_never_arrives_is_not_waited_for() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let w = World::new(Options {
        timeout: Duration::from_millis(500),
        public_url: Some(PUBLIC),
        ..Options::default()
    })
    .await;
    let addr = w.base().trim_start_matches("http://").to_owned();
    let key = format!("Authorization: Bearer {}\r\n", w.key);
    // A stranger at the sign-in, and a key holder at the door itself.
    for (path, auth) in [
        ("/register", ""),
        ("/token", ""),
        (door::PATH, key.as_str()),
    ] {
        let mut stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: door\r\nContent-Type: application/json\r\n{auth}Content-Length: 100\r\n\r\n{{"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        let mut answer = [0; 12];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut answer))
            .await
            .unwrap_or_else(|_| panic!("{path} was left open"))
            .unwrap();
        assert_eq!(&answer, b"HTTP/1.1 408", "{path}");
    }
}

#[tokio::test]
async fn small_points_of_http_are_kept() {
    let w = World::signing_in().await;
    // RFC 9110: the name of an authentication scheme is in any case.
    let listing = request(1, "tools/list", json!({}));
    for scheme in ["bearer", "BEARER"] {
        let listed = w
            .http
            .post(&w.url)
            .header("authorization", format!("{scheme} {}", w.key))
            .body(listing.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK, "{scheme}");
    }
    let basic = w
        .http
        .post(&w.url)
        .header("authorization", format!("Basic {}", w.key))
        .body(listing.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(basic.status(), StatusCode::UNAUTHORIZED);

    // An address that is not there is not there; one that is, asked the
    // wrong way, says so.
    let get = |path: &str| {
        let sending = w.http.get(format!("{}{path}", w.base())).send();
        async move { sending.await.unwrap().status() }
    };
    assert_eq!(
        get("/.well-known/oauth-nothing").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(get("/token").await, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        get("/.well-known/oauth-authorization-server").await,
        StatusCode::OK
    );
}
