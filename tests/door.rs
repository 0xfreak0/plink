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
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            tools: &["echo"],
            brain: None,
            origins: &[],
            timeout: Duration::from_secs(30),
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
        let dial: Dial = {
            let (dials, session) = (dials.clone(), session.clone());
            Arc::new(move || {
                let (gate, door_id) = (gate.clone(), door_id.clone());
                let (dials, session) = (dials.clone(), session.clone());
                Box::pin(async move {
                    dials.fetch_add(1, Ordering::SeqCst);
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
        json!({"name": "echo", "arguments": {"text": "x".repeat(1 << 20)}}),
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
