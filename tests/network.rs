//! Two real processes and a real iroh connection on this machine: the
//! command line, the post-quantum-only handshake, the allow-list, and a
//! worker that is not who the ticket says.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr;
use std::sync::mpsc;
use std::time::Duration;

use iroh::{EndpointAddr, EndpointId};
use iroh_tickets::endpoint::EndpointTicket;
use serde_json::{Value, json};
use tempfile::TempDir;

const PLINK: &str = env!("CARGO_BIN_EXE_plink");

fn plink(args: &[&str]) -> String {
    let out = Command::new(PLINK).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "plink {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

struct Served {
    child: Child,
    id: String,
    ticket: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts a worker serving the sample toolbox and waits for its ready line.
fn serve(dir: &Path, owner: &str, admit: &[&str]) -> Served {
    let files = dir.join("files");
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(files.join("notes.txt"), "field notes\n").unwrap();
    let mut flags = Vec::new();
    for admit in admit {
        flags.extend(["--allow", admit]);
    }
    serve_with(
        dir,
        owner,
        &flags,
        &[PLINK, "toolbox", "--files", files.to_str().unwrap()],
    )
}

/// Starts `plink serve` with `flags`, in front of `server`.
fn serve_with(dir: &Path, owner: &str, flags: &[&str], server: &[&str]) -> Served {
    let mut command = Command::new(PLINK);
    command
        .args(["serve", "--bind", "127.0.0.1:0", "--trust", owner, "--dir"])
        .arg(dir.join("state"))
        .args(flags)
        .arg("--")
        .args(server);
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let ready: Value = serde_json::from_str(&line).expect("a ready line");
    Served {
        child,
        id: ready["id"].as_str().unwrap().to_owned(),
        ticket: ready["ticket"].as_str().unwrap().to_owned(),
    }
}

/// Runs `plink connect` with `requests` on its standard input and waits
/// for it to finish.
fn connect(dir: &Path, worker: &str, grant: &Path, requests: &[Value]) -> Output {
    let mut child = Command::new(PLINK)
        .args(["connect", worker, "--bind", "127.0.0.1:0", "--dir"])
        .arg(dir)
        .arg("--grant")
        .arg(grant)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for request in requests {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let (done, wait) = mpsc::channel();
    std::thread::spawn(move || done.send(child.wait_with_output()));
    wait.recv_timeout(Duration::from_secs(60))
        .expect("connect did not finish")
        .unwrap()
}

fn call(id: u64, tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}})
}

fn replies(out: &Output) -> Vec<Value> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

struct Setup {
    dir: TempDir,
    owner: String,
    caller: String,
}

fn setup() -> Setup {
    let dir = TempDir::new().unwrap();
    let key = dir.path().join("owner.key");
    let owner = plink(&["grant", "keygen", "--out", key.to_str().unwrap()]);
    let caller = plink(&["id", "--dir", dir.path().join("caller").to_str().unwrap()]);
    Setup { dir, owner, caller }
}

impl Setup {
    /// A grant for `to` on `worker`, written to a file.
    fn grant(&self, to: &str, worker: &str, limits: &[&str]) -> std::path::PathBuf {
        let key = self.dir.path().join("owner.key");
        let mut args = vec![
            "grant",
            "issue",
            "--key",
            key.to_str().unwrap(),
            "--to",
            to,
            "--worker",
            worker,
        ];
        args.extend_from_slice(limits);
        let path = self.dir.path().join(format!("{}.grant", &to[..8]));
        std::fs::write(&path, plink(&args)).unwrap();
        path
    }
}

#[test]
fn a_caller_reaches_a_worker_and_is_held_to_its_grant() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo", "--calls", "2"]);

    let out = connect(
        &s.dir.path().join("caller"),
        &worker.ticket,
        &grant,
        &[
            call(1, "echo", json!({"text": "over iroh"})),
            call(2, "read_file", json!({"path": "notes.txt"})),
            call(3, "echo", json!({"text": "second"})),
            call(4, "echo", json!({"text": "third"})),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let replies = replies(&out);
    let text = |id: u64| {
        let reply = replies
            .iter()
            .find(|r| r["id"] == id)
            .expect("an answer to every request");
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(text(1), "over iroh");
    assert!(text(2).contains("does not cover the tool"), "{}", text(2));
    assert_eq!(text(3), "second");
    assert!(
        text(4).starts_with("REFUSED"),
        "the budget of two is spent: {}",
        text(4)
    );

    // The caller kept its own record of what it asked.
    let asked = std::fs::read_to_string(s.dir.path().join("caller/asked.jsonl")).unwrap();
    assert_eq!(asked.lines().count(), 4, "{asked}");
}

#[test]
fn a_key_that_is_not_listed_is_turned_away() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let stranger_dir = s.dir.path().join("stranger");
    let stranger = plink(&["id", "--dir", stranger_dir.to_str().unwrap()]);
    // Even with a grant in its own name.
    let grant = s.grant(&stranger, &worker.id, &["--tool", "echo"]);

    let out = connect(
        &stranger_dir,
        &worker.ticket,
        &grant,
        &[call(1, "echo", json!({"text": "hi"}))],
    );
    assert!(replies(&out).is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("not on the allow-list"),
        "{stderr}"
    );
}

#[test]
fn a_worker_with_another_key_at_the_same_address_is_not_talked_to() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let imposter = serve(&s.dir.path().join("imposter"), &s.owner, &[&s.caller]);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo"]);

    // The real worker's key, at the address where the imposter answers.
    let imposter_addr = EndpointAddr::from(EndpointTicket::from_str(&imposter.ticket).unwrap());
    let mut forged = EndpointAddr::new(EndpointId::from_str(&worker.id).unwrap());
    for addr in imposter_addr.ip_addrs() {
        forged = forged.with_ip_addr(*addr);
    }
    let forged = EndpointTicket::new(forged).to_string();

    let out = connect(
        &s.dir.path().join("caller"),
        &forged,
        &grant,
        &[call(1, "echo", json!({"text": "hi"}))],
    );
    assert!(!out.status.success());
    assert!(replies(&out).is_empty());
    // Nothing the caller sent reached the imposter's gate.
    let seen = std::fs::read_to_string(s.dir.path().join("imposter/state/audit.jsonl"))
        .unwrap_or_default();
    assert!(seen.is_empty(), "{seen}");
}

#[tokio::test]
async fn a_caller_without_the_post_quantum_exchange_cannot_connect() {
    use std::sync::Arc;

    use iroh::endpoint::presets;
    use iroh::{Endpoint, SecretKey};
    use plink::net::{self, Reach};

    let s = setup();
    let (classical_key, hybrid_key) = (SecretKey::generate(), SecretKey::generate());
    let admit = [
        classical_key.public().to_string(),
        hybrid_key.public().to_string(),
    ];
    let worker = serve(
        &s.dir.path().join("worker"),
        &s.owner,
        &[&admit[0], &admit[1]],
    );
    let addr = EndpointAddr::from(EndpointTicket::from_str(&worker.ticket).unwrap());

    // An iroh endpoint as it was before 1.7: X25519 and nothing else.
    #[allow(deprecated)]
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
        ..rustls::crypto::ring::default_provider()
    };
    let classical = Endpoint::builder(presets::Minimal)
        .crypto_provider(Arc::new(provider))
        .secret_key(classical_key)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();
    assert!(classical.connect(addr.clone(), net::ALPN).await.is_err());

    // The same dial with the hybrid exchange goes through.
    let reach = Reach {
        bind: Some("127.0.0.1:0".parse().unwrap()),
        ..Reach::default()
    };
    let hybrid = net::endpoint(hybrid_key, &reach, false).await.unwrap();
    assert!(hybrid.connect(addr, net::ALPN).await.is_ok());
}

#[test]
fn a_task_left_at_a_mailbox_is_done_by_a_worker_that_looks_later() {
    let s = setup();
    let path = |name: &str| s.dir.path().join(name);
    let text = |p: &Path| p.to_str().unwrap().to_owned();
    let caller_dir = text(&path("caller"));

    // A third party keeps the mailbox. Anyone may connect; its grants say
    // who may use it.
    let keeper = plink(&["grant", "keygen", "--out", &text(&path("keeper.key"))]);
    let store = text(&path("store"));
    let mailbox = serve_with(
        &path("mailbox"),
        &keeper,
        &["--allow-any"],
        &[PLINK, "mailbox", "--store", &store],
    );
    let mailbox_grant = |to: &str, name: &str| {
        let file = path(name);
        let grant = plink(&[
            "grant",
            "issue",
            "--key",
            &text(&path("keeper.key")),
            "--to",
            to,
            "--worker",
            &mailbox.id,
            "--tool",
            "publish",
            "--tool",
            "lookup",
            "--tool",
            "post",
            "--tool",
            "collect",
            "--tool",
            "discard",
        ]);
        std::fs::write(&file, grant).unwrap();
        text(&file)
    };
    let post = |command: &[&str], rest: &[&str]| {
        let grant = mailbox_grant(&s.caller, "caller-mailbox.grant");
        let mut args = vec!["letter"];
        args.extend_from_slice(command);
        args.extend([
            "--dir",
            &caller_dir,
            "--bind",
            "127.0.0.1:0",
            "--mailbox",
            &mailbox.ticket,
        ]);
        args.extend(["--mailbox-grant", &grant]);
        args.extend_from_slice(rest);
        plink(&args)
    };

    // The worker is not running yet. Its key exists, so it can be granted
    // the mailbox, and its card is not there, so nobody can write to it.
    let worker_state = text(&path("worker/state"));
    let worker_id = plink(&["id", "--dir", &worker_state]);
    let worker_mailbox_grant = mailbox_grant(&worker_id, "worker-mailbox.grant");
    post(&["publish"], &[]);

    let worker = serve_with(
        &path("worker"),
        &s.owner,
        &[
            "--letters",
            &mailbox.ticket,
            "--letters-grant",
            &worker_mailbox_grant,
            "--letters-every",
            "1",
        ],
        &[PLINK, "toolbox"],
    );
    assert_eq!(worker.id, worker_id);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo", "--calls", "1"]);

    // The caller never connects to the worker: no --allow names it.
    let mut sent = None;
    for _ in 0..30 {
        let out = Command::new(PLINK)
            .args([
                "letter",
                "task",
                "--dir",
                &caller_dir,
                "--bind",
                "127.0.0.1:0",
            ])
            .args([
                "--mailbox",
                &mailbox.ticket,
                "--mailbox-grant",
                &mailbox_grant(&s.caller, "caller-mailbox.grant"),
            ])
            .args([
                "--to",
                &worker.id,
                "--grant",
                grant.to_str().unwrap(),
                "echo",
                r#"{"text":"by letter"}"#,
            ])
            .output()
            .unwrap();
        if out.status.success() {
            sent = Some(String::from_utf8(out.stdout).unwrap().trim().to_owned());
            break;
        }
        // The worker has not left its card yet.
        std::thread::sleep(Duration::from_millis(200));
    }
    let sent = sent.expect("the worker's card never appeared");

    let mut answer = None;
    for _ in 0..50 {
        let collected = post(&["collect"], &[]);
        if let Some(line) = collected.lines().next() {
            answer = Some(serde_json::from_str::<Value>(line).unwrap());
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let answer = answer.expect("no answer came by letter");
    assert_eq!(answer["from"], worker.id.as_str());
    assert_eq!(answer["body"]["re"], sent.as_str());
    assert_eq!(answer["body"]["result"]["content"][0]["text"], "by letter");
}

#[test]
fn an_invite_carries_the_ticket_and_the_grant() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo"]);
    let invite = plink(&["invite", &worker.ticket, "--grant", grant.to_str().unwrap()]);

    let out = Command::new(PLINK)
        .args(["connect", &invite, "--bind", "127.0.0.1:0", "--dir"])
        .arg(s.dir.path().join("caller"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(
                child.stdin.take().unwrap(),
                "{}",
                call(1, "echo", json!({"text": "invited"}))
            )?;
            child.wait_with_output()
        })
        .unwrap();
    assert_eq!(replies(&out)[0]["result"]["content"][0]["text"], "invited");
}

#[test]
fn a_large_answer_crosses_iroh_and_a_caller_can_cap_what_it_takes() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let big = "0123456789abcdef".repeat(3 * 65536);
    std::fs::write(s.dir.path().join("worker/files/big.txt"), &big).unwrap();
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "read_file"]);
    let read = [call(1, "read_file", json!({"path": "big.txt"}))];

    let out = connect(&s.dir.path().join("caller"), &worker.ticket, &grant, &read);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(replies(&out)[0]["result"]["content"][0]["text"] == big.as_str());

    // A caller that will take one megabyte gets none of a three-megabyte answer.
    let out = Command::new(PLINK)
        .args([
            "connect",
            &worker.ticket,
            "--bind",
            "127.0.0.1:0",
            "--max-result-mb",
            "1",
            "--dir",
        ])
        .arg(s.dir.path().join("caller"))
        .arg("--grant")
        .arg(&grant)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            writeln!(child.stdin.take().unwrap(), "{}", read[0])?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("longer than the limit"));
}

/// The demonstration: one agent hands another a prompt and a picture, and
/// gets a picture back, over iroh, under a grant that bounds what may be
/// handed over.
#[test]
fn a_prompt_and_a_picture_go_out_and_a_picture_comes_back() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let s = setup();
    // A stand-in for a model that makes pictures: it sends back what it
    // was handed, turned end for end after the PNG signature.
    let painter = r#"read -r prompt; echo "painted: $prompt"; { head -c 8 in/01.png; tail -c +9 in/01.png | rev; } > out/picture.png"#;
    let mut flags = vec!["--allow", &s.caller, "--brain", painter];
    // Only Linux can confine a model, and a worker elsewhere has to be
    // told to run one all the same.
    if !cfg!(target_os = "linux") {
        flags.push("--brain-unsandboxed");
    }
    let worker = serve_with(
        &s.dir.path().join("worker"),
        &s.owner,
        &flags,
        &[PLINK, "toolbox"],
    );
    let limits = [
        "--tool",
        "task",
        "--calls",
        "2",
        "--max-bytes",
        "600000",
        "--content",
        "task:image/png",
    ];
    let grant = s.grant(&s.caller, &worker.id, &limits);

    // 300 kB with a PNG's first bytes: far over the megabyte a line once held
    // when sent three times, and enough to cross several QUIC packets.
    let mut picture = b"\x89PNG\r\n\x1a\n".to_vec();
    picture.extend((0..300_000u32).map(|i| b'a' + (i % 23) as u8));
    let block = |bytes: &[u8], media: &str| json!({"type": "image", "mimeType": media, "data": b64.encode(bytes)});
    let hand = |id, blocks: Value| {
        call(
            id,
            "task",
            json!({"prompt": "a sunset over water", "content": blocks}),
        )
    };
    let requests = [
        hand(1, json!([block(&picture, "image/png")])),
        // Two pictures come to more than the grant lets one call carry.
        hand(
            2,
            json!([block(&picture, "image/png"), block(&picture, "image/png")]),
        ),
        // Not a type the grant names.
        hand(
            3,
            json!([block(b"\xff\xd8\xff\xe0 not really", "image/jpeg")]),
        ),
        hand(4, json!([block(&picture, "image/png")])),
        // The budget of two calls is spent.
        hand(5, json!([block(&picture, "image/png")])),
    ];
    let out = connect(
        &s.dir.path().join("caller"),
        &worker.ticket,
        &grant,
        &requests,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = replies(&out);
    assert_eq!(got.len(), 5);
    let by_id = |id: u64| got.iter().find(|r| r["id"] == id).unwrap();
    for id in [1, 4] {
        let content = &by_id(id)["result"]["content"];
        assert_eq!(content[0]["text"], "painted: a sunset over water");
        assert_eq!(content[1]["mimeType"], "image/png");
        let back = b64.decode(content[1]["data"].as_str().unwrap()).unwrap();
        assert!(back.len() >= picture.len() && back.starts_with(b"\x89PNG") && back != picture);
    }
    for id in [2, 3, 5] {
        let text = by_id(id)["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with("REFUSED"), "{id}: {text}");
    }

    // More than the worker will read at all: told so, and still served after.
    let small = serve_with(
        &s.dir.path().join("small"),
        &s.owner,
        &["--allow", &s.caller, "--max-request-mb", "1"],
        &[PLINK, "toolbox"],
    );
    let grant = s.grant(&s.caller, &small.id, &["--tool", "echo"]);
    let requests = [
        call(1, "echo", json!({"text": "x".repeat(1_100_000)})),
        call(2, "echo", json!({"text": "after"})),
    ];
    let out = connect(
        &s.dir.path().join("caller"),
        &small.ticket,
        &grant,
        &requests,
    );
    let replies = replies(&out);
    assert!(
        replies[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("longer than 1048576 bytes"),
        "{}",
        replies[0]
    );
    assert_eq!(replies[1]["result"]["content"][0]["text"], "after");
}

/// A worker started by `plink share`, and its ready line.
struct Shared {
    child: Child,
    ready: Value,
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn share(state: &Path, to: &str, limits: &[&str]) -> Shared {
    let mut child = Command::new(PLINK)
        .args(["share", "--to", to, "--dir"])
        .arg(state)
        .args(limits)
        .args(["--", PLINK, "toolbox"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let ready = serde_json::from_str(&line).expect("a ready line");
    Shared { child, ready }
}

/// Runs `plink connect` with an invite in place of a ticket and a grant.
fn connect_invite(dir: &Path, invite: &str, requests: &[Value]) -> Output {
    let mut child = Command::new(PLINK)
        .args(["connect", invite, "--dir"])
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for request in requests {
        writeln!(stdin, "{request}").unwrap();
    }
    drop(stdin);
    let (done, wait) = mpsc::channel();
    std::thread::spawn(move || done.send(child.wait_with_output()));
    wait.recv_timeout(Duration::from_secs(60))
        .expect("connect did not finish")
        .unwrap()
}

#[test]
fn share_is_one_command_and_its_invite_outlives_a_restart() {
    let dir = TempDir::new().unwrap();
    let caller_dir = dir.path().join("caller");
    let caller = plink(&["id", "--dir", caller_dir.to_str().unwrap()]);
    let state = dir.path().join("worker");

    let first = share(&state, &caller, &["--tool", "echo", "--ttl", "10m"]);
    let invite = first.ready["invite"].as_str().unwrap().to_owned();
    let ticket = first.ready["ticket"].clone();
    let out = connect_invite(
        &caller_dir,
        &invite,
        &[call(1, "echo", json!({"text": "hi"}))],
    );
    assert_eq!(replies(&out)[0]["result"]["content"][0]["text"], "hi");

    // The grant covers `echo` only, on this worker only.
    let out = connect_invite(
        &caller_dir,
        &invite,
        &[call(1, "read_file", json!({"path": "notes.txt"}))],
    );
    let refused = &replies(&out)[0]["result"];
    assert_eq!(refused["isError"], true, "{refused}");

    // A restart listens on the same port, so the invite a caller has kept,
    // in an MCP client's configuration for one, still leads to the worker.
    drop(first);
    let second = share(&state, &caller, &["--tool", "echo", "--ttl", "10m"]);
    assert_eq!(second.ready["ticket"], ticket);
    let out = connect_invite(
        &caller_dir,
        &invite,
        &[call(1, "echo", json!({"text": "again"}))],
    );
    assert_eq!(replies(&out)[0]["result"]["content"][0]["text"], "again");
}

#[test]
fn share_grants_nothing_unless_a_tool_is_named() {
    let dir = TempDir::new().unwrap();
    let caller = plink(&["id", "--dir", dir.path().join("caller").to_str().unwrap()]);
    let out = Command::new(PLINK)
        .args(["share", "--to", &caller, "--dir"])
        .arg(dir.path().join("worker"))
        .args(["--", PLINK, "toolbox"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--tool"));
}

#[test]
fn allow_lets_an_agent_into_a_worker_that_is_running() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[]);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo"]);
    let ask = [call(1, "echo", json!({"text": "hi"}))];
    let caller_dir = s.dir.path().join("caller");

    // Turned away, and told its own ID and what the worker's side must run.
    let out = connect(&caller_dir, &worker.ticket, &grant, &ask);
    assert!(!out.status.success());
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(&format!("plink allow {}", s.caller)),
        "{said}"
    );

    let state = s.dir.path().join("worker/state");
    plink(&["allow", &s.caller, "--dir", state.to_str().unwrap()]);
    let out = connect(&caller_dir, &worker.ticket, &grant, &ask);
    assert_eq!(replies(&out)[0]["result"]["content"][0]["text"], "hi");
}

#[test]
fn a_command_pointed_at_no_worker_fails_and_makes_no_directory() {
    let dir = TempDir::new().unwrap();
    let nowhere = dir.path().join("nowhere");
    let id = "ab".repeat(64);
    let agent = plink(&["id", "--dir", dir.path().join("agent").to_str().unwrap()]);
    for args in [
        vec!["grant", "revoke", id.as_str()],
        vec!["allow", agent.as_str()],
        vec!["door", "pair", "muse"],
    ] {
        let out = Command::new(PLINK)
            .args(&args)
            .arg("--dir")
            .arg(&nowhere)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?} succeeded");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.contains("give --dir"), "{args:?}: {said}");
        assert!(!nowhere.exists(), "{args:?} made the directory");
    }
}

#[test]
fn revoke_refuses_an_identifier_that_could_never_match() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let state = s.dir.path().join("worker/state");
    for id in ["abcd", "", &"zz".repeat(64)] {
        let out = Command::new(PLINK)
            .args(["grant", "revoke", id, "--dir"])
            .arg(&state)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{id:?} was taken");
    }
    drop(worker);
}

#[test]
fn print_config_gives_an_mcp_client_absolute_paths() {
    let s = setup();
    let worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    let grant = s.grant(&s.caller, &worker.id, &["--tool", "echo"]);
    let out = Command::new(PLINK)
        .current_dir(s.dir.path())
        .args(["connect", &worker.ticket, "--dir", "caller", "--grant"])
        .arg(grant.file_name().unwrap())
        .args(["--print-config", "notes"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config: Value = serde_json::from_slice(&out.stdout).unwrap();
    let entry = &config["mcpServers"]["notes"];
    assert_eq!(entry["command"], PLINK);
    let args: Vec<&str> = entry["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    // As the command sees it: on macOS the temporary directory is reached
    // through a link.
    let dir = s.dir.path().canonicalize().unwrap();
    assert_eq!(
        args,
        [
            "connect",
            worker.ticket.as_str(),
            "--dir",
            dir.join("caller").to_str().unwrap(),
            "--grant",
            dir.join(grant.file_name().unwrap()).to_str().unwrap(),
        ]
    );

    // The entry, run from another directory, is the same agent and works.
    let mut child = Command::new(entry["command"].as_str().unwrap())
        .current_dir("/")
        .args(&args)
        .args(["--bind", "127.0.0.1:0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "{}",
        call(1, "echo", json!({"text": "hi"}))
    )
    .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(replies(&out)[0]["result"]["content"][0]["text"], "hi");
}

#[test]
fn a_worker_told_to_stop_ends_cleanly() {
    let s = setup();
    let mut worker = serve(&s.dir.path().join("worker"), &s.owner, &[&s.caller]);
    // SAFETY: the process is this test's own child, still running.
    assert_eq!(
        unsafe { libc::kill(worker.child.id() as i32, libc::SIGTERM) },
        0
    );
    let (done, wait) = mpsc::channel();
    let status = std::thread::scope(|scope| {
        scope.spawn(|| done.send(worker.child.wait()));
        wait.recv_timeout(Duration::from_secs(20))
            .expect("the worker did not stop")
            .unwrap()
    });
    assert!(status.success(), "{status}");
}
