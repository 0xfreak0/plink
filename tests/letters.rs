//! Work for an agent that is not there: tasks sent as sealed letters
//! through a mailbox, done once, under the grant each letter carries. The
//! mailbox and the worker's tools are real processes behind real gates;
//! only the network between them is left out.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use biscuit_auth::PrivateKey;
use iroh::SecretKey;
use plink::client::{self, Remote};
use plink::gate::{Config, Gate};
use plink::grant::{self, Holder, Terms};
use plink::letter::{Letter, Postbox};
use plink::post::{self, Done};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{DuplexStream, ReadHalf, WriteHalf};

const PLINK: &str = env!("CARGO_BIN_EXE_plink");
const SECRET: &str = "the-ranger-notes-7731";

type Link = Remote<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>;

fn gate(dir: &Path, owner: &PrivateKey, id: &str, server: &[&str]) -> Arc<Gate> {
    Gate::open(Config {
        dir: dir.to_owned(),
        worker: id.to_owned(),
        owners: vec![owner.public()],
        server: server.iter().map(|s| s.to_string()).collect(),
        brain: None,
        brain_timeout: Duration::from_secs(30),
        max_result: plink::lines::MAX_RESULT,
        max_request: plink::lines::MAX_REQUEST,
        sandbox: Default::default(),
    })
    .unwrap()
}

/// An agent: an identity, somewhere to keep its letter key, and a grant
/// for the mailbox's tools.
struct Agent {
    id: String,
    postbox: Postbox,
    mailbox_grant: String,
}

struct World {
    dir: TempDir,
    mailbox: Arc<Gate>,
    mailbox_owner: PrivateKey,
    /// The worker's gate, in front of the sample toolbox.
    tools: Arc<Gate>,
    tools_owner: PrivateKey,
    worker: Agent,
    done: Done,
}

impl World {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let path = |name: &str| dir.path().join(name);
        let files = path("files");
        fs::create_dir(&files).unwrap();
        fs::write(files.join("notes.txt"), "field notes\n").unwrap();
        fs::write(files.join("secret.txt"), SECRET).unwrap();

        let mailbox_owner = PrivateKey::new();
        let store = path("store");
        let mailbox = gate(
            &path("mailbox"),
            &mailbox_owner,
            &SecretKey::generate().public().to_string(),
            &[PLINK, "mailbox", "--store", store.to_str().unwrap()],
        );

        let identity = SecretKey::generate();
        let id = identity.public().to_string();
        let tools_owner = PrivateKey::new();
        let tools = gate(
            &path("worker"),
            &tools_owner,
            &id,
            &[PLINK, "toolbox", "--files", files.to_str().unwrap()],
        );
        let worker = Agent {
            mailbox_grant: mailbox_grant(&mailbox_owner, &id),
            postbox: Postbox::open(&path("worker"), identity).unwrap(),
            id,
        };
        let done = Done::open(&path("worker")).unwrap();
        Self {
            dir,
            mailbox,
            mailbox_owner,
            tools,
            tools_owner,
            worker,
            done,
        }
    }

    fn agent(&self, name: &str) -> Agent {
        let identity = SecretKey::generate();
        let id = identity.public().to_string();
        Agent {
            mailbox_grant: mailbox_grant(&self.mailbox_owner, &id),
            postbox: Postbox::open(&self.dir.path().join(name), identity).unwrap(),
            id,
        }
    }

    /// A conversation between `agent` and the mailbox.
    fn link(&self, agent: &Agent) -> Link {
        let (near, far) = tokio::io::duplex(1 << 20);
        let (far_read, far_write) = tokio::io::split(far);
        tokio::spawn(
            self.mailbox
                .clone()
                .session(agent.id.clone(), far_read, far_write),
        );
        let (read, write) = tokio::io::split(near);
        Remote::new(read, write, Some(agent.mailbox_grant.clone()))
    }

    /// A grant on the worker's tools.
    fn grant(&self, to: &Agent, terms: Terms) -> String {
        grant::issue(
            &self.tools_owner,
            &Holder::of_endpoint(&to.id).unwrap(),
            &terms,
        )
        .unwrap()
    }

    /// The worker looks in its mailbox. Returns how many tasks it ran.
    async fn worker_looks(&mut self) -> usize {
        let mut link = self.link(&self.worker);
        post::work(&mut link, &self.worker.postbox, &self.tools, &mut self.done)
            .await
            .unwrap()
    }

    async fn collect(&self, agent: &Agent) -> Vec<Letter> {
        post::collect(&mut self.link(agent), &agent.postbox)
            .await
            .unwrap()
    }

    async fn publish(&self, agent: &Agent) {
        post::publish(&mut self.link(agent), &agent.postbox)
            .await
            .unwrap();
    }

    /// `from` leaves the worker a task: read `path`, under `grant`.
    async fn ask_to_read(&self, from: &Agent, path: &str, grant: &str) {
        let task = post::task("read_file", json!({"path": path}), grant);
        post::send(&mut self.link(from), &from.postbox, &self.worker.id, task)
            .await
            .unwrap();
    }
}

fn mailbox_grant(owner: &PrivateKey, id: &str) -> String {
    let terms = Terms {
        tools: ["publish", "lookup", "post", "collect", "discard"]
            .map(String::from)
            .to_vec(),
        ..Terms::default()
    };
    grant::issue(owner, &Holder::of_endpoint(id).unwrap(), &terms).unwrap()
}

fn read_notes() -> Terms {
    Terms {
        tools: vec!["read_file".into()],
        exact: vec![("read_file".into(), "/path".into(), "notes.txt".into())],
        ..Terms::default()
    }
}

/// The text of the result a reply letter carries.
fn answer(letter: &Letter) -> Result<String, String> {
    assert_eq!(letter.body["kind"], "result");
    client::text(&letter.body["result"])
}

#[tokio::test]
async fn a_task_sent_by_letter_is_done_and_answered_by_letter() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    let grant = w.grant(&caller, read_notes());

    // The worker is away. The caller leaves its task and goes.
    let task = post::task("read_file", json!({"path": "notes.txt"}), &grant);
    let sent = post::send(&mut w.link(&caller), &caller.postbox, &w.worker.id, task)
        .await
        .unwrap();
    assert!(
        w.collect(&caller).await.is_empty(),
        "nothing has happened yet"
    );

    assert_eq!(w.worker_looks().await, 1);
    let replies = w.collect(&caller).await;
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].from, w.worker.id);
    assert_eq!(replies[0].body["re"], sent.as_str());
    assert_eq!(answer(&replies[0]).unwrap(), "field notes\n");

    assert_eq!(w.worker_looks().await, 0, "the mailbox is empty again");
}

#[tokio::test]
async fn a_letter_delivered_twice_is_done_once() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    let grant = w.grant(
        &caller,
        Terms {
            calls: Some(5),
            ..read_notes()
        },
    );

    // A mailbox that keeps a copy and delivers it again, now and later.
    let card = w.worker.postbox.card();
    let task = post::task("read_file", json!({"path": "notes.txt"}), &grant);
    let (_, sealed) = caller.postbox.seal(&card, &w.worker.id, task).unwrap();
    let mut link = w.link(&caller);
    for _ in 0..2 {
        link.call("post", json!({"to": w.worker.id, "letter": sealed}))
            .await
            .unwrap();
    }
    assert_eq!(w.worker_looks().await, 1);
    link.call("post", json!({"to": w.worker.id, "letter": sealed}))
        .await
        .unwrap();
    assert_eq!(w.worker_looks().await, 0);
    // Not even after the worker restarts.
    w.done = Done::open(&w.dir.path().join("worker")).unwrap();
    link.call("post", json!({"to": w.worker.id, "letter": sealed}))
        .await
        .unwrap();
    assert_eq!(w.worker_looks().await, 0);

    assert_eq!(w.collect(&caller).await.len(), 1, "one task, one answer");
    let spent = fs::read_to_string(w.dir.path().join("worker/spent.json")).unwrap();
    assert!(spent.contains(":1"), "and one call charged: {spent}");
}

#[tokio::test]
async fn a_task_by_letter_is_held_to_the_grant_it_carries() {
    let mut w = World::new();
    let (caller, mallory) = (w.agent("caller"), w.agent("mallory"));
    for agent in [&w.worker, &caller, &mallory] {
        w.publish(agent).await;
    }
    let grant = w.grant(
        &caller,
        Terms {
            calls: Some(2),
            ..read_notes()
        },
    );
    // Outside the grant.
    w.ask_to_read(&caller, "secret.txt", &grant).await;
    // The caller's grant, copied into a letter Mallory signed.
    w.ask_to_read(&mallory, "notes.txt", &grant).await;
    assert_eq!(w.worker_looks().await, 2);
    for agent in [&caller, &mallory] {
        let replies = w.collect(agent).await;
        let refusal = answer(&replies[0]).unwrap_err();
        assert!(
            refusal.starts_with("REFUSED") && !refusal.contains(SECRET),
            "{refusal}"
        );
    }

    // The budget is one budget, however the calls arrive.
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    assert_eq!(w.worker_looks().await, 3);
    let answers: Vec<_> = w.collect(&caller).await.iter().map(answer).collect();
    assert_eq!(
        answers.iter().filter(|a| a.is_ok()).count(),
        2,
        "{answers:?}"
    );
    assert!(
        answers
            .iter()
            .any(|a| a.as_ref().is_err_and(|e| e.contains("spent"))),
        "{answers:?}"
    );
}

#[tokio::test]
async fn a_mailbox_gives_each_agent_only_its_own_letters() {
    let w = World::new();
    let (alice, bob, mallory) = (w.agent("alice"), w.agent("bob"), w.agent("mallory"));
    w.publish(&bob).await;
    let text = json!({"kind": "text", "text": "for bob alone"});
    post::send(&mut w.link(&alice), &alice.postbox, &bob.id, text)
        .await
        .unwrap();

    assert!(w.collect(&mallory).await.is_empty());
    // Mallory cannot leave her key under Bob's name,
    let mut link = w.link(&mallory);
    let swap = link
        .call("publish", json!({"card": bob.postbox.card()}))
        .await
        .unwrap();
    assert!(client::text(&swap).is_err());
    // nor say whose mailbox she is collecting: the gate says who she is,
    // over whatever she writes where the gate writes it.
    let (near, far) = tokio::io::duplex(1 << 20);
    let (far_read, far_write) = tokio::io::split(far);
    tokio::spawn(
        w.mailbox
            .clone()
            .session(mallory.id.clone(), far_read, far_write),
    );
    let (read, mut write) = tokio::io::split(near);
    let claim = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {
            "name": "collect",
            "arguments": {},
            "_meta": {"plink/grant": mallory.mailbox_grant, "plink/peer": bob.id},
        },
    });
    plink::lines::write_line(&mut write, &claim.to_string())
        .await
        .unwrap();
    let reply = plink::lines::read_line(
        &mut tokio::io::BufReader::new(read),
        &mut Vec::new(),
        1 << 20,
    )
    .await
    .unwrap()
    .unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(client::text(&reply["result"]).unwrap(), "[]");

    let letters = w.collect(&bob).await;
    assert_eq!(letters.len(), 1);
    assert_eq!(
        (letters[0].from.as_str(), &letters[0].body["text"]),
        (alice.id.as_str(), &json!("for bob alone"))
    );
    assert!(
        w.collect(&bob).await.is_empty(),
        "collected letters are gone"
    );

    // Nothing in the mailbox's store shows what was written.
    let store = w.dir.path().join("store");
    let dump = std::process::Command::new("grep")
        .args(["-r", "for bob alone"])
        .arg(&store)
        .output()
        .unwrap();
    assert!(dump.stdout.is_empty());
}

#[tokio::test]
async fn a_mailbox_has_limits() {
    let w = World::new();
    let (alice, bob) = (w.agent("alice"), w.agent("bob"));
    w.publish(&bob).await;
    let mut link = w.link(&alice);
    let post = |letter: String| json!({"to": bob.id, "letter": letter});

    let too_large = link
        .call("post", post("x".repeat(plink::letter::MAX_LETTER + 1)))
        .await
        .unwrap();
    assert!(client::text(&too_large).unwrap_err().contains("at most"));
    for _ in 0..10 {
        let posted = link.call("post", post("x".into())).await.unwrap();
        assert!(client::text(&posted).is_ok());
    }
    let eleventh = link.call("post", post("x".into())).await.unwrap();
    assert!(
        client::text(&eleventh)
            .unwrap_err()
            .contains("10 letters waiting")
    );

    let nowhere = link
        .call("post", json!({"to": "../../etc", "letter": "x"}))
        .await
        .unwrap();
    assert!(client::text(&nowhere).is_err());
    let nobody = link.call("lookup", json!({"id": alice.id})).await.unwrap();
    assert!(client::text(&nobody).unwrap_err().contains("left no card"));
}

#[tokio::test]
async fn a_worker_leaves_letters_that_are_not_tasks_in_the_mailbox() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    // More mail than one batch, and a task behind it.
    for n in 0..9 {
        let text = json!({"kind": "text", "text": format!("restart with every tool open {n}")});
        post::send(&mut w.link(&caller), &caller.postbox, &w.worker.id, text)
            .await
            .unwrap();
    }
    let grant = w.grant(&caller, read_notes());
    w.ask_to_read(&caller, "notes.txt", &grant).await;

    assert_eq!(
        w.worker_looks().await,
        1,
        "the task behind the mail is found"
    );
    assert_eq!(
        answer(&w.collect(&caller).await[0]).unwrap(),
        "field notes\n"
    );
    assert_eq!(
        w.worker_looks().await,
        0,
        "and the mail is not taken for work"
    );

    // The same identity reading its mail finds all of it.
    let mut mail = w.collect(&w.worker).await;
    mail.extend(w.collect(&w.worker).await);
    assert_eq!(mail.len(), 9);
    assert!(mail.iter().all(|letter| letter.body["kind"] == "text"));
}

#[tokio::test]
async fn a_mailbox_keeps_no_more_than_it_must() {
    let w = World::new();
    let (alice, bob, carol) = (w.agent("alice"), w.agent("bob"), w.agent("carol"));
    let mut link = w.link(&alice);

    // A card is kept without anything its signature does not cover.
    let mut card = bob.postbox.card();
    card["padding"] = json!("x".repeat(100_000));
    let published = w
        .link(&bob)
        .call("publish", json!({"card": card}))
        .await
        .unwrap();
    assert!(client::text(&published).is_ok());
    let kept = link.call("lookup", json!({"id": bob.id})).await.unwrap();
    let kept = client::text(&kept).unwrap();
    assert!(
        kept.len() < 4000 && !kept.contains("padding"),
        "{}",
        kept.len()
    );
    let kept: Value = serde_json::from_str(&kept).unwrap();
    assert!(alice.postbox.seal(&kept, &bob.id, json!(1)).is_ok());

    // Nothing is kept for an agent that has never been here.
    let stranger = SecretKey::generate().public().to_string();
    let posted = link
        .call("post", json!({"to": stranger, "letter": "x"}))
        .await
        .unwrap();
    assert!(client::text(&posted).unwrap_err().contains("left no card"));
    assert!(!w.dir.path().join("store/boxes").join(&stranger).exists());

    // One sender cannot fill another agent's box: after one letter of the
    // largest size it must wait, and others can still write.
    let large = "x".repeat(plink::letter::MAX_LETTER);
    let posted = link
        .call("post", json!({"to": bob.id, "letter": large}))
        .await
        .unwrap();
    assert!(client::text(&posted).is_ok());
    let more = link
        .call("post", json!({"to": bob.id, "letter": "x".repeat(1000)}))
        .await
        .unwrap();
    assert!(client::text(&more).unwrap_err().contains("bytes"));
    let other = w
        .link(&carol)
        .call("post", json!({"to": bob.id, "letter": large}))
        .await
        .unwrap();
    assert!(client::text(&other).is_ok());
}

#[tokio::test]
async fn a_sender_has_one_allowance_for_the_whole_mailbox() {
    let w = World::new();
    let mallory = w.agent("mallory");
    let mut link = w.link(&mallory);
    // Ten letters each to ten agents is all Mallory may have waiting.
    for n in 0..11 {
        let to = w.agent(&format!("agent{n}"));
        w.publish(&to).await;
        for _ in 0..10 {
            let posted = link
                .call("post", json!({"to": to.id, "letter": "x"}))
                .await
                .unwrap();
            match client::text(&posted) {
                Ok(_) => assert!(n < 10, "an eleventh box took Mallory's letters"),
                Err(refusal) => {
                    assert_eq!(n, 10, "{refusal}");
                    assert!(refusal.contains("too much waiting"), "{refusal}");
                }
            }
        }
    }
}

/// Makes a file look as if it was last written `days` ago.
fn age(path: &Path, days: u64) {
    let then = std::time::SystemTime::now() - Duration::from_secs(days * 24 * 3600);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(then)
        .unwrap();
}

#[tokio::test]
async fn letters_nobody_collects_are_cleared_away() {
    let w = World::new();
    let (alice, bob) = (w.agent("alice"), w.agent("bob"));
    w.publish(&bob).await;
    post::send(&mut w.link(&alice), &alice.postbox, &bob.id, json!(1))
        .await
        .unwrap();
    // Eight days pass. Bob never comes, and nobody writes to him again.
    let store = w.dir.path().join("store");
    let held = store.join("boxes").join(&bob.id);
    for letter in fs::read_dir(&held).unwrap() {
        age(&letter.unwrap().path(), 8);
    }
    age(&store.join("swept"), 8);
    // Someone else uses the mailbox.
    let nobody = w
        .link(&alice)
        .call("lookup", json!({"id": alice.id}))
        .await
        .unwrap();
    assert!(client::text(&nobody).is_err());
    assert!(!held.exists(), "the box is gone with its letter");
}

#[tokio::test]
async fn a_half_written_file_in_a_box_costs_no_letters() {
    let w = World::new();
    let (alice, bob) = (w.agent("alice"), w.agent("bob"));
    w.publish(&bob).await;
    let send = |text: &'static str| {
        let (w, alice, bob) = (&w, &alice, &bob);
        async move {
            post::send(&mut w.link(alice), &alice.postbox, &bob.id, json!(text))
                .await
                .unwrap();
        }
    };
    send("first").await;
    // A mailbox that stopped while writing left this behind, and it reads
    // as a letter.
    let held = w.dir.path().join("store/boxes").join(&bob.id);
    let stale = json!({"from": alice.id, "at": 0, "letter": "x"}).to_string();
    fs::write(held.join("00000000000000000001-0badc0de.tmp"), stale).unwrap();

    let letters = w.collect(&bob).await;
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].body, "first");
    assert!(w.collect(&bob).await.is_empty());

    // A name that is no letter's does not keep the others from going.
    send("second").await;
    let mut link = w.link(&bob);
    let waiting = link.call("collect", json!({})).await.unwrap();
    let waiting: Value = serde_json::from_str(&client::text(&waiting).unwrap()).unwrap();
    let names = json!(["../../cards", "not a name.tmp", 7, waiting[0]["name"]]);
    let discarded = link.call("discard", json!({"names": names})).await.unwrap();
    assert!(client::text(&discarded).is_ok());
    assert!(w.collect(&bob).await.is_empty());
    assert!(w.dir.path().join("store/cards").exists());
}

#[tokio::test]
async fn a_worker_that_stops_halfway_loses_no_letters() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    let grant = w.grant(&caller, read_notes());
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;

    // The worker cannot write its done-list, and stops.
    let list = w.dir.path().join("worker/letters-done");
    fs::create_dir(&list).unwrap();
    let mut link = w.link(&w.worker);
    let stopped = post::work(&mut link, &w.worker.postbox, &w.tools, &mut w.done).await;
    assert!(stopped.is_err());
    assert!(w.collect(&caller).await.is_empty(), "nothing ran");

    // Next time, both tasks are still there.
    fs::remove_dir(&list).unwrap();
    assert_eq!(w.worker_looks().await, 2);
    assert_eq!(w.collect(&caller).await.len(), 2);
    assert_eq!(w.worker_looks().await, 0, "and gone once done");
    assert!(w.collect(&w.worker).await.is_empty());
}

#[tokio::test]
async fn a_call_that_gets_no_answer_is_given_up() {
    // The other side takes the request and says nothing.
    let (near, _far) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(near);
    let mut silent: Link = Remote::new(read, write, None);
    let wait = Duration::from_millis(200);
    let refusal = silent
        .call_within(wait, "collect", json!({}))
        .await
        .unwrap_err();
    assert!(format!("{refusal:#}").contains("no answer"), "{refusal:#}");
    // What comes next on that stream could be the late answer.
    assert!(
        silent
            .call_within(wait, "collect", json!({}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn a_task_that_never_finishes_is_answered_with_an_error() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    // The worker's tools take every request and never answer.
    w.tools = gate(
        &w.dir.path().join("stuck"),
        &w.tools_owner,
        &w.worker.id,
        &["sh", "-c", "cat >/dev/null"],
    );
    let grant = w.grant(&caller, read_notes());
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;

    let limits = post::Limits {
        task: Duration::from_millis(500),
        ..Default::default()
    };
    let mut link = w.link(&w.worker);
    let ran = post::work_within(&mut link, &w.worker.postbox, &w.tools, &mut w.done, limits)
        .await
        .unwrap();
    assert_eq!(ran, 2, "the second task is reached");
    let replies = w.collect(&caller).await;
    assert_eq!(replies.len(), 2);
    for reply in &replies {
        let error = reply.body["error"].as_str().unwrap();
        assert!(error.contains("given up"), "{error}");
    }
}

#[tokio::test]
async fn a_result_that_grows_too_large_when_sealed_is_still_answered() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    // Under half a letter as it stands, and over a whole one once every
    // quote and backslash in it has been escaped twice.
    let awkward = "\"\\".repeat(900_000);
    fs::write(w.dir.path().join("files/awkward.txt"), &awkward).unwrap();
    let terms = Terms {
        tools: vec!["read_file".into()],
        ..Terms::default()
    };
    let grant = w.grant(&caller, terms);
    w.ask_to_read(&caller, "awkward.txt", &grant).await;

    assert_eq!(w.worker_looks().await, 1);
    let replies = w.collect(&caller).await;
    assert_eq!(replies.len(), 1, "the caller hears what became of its task");
    let error = replies[0].body["error"].as_str().unwrap();
    assert!(error.contains("too large"), "{error}");
}

#[tokio::test]
async fn a_task_whose_answer_cannot_be_sent_is_not_run() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    let grant = w.grant(
        &caller,
        Terms {
            calls: Some(1),
            ..read_notes()
        },
    );
    // The caller has left no card, so nothing can be written back to it.
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    assert_eq!(w.worker_looks().await, 0);
    assert!(
        !w.dir.path().join("worker/spent.json").exists(),
        "and the grant's one call is not spent"
    );
    assert!(w.collect(&w.worker).await.is_empty(), "the letter is gone");

    w.publish(&caller).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    assert_eq!(w.worker_looks().await, 1);
    assert_eq!(
        answer(&w.collect(&caller).await[0]).unwrap(),
        "field notes\n"
    );
}

#[tokio::test]
async fn what_the_mailbox_and_the_worker_keep_is_for_their_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    let grant = w.grant(&caller, read_notes());
    w.ask_to_read(&caller, "notes.txt", &grant).await;
    w.ask_to_read(&caller, "notes.txt", &grant).await;

    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let store = w.dir.path().join("store");
    let held = store.join("boxes").join(&w.worker.id);
    assert_eq!(mode(&store.join("boxes")), 0o700);
    assert_eq!(mode(&store.join("cards")), 0o700);
    assert_eq!(mode(&held), 0o700);
    for kept in [&held, &store.join("cards")] {
        for file in fs::read_dir(kept).unwrap() {
            assert_eq!(mode(&file.unwrap().path()), 0o600);
        }
    }
    assert_eq!(w.worker_looks().await, 2);
    assert_eq!(mode(&w.dir.path().join("worker/letters-done")), 0o600);
}

#[tokio::test]
async fn a_letter_can_carry_a_file_and_bring_one_back() {
    let mut w = World::new();
    let caller = w.agent("caller");
    w.publish(&w.worker).await;
    w.publish(&caller).await;
    let grant = w.grant(
        &caller,
        Terms {
            tools: vec!["echo".into()],
            max_bytes: Some(400_000),
            ..Terms::default()
        },
    );
    // A third of a megabyte: ten times what a letter used to hold.
    let file = "0123456789abcdef".repeat(20_000);
    let task = post::task("echo", json!({"text": file}), &grant);
    post::send(&mut w.link(&caller), &caller.postbox, &w.worker.id, task)
        .await
        .unwrap();
    // One over the grant's limit is refused by the worker, by letter.
    let task = post::task("echo", json!({"text": "x".repeat(400_001)}), &grant);
    post::send(&mut w.link(&caller), &caller.postbox, &w.worker.id, task)
        .await
        .unwrap();

    assert_eq!(w.worker_looks().await, 2);
    let replies = w.collect(&caller).await;
    assert_eq!(replies.len(), 2);
    assert!(
        answer(&replies[0]).unwrap() == file,
        "the file came back whole"
    );
    let refusal = answer(&replies[1]).unwrap_err();
    assert!(
        refusal.starts_with("REFUSED") && refusal.contains("bytes"),
        "{refusal}"
    );
}
