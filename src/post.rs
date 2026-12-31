//! Using a mailbox: leaving a card, sending and collecting letters, and a
//! worker doing the tasks that come to it by letter.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{self, Remote};
use crate::gate::Gate;
use crate::letter::{Letter, MAX_LETTER, Postbox, check_card};

/// How long the mailbox may take to answer one call. A letter can be
/// several megabytes over a slow line.
pub const MAILBOX_WAIT: Duration = Duration::from_secs(120);
/// How long a task that came by letter may take.
pub const TASK_WAIT: Duration = client::CALL_TIMEOUT;

/// Calls one of the mailbox's tools and returns its text, waiting at most
/// `wait` for it.
async fn tool<R, W>(
    mailbox: &mut Remote<R, W>,
    wait: Duration,
    name: &str,
    arguments: Value,
) -> Result<String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let result = mailbox.call_within(wait, name, arguments).await?;
    client::text(&result).map_err(|refusal| anyhow!("the mailbox: {refusal}"))
}

/// Leaves this agent's card at the mailbox, so that others can write to it.
pub async fn publish<R, W>(mailbox: &mut Remote<R, W>, postbox: &Postbox) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let card = json!({"card": postbox.card()});
    tool(mailbox, MAILBOX_WAIT, "publish", card).await?;
    Ok(())
}

/// Seals `body` to `to`, whose card is looked up at the mailbox and checked
/// against its key, and leaves the letter there. Returns the letter's ID.
pub async fn send<R, W>(
    mailbox: &mut Remote<R, W>,
    postbox: &Postbox,
    to: &str,
    body: Value,
) -> Result<String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let card = tool(mailbox, MAILBOX_WAIT, "lookup", json!({"id": to})).await?;
    let card: Value = serde_json::from_str(&card).context("a card that is not JSON")?;
    let (id, sealed) = postbox.seal(&card, to, body)?;
    let post = json!({"to": to, "letter": sealed});
    tool(mailbox, MAILBOX_WAIT, "post", post).await?;
    Ok(id)
}

/// Collects one batch of this agent's letters, opens them, and removes
/// them from the mailbox. A letter that does not open is removed too.
pub async fn collect<R, W>(mailbox: &mut Remote<R, W>, postbox: &Postbox) -> Result<Vec<Letter>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let held = tool(mailbox, MAILBOX_WAIT, "collect", json!({})).await?;
    let held: Vec<Value> = serde_json::from_str(&held).context("letters that are not JSON")?;
    let mut letters = Vec::new();
    let mut names = Vec::new();
    for item in &held {
        names.push(&item["name"]);
        match postbox.unseal(item["letter"].as_str().unwrap_or_default()) {
            Ok(letter) => letters.push(letter),
            Err(e) => eprintln!("plink: a letter was thrown away: {e:#}"),
        }
    }
    if !names.is_empty() {
        tool(mailbox, MAILBOX_WAIT, "discard", json!({"names": names})).await?;
    }
    Ok(letters)
}

/// The letters a worker has already acted on, kept on disk where only its
/// owner can read it. A letter's ID is written here before its task runs,
/// so a task is done at most once, even if the same letter is delivered
/// again or the worker stops halfway.
pub struct Done {
    path: PathBuf,
    ids: HashSet<String>,
}

impl Done {
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        let path = dir.join("letters-done");
        let ids = match fs::read_to_string(&path) {
            Ok(text) => text.lines().map(str::to_owned).collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashSet::new(),
            Err(e) => return Err(e),
        };
        Ok(Self { path, ids })
    }

    /// Records `id`. `false` if it was already there.
    fn claim(&mut self, id: &str) -> std::io::Result<bool> {
        if self.ids.contains(id) {
            return Ok(false);
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        writeln!(file, "{id}")?;
        file.sync_all()?;
        self.ids.insert(id.to_owned());
        Ok(true)
    }
}

/// How long a worker waits on the mailbox and on a task.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// For the mailbox to answer one call.
    pub mailbox: Duration,
    /// For one task to finish.
    pub task: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            mailbox: MAILBOX_WAIT,
            task: TASK_WAIT,
        }
    }
}

/// Collects a worker's letters and does the tasks among them: each runs
/// through the gate as a call from the letter's signer under the grant the
/// letter carries, and the result goes back by letter. Returns how many
/// tasks ran.
///
/// A letter stays in the mailbox until it is in the done-list or has been
/// turned down, so a worker that stops halfway finds the rest next time.
/// A letter that is not a task is left where it is, for `plink letter
/// collect`: a worker reads its mailbox for work, not for mail.
pub async fn work<R, W>(
    mailbox: &mut Remote<R, W>,
    postbox: &Postbox,
    gate: &Arc<Gate>,
    done: &mut Done,
) -> Result<usize>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    work_within(mailbox, postbox, gate, done, Limits::default()).await
}

/// `work`, with the waits chosen by the caller.
pub async fn work_within<R, W>(
    mailbox: &mut Remote<R, W>,
    postbox: &Postbox,
    gate: &Arc<Gate>,
    done: &mut Done,
    limits: Limits,
) -> Result<usize>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let wait = limits.mailbox;
    let mut ran = 0;
    // The name of the last letter looked at. Letters left in the mailbox
    // are passed by asking for those after it.
    let mut after = String::new();
    loop {
        let held = tool(mailbox, wait, "collect", json!({"after": after})).await?;
        let held: Vec<Value> = serde_json::from_str(&held).context("letters that are not JSON")?;
        if held.is_empty() {
            return Ok(ran);
        }
        for item in &held {
            let name = item["name"]
                .as_str()
                .filter(|name| *name > after.as_str())
                .context("the mailbox handed over its letters out of order")?;
            after = name.to_owned();
            let discard = json!({"names": [name]});
            let letter = match postbox.unseal(item["letter"].as_str().unwrap_or_default()) {
                Ok(letter) => letter,
                Err(e) => {
                    eprintln!("plink: a letter was thrown away: {e:#}");
                    tool(mailbox, wait, "discard", discard).await?;
                    continue;
                }
            };
            let body = &letter.body;
            if body["kind"] != "task" {
                continue;
            }
            // Turned down before anything is spent on it: a task that
            // names no tool or grant, or whose answer could not be sent.
            let card = match (body["tool"].as_str(), body["grant"].as_str()) {
                (Some(_), Some(_)) => card_of(mailbox, wait, &letter.from).await?,
                _ => Err(anyhow!("it names no tool or no grant")),
            };
            let card = match card {
                Ok(card) => card,
                Err(e) => {
                    eprintln!(
                        "plink: the task in letter {} was not done: {e:#}",
                        letter.id
                    );
                    tool(mailbox, wait, "discard", discard).await?;
                    continue;
                }
            };
            // From here the letter is in the done-list, and may go once
            // its task has run. If the worker stops first, the letter
            // comes again and is removed then.
            if done.claim(&letter.id)? {
                let tool = body["tool"].as_str().unwrap_or_default();
                let grant = body["grant"].as_str().unwrap_or_default();
                let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
                let call = gate.call_once(&letter.from, grant, tool, arguments);
                let outcome = match tokio::time::timeout(limits.task, call).await {
                    Ok(outcome) => outcome,
                    Err(_) => Err(anyhow!(
                        "the task was given up after {} seconds",
                        limits.task.as_secs_f32()
                    )),
                };
                ran += 1;
                let reply = match outcome {
                    Ok(result) => json!({"kind": "result", "re": letter.id, "result": result}),
                    Err(e) => json!({"kind": "result", "re": letter.id, "error": format!("{e:#}")}),
                };
                if let Err(e) = answer(mailbox, wait, postbox, &card, &letter, reply).await {
                    eprintln!(
                        "plink: the answer to letter {} could not be sent: {e:#}",
                        letter.id
                    );
                }
            }
            tool(mailbox, wait, "discard", discard).await?;
        }
    }
}

/// The card `id` left at the mailbox, checked against its key. The outer
/// error is the mailbox not answering; the inner one is a card that is
/// missing or not `id`'s own.
async fn card_of<R, W>(
    mailbox: &mut Remote<R, W>,
    wait: Duration,
    id: &str,
) -> Result<Result<Value>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let found = mailbox
        .call_within(wait, "lookup", json!({"id": id}))
        .await?;
    Ok(client::text(&found)
        .map_err(|refusal| anyhow!("the mailbox: {refusal}"))
        .and_then(|card| serde_json::from_str::<Value>(&card).context("a card that is not JSON"))
        .and_then(|card| check_card(&card, id).map(|()| card)))
}

/// Sends `reply` back to the signer of `letter`. A reply that would not
/// fit in a letter once sealed is replaced by one that says so.
async fn answer<R, W>(
    mailbox: &mut Remote<R, W>,
    wait: Duration,
    postbox: &Postbox,
    card: &Value,
    letter: &Letter,
    reply: Value,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let to = &letter.from;
    let (_, mut sealed) = postbox.seal(card, to, reply)?;
    if sealed.len() > MAX_LETTER {
        let reply = json!({"kind": "result", "re": letter.id, "error": "the result is too large for a letter"});
        sealed = postbox.seal(card, to, reply)?.1;
    }
    tool(mailbox, wait, "post", json!({"to": to, "letter": sealed})).await?;
    Ok(())
}

/// A task for `worker`, as the body of a letter.
pub fn task(tool: &str, arguments: Value, grant: &str) -> Value {
    json!({"kind": "task", "tool": tool, "arguments": arguments, "grant": grant})
}
