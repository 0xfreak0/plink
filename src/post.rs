//! Using a mailbox: leaving a card, sending and collecting letters, and a
//! worker doing the tasks that come to it by letter.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::client::{self, Remote};
use crate::gate::Gate;
use crate::letter::{Letter, MAX_LETTER, Postbox};

/// Calls one of the mailbox's tools and returns its text.
async fn tool<R, W>(mailbox: &mut Remote<R, W>, name: &str, arguments: Value) -> Result<String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let result = mailbox.call(name, arguments).await?;
    client::text(&result).map_err(|refusal| anyhow!("the mailbox: {refusal}"))
}

/// Leaves this agent's card at the mailbox, so that others can write to it.
pub async fn publish<R, W>(mailbox: &mut Remote<R, W>, postbox: &Postbox) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tool(mailbox, "publish", json!({"card": postbox.card()})).await?;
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
    let card = tool(mailbox, "lookup", json!({"id": to})).await?;
    let card: Value = serde_json::from_str(&card).context("a card that is not JSON")?;
    let (id, sealed) = postbox.seal(&card, to, body)?;
    tool(mailbox, "post", json!({"to": to, "letter": sealed})).await?;
    Ok(id)
}

/// Collects one batch of this agent's letters, opens them, and removes
/// them from the mailbox. A letter that does not open is removed too.
pub async fn collect<R, W>(mailbox: &mut Remote<R, W>, postbox: &Postbox) -> Result<Vec<Letter>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let held = tool(mailbox, "collect", json!({})).await?;
    let held: Vec<Value> = serde_json::from_str(&held).context("letters that are not JSON")?;
    let mut letters = Vec::new();
    let mut names = Vec::new();
    for item in &held {
        names.push(item["name"].clone());
        match postbox.unseal(item["letter"].as_str().unwrap_or_default()) {
            Ok(letter) => letters.push(letter),
            Err(e) => eprintln!("plink: a letter was thrown away: {e:#}"),
        }
    }
    if !names.is_empty() {
        tool(mailbox, "discard", json!({"names": names})).await?;
    }
    Ok(letters)
}

/// The letters a worker has already acted on, kept on disk. A letter's ID
/// is written here before its task runs, so a task is done at most once,
/// even if the same letter is delivered again or the worker stops halfway.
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
            .open(&self.path)?;
        writeln!(file, "{id}")?;
        file.sync_all()?;
        self.ids.insert(id.to_owned());
        Ok(true)
    }
}

/// Collects a worker's letters and does the tasks among them: each runs
/// through the gate as a call from the letter's signer under the grant the
/// letter carries, and the result goes back by letter. Returns how many
/// tasks ran.
///
/// A letter that is not a task is thrown away: a worker reads its mailbox
/// for work, not for mail.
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
    let mut ran = 0;
    loop {
        let letters = collect(mailbox, postbox).await?;
        if letters.is_empty() {
            return Ok(ran);
        }
        for letter in letters {
            let body = &letter.body;
            let (Some(tool), Some(grant)) = (body["tool"].as_str(), body["grant"].as_str()) else {
                continue;
            };
            if body["kind"] != "task" || !done.claim(&letter.id)? {
                continue;
            }
            let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let outcome = gate.call_once(&letter.from, grant, tool, arguments).await;
            ran += 1;
            let mut reply = match outcome {
                Ok(result) => json!({"kind": "result", "re": letter.id, "result": result}),
                Err(e) => json!({"kind": "result", "re": letter.id, "error": format!("{e:#}")}),
            };
            if reply.to_string().len() > MAX_LETTER / 2 {
                reply = json!({"kind": "result", "re": letter.id, "error": "the result is too large for a letter"});
            }
            if let Err(e) = send(mailbox, postbox, &letter.from, reply).await {
                eprintln!(
                    "plink: the answer to letter {} could not be sent: {e:#}",
                    letter.id
                );
            }
        }
    }
}

/// A task for `worker`, as the body of a letter.
pub fn task(tool: &str, arguments: Value, grant: &str) -> Value {
    json!({"kind": "task", "tool": tool, "arguments": arguments, "grant": grant})
}
