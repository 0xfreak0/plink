//! A mailbox: an MCP server that holds sealed letters for agents that are
//! away. Put it behind a gate like any other server:
//! `plink serve --allow-any ... -- plink mailbox --store DIR`.
//!
//! It learns who posted to whom, when and how much. It cannot read a
//! letter, and it cannot change a card without the change showing.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::letter::{MAX_LETTER, check_card};
use crate::server::Tools;

/// Letters handed over by one `collect`. Small enough to fit in one line.
const BATCH: usize = 8;
/// Letters one recipient may have waiting.
const MAX_WAITING: usize = 100;
/// The most bytes of letters kept for one agent.
const MAX_HELD: usize = 24 << 20;
/// Letters one sender may have waiting for one recipient.
const MAX_FROM_ONE: usize = 10;
/// How long an uncollected letter is kept.
const KEPT: Duration = Duration::from_secs(7 * 24 * 3600);

pub struct Mailbox {
    store: PathBuf,
}

/// An endpoint ID, which is also safe as a file name.
fn is_id(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.len() <= 64 && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn io(e: std::io::Error) -> String {
    format!("the mailbox could not use its store: {e}")
}

impl Mailbox {
    pub fn new(store: PathBuf) -> std::io::Result<Self> {
        fs::create_dir_all(store.join("cards"))?;
        fs::create_dir_all(store.join("boxes"))?;
        Ok(Self { store })
    }

    fn card(&self, id: &str) -> PathBuf {
        self.store.join("cards").join(format!("{id}.json"))
    }

    /// The letters waiting for `id`, oldest first, after throwing away any
    /// kept too long.
    fn waiting(&self, id: &str) -> Result<Vec<(String, Value)>, String> {
        let dir = self.store.join("boxes").join(id);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut letters = Vec::new();
        for entry in entries {
            let entry = entry.map_err(io)?;
            let age = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok());
            if age.is_some_and(|age| age > KEPT) {
                let _ = fs::remove_file(entry.path());
                continue;
            }
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(letter) = serde_json::from_str(&text) else {
                continue;
            };
            letters.push((entry.file_name().to_string_lossy().into_owned(), letter));
        }
        letters.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(letters)
    }

    fn post(&self, from: &str, to: &str, letter: &str) -> Result<String, String> {
        if !is_id(to) {
            return Err("\"to\" is not an endpoint ID".to_owned());
        }
        if letter.len() > MAX_LETTER {
            return Err(format!("a letter may be at most {MAX_LETTER} bytes"));
        }
        let waiting = self.waiting(to)?;
        // Everything waiting is handed over in one answer.
        let held: usize = waiting
            .iter()
            .map(|(_, l)| l["letter"].as_str().map_or(0, str::len))
            .sum();
        if waiting.len() >= MAX_WAITING || held + letter.len() > MAX_HELD {
            return Err("that mailbox is full".to_owned());
        }
        if waiting.iter().filter(|(_, l)| l["from"] == from).count() >= MAX_FROM_ONE {
            return Err(format!(
                "you already have {MAX_FROM_ONE} letters waiting there"
            ));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        // Named by time, so that a listing by name is in order of arrival.
        let name = format!(
            "{:020}-{}",
            now.as_nanos(),
            hex::encode(rand::random::<[u8; 4]>())
        );
        let dir = self.store.join("boxes").join(to);
        fs::create_dir_all(&dir).map_err(io)?;
        let held = json!({"from": from, "at": now.as_secs(), "letter": letter});
        write_whole(&dir.join(&name), &held.to_string()).map_err(io)?;
        Ok(name)
    }
}

/// Writes a file so that a reader sees all of it or none of it.
fn write_whole(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

impl Tools for Mailbox {
    fn list(&self) -> Value {
        let tool = |name: &str, description: &str, properties: Value, required: Value| {
            json!({
                "name": name,
                "description": description,
                "inputSchema": {"type": "object", "properties": properties, "required": required},
            })
        };
        let text = json!({"type": "string"});
        json!([
            tool(
                "publish",
                "Leaves your signed letter key here for others to write to you.",
                json!({"card": {"type": "object"}}),
                json!(["card"]),
            ),
            tool(
                "lookup",
                "Returns the card an agent left here.",
                json!({"id": text}),
                json!(["id"])
            ),
            tool(
                "post",
                "Leaves a sealed letter for an agent.",
                json!({"to": text, "letter": text}),
                json!(["to", "letter"]),
            ),
            tool(
                "collect",
                "Returns some of the letters waiting for you.",
                json!({}),
                json!([])
            ),
            tool(
                "discard",
                "Removes letters you have collected.",
                json!({"names": {"type": "array", "items": text}}),
                json!(["names"]),
            ),
        ])
    }

    fn call(
        &mut self,
        name: &str,
        arguments: &Value,
        peer: Option<&str>,
    ) -> Result<String, String> {
        // Whose mailbox this is comes from the gate, never from the caller.
        let peer = peer
            .filter(|p| is_id(p))
            .ok_or("a mailbox must sit behind a plink gate")?;
        let text = |key: &str| {
            arguments[key]
                .as_str()
                .ok_or_else(|| format!("{name} needs a string {key:?}"))
        };
        match name {
            "publish" => {
                let card = &arguments["card"];
                check_card(card, peer).map_err(|e| format!("{e:#}"))?;
                write_whole(&self.card(peer), &card.to_string()).map_err(io)?;
                Ok("published".to_owned())
            }
            "lookup" => {
                let id = text("id")?;
                if !is_id(id) {
                    return Err("\"id\" is not an endpoint ID".to_owned());
                }
                fs::read_to_string(self.card(id)).map_err(|_| format!("{id} has left no card here"))
            }
            "post" => self.post(peer, text("to")?, text("letter")?),
            "collect" => {
                let letters: Vec<Value> = self
                    .waiting(peer)?
                    .into_iter()
                    .take(BATCH)
                    .map(|(name, mut letter)| {
                        letter["name"] = name.into();
                        letter
                    })
                    .collect();
                Ok(Value::Array(letters).to_string())
            }
            "discard" => {
                let names = arguments["names"]
                    .as_array()
                    .ok_or("discard needs a list of names")?;
                for name in names {
                    let name = name
                        .as_str()
                        .filter(|n| is_name(n))
                        .ok_or("not a letter's name")?;
                    let _ = fs::remove_file(self.store.join("boxes").join(peer).join(name));
                }
                Ok("discarded".to_owned())
            }
            _ => Err(format!("no tool named {name:?}")),
        }
    }
}
