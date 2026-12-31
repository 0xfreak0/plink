//! A mailbox: an MCP server that holds sealed letters for agents that are
//! away. Put it behind a gate like any other server:
//! `plink serve --allow-any ... -- plink mailbox --store DIR`.
//!
//! It learns who posted to whom, when and how much. It cannot read a
//! letter, and it cannot change a card without the change showing.
//!
//! In its store, `cards/ID.json` is the card an agent left, and
//! `boxes/ID/TIME-RANDOM-SENDER` is one letter waiting for `ID`. The
//! sender is in the name so that what each sender has waiting can be
//! added up without opening a letter.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::letter::{MAX_LETTER, clean_card};
use crate::server::Tools;

/// Letters handed over by one `collect`.
const BATCH: usize = 8;
/// Letters one recipient may have waiting.
const MAX_WAITING: usize = 100;
/// The most bytes of letters kept for one agent. One `collect` hands over
/// at most this much, which fits in one answer.
const MAX_HELD: u64 = 24 << 20;
/// What the mailbox writes around a letter when it stores it, at most.
const WRAP: u64 = 512;
/// Letters one sender may have waiting for one recipient,
const MAX_FROM_ONE: usize = 10;
/// and their bytes: one letter of the largest size, so that no sender
/// alone can fill another agent's box.
const MAX_BYTES_FROM_ONE: u64 = MAX_LETTER as u64 + WRAP;
/// Letters one sender may have waiting in the whole mailbox,
const MAX_FROM_ONE_ANYWHERE: usize = 100;
/// and their bytes.
const MAX_BYTES_FROM_ONE_ANYWHERE: u64 = 4 * MAX_BYTES_FROM_ONE;
/// The most the mailbox keeps for everyone together. A letter counts for
/// at least `BLOCK` bytes, which bounds the number of files as well.
const MAX_STORED: u64 = 1 << 30;
const BLOCK: u64 = 4096;
/// Agents that may have a card here.
const MAX_CARDS: usize = 50_000;
/// How long an uncollected letter is kept.
const KEPT: Duration = Duration::from_secs(7 * 24 * 3600);
/// How long a card is kept after it was last published.
const CARD_KEPT: Duration = Duration::from_secs(90 * 24 * 3600);
/// How long a file being written may take before it counts as abandoned.
const WRITING: Duration = Duration::from_secs(600);
/// How often the whole store is cleared of what has been kept too long.
const SWEEP_EVERY: Duration = Duration::from_secs(3600);

pub struct Mailbox {
    store: PathBuf,
}

/// An endpoint ID, which is also safe as a file name.
fn is_id(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.len() <= 96 && text.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Who posted the letter stored under `name`.
fn sender(name: &str) -> &str {
    name.rsplit_once('-').map_or("", |(_, from)| from)
}

fn io(e: std::io::Error) -> String {
    format!("the mailbox could not use its store: {e}")
}

/// Whether a file was last written longer ago than `limit`.
fn older(meta: &fs::Metadata, limit: Duration) -> bool {
    meta.modified()
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > limit)
}

/// Makes a directory, and any above it, that only its owner can enter.
fn private_dir(path: &Path) -> std::io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// The letters in one box as name and size, oldest first, after throwing
/// away any kept too long. Anything that is not a letter is passed over.
fn letters_in(dir: &Path) -> Vec<(String, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut letters = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !is_name(&name) || !meta.is_file() {
            continue;
        }
        if older(&meta, KEPT) {
            let _ = fs::remove_file(entry.path());
            continue;
        }
        letters.push((name, meta.len()));
    }
    letters.sort();
    letters
}

/// Removes the files in `dir` last written longer ago than `limit`.
fn remove_older(dir: &Path, limit: Duration) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.metadata().is_ok_and(|meta| older(&meta, limit)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

impl Mailbox {
    pub fn new(store: PathBuf) -> std::io::Result<Self> {
        for part in ["cards", "boxes", "tmp"] {
            private_dir(&store.join(part))?;
        }
        let mailbox = Self { store };
        mailbox.sweep()?;
        Ok(mailbox)
    }

    fn card(&self, id: &str) -> PathBuf {
        self.store.join("cards").join(format!("{id}.json"))
    }

    fn boxes(&self) -> PathBuf {
        self.store.join("boxes")
    }

    /// Clears the whole store of what has been kept too long, unless that
    /// was done lately. Without this a box nobody collects from, or posts
    /// to again, would stay for good.
    fn sweep(&self) -> std::io::Result<()> {
        let marker = self.store.join("swept");
        if fs::metadata(&marker).is_ok_and(|meta| !older(&meta, SWEEP_EVERY)) {
            return Ok(());
        }
        self.write_whole(&marker, "")?;
        remove_older(&self.store.join("tmp"), WRITING);
        remove_older(&self.store.join("cards"), CARD_KEPT);
        for entry in fs::read_dir(self.boxes())?.flatten() {
            letters_in(&entry.path());
            // Goes only if nothing is left in it.
            let _ = fs::remove_dir(entry.path());
        }
        Ok(())
    }

    /// Writes a file that only its owner can read, so that a reader sees
    /// all of it or none of it. It is written elsewhere and moved into
    /// place: a half-written file never stands among the letters.
    fn write_whole(&self, path: &Path, text: &str) -> std::io::Result<()> {
        let tmp = self
            .store
            .join("tmp")
            .join(hex::encode(rand::random::<[u8; 12]>()));
        let written = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.write_all(text.as_bytes())?;
            fs::rename(&tmp, path)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written
    }

    /// What `from` has waiting in every box, as letters and bytes, and the
    /// room everything in the mailbox takes.
    fn waiting_from(&self, from: &str) -> Result<(usize, u64, u64), String> {
        let (mut count, mut bytes, mut stored) = (0, 0, 0);
        for entry in fs::read_dir(self.boxes()).map_err(io)?.flatten() {
            for (name, size) in letters_in(&entry.path()) {
                stored += size.max(BLOCK);
                if sender(&name) == from {
                    count += 1;
                    bytes += size;
                }
            }
        }
        Ok((count, bytes, stored))
    }

    fn publish(&self, peer: &str, card: &Value) -> Result<String, String> {
        // Only what the signature covers is kept: a card cannot be used to
        // store anything else here.
        let (card, issued) = clean_card(card, peer).map_err(|e| format!("{e:#}"))?;
        let path = self.card(peer);
        match fs::read_to_string(&path) {
            Ok(held) => {
                let held = serde_json::from_str::<Value>(&held).unwrap_or_default();
                if held["issued"].as_u64().is_some_and(|held| held > issued) {
                    return Err("a newer card of yours is already here".to_owned());
                }
            }
            Err(_) => {
                let cards = fs::read_dir(self.store.join("cards")).map_err(io)?;
                if cards.count() >= MAX_CARDS {
                    return Err("this mailbox has no room for another agent".to_owned());
                }
            }
        }
        self.write_whole(&path, &card.to_string()).map_err(io)?;
        Ok("published".to_owned())
    }

    fn post(&self, from: &str, to: &str, letter: &str) -> Result<String, String> {
        if !is_id(to) {
            return Err("\"to\" is not an endpoint ID".to_owned());
        }
        if letter.len() > MAX_LETTER {
            return Err(format!("a letter may be at most {MAX_LETTER} bytes"));
        }
        // A box is kept only for an agent that has been here, so letters
        // cannot be piled up under names nobody answers to.
        if !self.card(to).exists() {
            return Err(format!("{to} has left no card here"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let held = json!({"from": from, "at": now.as_secs(), "letter": letter}).to_string();
        let size = held.len() as u64;

        let dir = self.boxes().join(to);
        let waiting = letters_in(&dir);
        let room: u64 = waiting.iter().map(|(_, size)| size).sum();
        if waiting.len() >= MAX_WAITING || room + size > MAX_HELD {
            return Err("that mailbox is full".to_owned());
        }
        let mine = || waiting.iter().filter(|(name, _)| sender(name) == from);
        if mine().count() >= MAX_FROM_ONE {
            return Err(format!(
                "you already have {MAX_FROM_ONE} letters waiting there"
            ));
        }
        if mine().map(|(_, size)| size).sum::<u64>() + size > MAX_BYTES_FROM_ONE {
            return Err(format!(
                "you may have at most {MAX_BYTES_FROM_ONE} bytes of letters waiting there; try again when they have been collected"
            ));
        }
        let (count, bytes, stored) = self.waiting_from(from)?;
        if count >= MAX_FROM_ONE_ANYWHERE || bytes + size > MAX_BYTES_FROM_ONE_ANYWHERE {
            return Err(
                "you have too much waiting at this mailbox; try again when some of it has been collected"
                    .to_owned(),
            );
        }
        if stored + size.max(BLOCK) > MAX_STORED {
            return Err("this mailbox is full".to_owned());
        }
        // Named by time, so that a listing by name is in order of arrival.
        let name = format!(
            "{:020}-{}-{from}",
            now.as_nanos(),
            hex::encode(rand::random::<[u8; 4]>())
        );
        private_dir(&dir).map_err(io)?;
        self.write_whole(&dir.join(&name), &held).map_err(io)?;
        Ok(name)
    }

    /// The next letters waiting for `peer` after the one named `after`.
    fn collect(&self, peer: &str, after: &str) -> String {
        let dir = self.boxes().join(peer);
        let letters: Vec<Value> = letters_in(&dir)
            .into_iter()
            .filter(|(name, _)| name.as_str() > after)
            .filter_map(|(name, _)| {
                let text = fs::read_to_string(dir.join(&name)).ok()?;
                let mut letter: Value = serde_json::from_str(&text).ok()?;
                letter["name"] = name.into();
                Some(letter)
            })
            .take(BATCH)
            .collect();
        Value::Array(letters).to_string()
    }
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
                "Returns the oldest letters waiting for you, or with \"after\" the next ones after the letter of that name.",
                json!({"after": text}),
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
            "publish" => self.publish(peer, &arguments["card"]),
            "lookup" => {
                let id = text("id")?;
                if !is_id(id) {
                    return Err("\"id\" is not an endpoint ID".to_owned());
                }
                fs::read_to_string(self.card(id)).map_err(|_| format!("{id} has left no card here"))
            }
            "post" => self.post(peer, text("to")?, text("letter")?),
            "collect" => Ok(self.collect(peer, arguments["after"].as_str().unwrap_or(""))),
            "discard" => {
                let names = arguments["names"]
                    .as_array()
                    .ok_or("discard needs a list of names")?;
                // A name that is no letter's is passed over, so that one
                // bad name does not keep the others from being removed.
                for name in names.iter().filter_map(Value::as_str) {
                    if is_name(name) {
                        let _ = fs::remove_file(self.boxes().join(peer).join(name));
                    }
                }
                Ok("discarded".to_owned())
            }
            _ => Err(format!("no tool named {name:?}")),
        }
    }
}
