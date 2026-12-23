//! The record each side keeps: one JSON object per line, appended before the
//! side acts on it.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

pub struct Audit(Mutex<File>);

/// A long string, such as a file sent as text, is recorded as its length
/// and digest: enough to say which file it was, and no copy of it.
fn shorten(value: &mut Value) {
    match value {
        Value::String(s) if s.len() > 4096 => {
            use sha2::Digest;
            let digest = hex::encode(sha2::Sha256::digest(s.as_bytes()));
            *s = format!("<{} bytes, sha256 {digest}>", s.len());
        }
        Value::Array(items) => items.iter_mut().for_each(shorten),
        Value::Object(map) => map.values_mut().for_each(shorten),
        _ => {}
    }
}

impl Audit {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self(Mutex::new(file)))
    }

    /// Appends `entry` with the time added. The line is on its way to disk
    /// when this returns.
    pub fn record(&self, mut entry: Map<String, Value>) -> io::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        entry.insert("ts".into(), now.into());
        let mut entry = Value::Object(entry);
        shorten(&mut entry);
        let mut line = entry.to_string();
        line.push('\n');
        let mut file = self.0.lock().unwrap_or_else(|e| e.into_inner());
        file.write_all(line.as_bytes())?;
        file.flush()
    }
}
