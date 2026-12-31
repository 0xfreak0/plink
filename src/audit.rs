//! The record each side keeps: one JSON object per line, appended before the
//! side acts on it.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// The file, and whether the last line written to it was cut short.
pub struct Audit(Mutex<(File, bool)>);

/// A long string, such as a file sent as text, is recorded as its length
/// and digest: enough to say which file it was, and no copy of it.
fn shorten(value: &mut Value) {
    match value {
        Value::String(s) if s.len() > 4096 => {
            let digest = hex::encode(Sha256::digest(s.as_bytes()));
            *s = format!("<{} bytes, sha256 {digest}>", s.len());
        }
        Value::Array(items) => items.iter_mut().for_each(shorten),
        Value::Object(map) => map.values_mut().for_each(shorten),
        _ => {}
    }
}

/// How long a value is written out as JSON, and the digest of that text,
/// without writing it out.
struct Measure {
    bytes: usize,
    hash: Sha256,
}

impl Write for Measure {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes += buf.len();
        self.hash.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What stands in the record for a value too large to keep, or one sent
/// by somebody with no claim on the record's space: its length as JSON
/// and the digest of that JSON.
pub fn summary(value: &Value) -> Value {
    let mut measure = Measure {
        bytes: 0,
        hash: Sha256::new(),
    };
    // Measuring cannot fail.
    let _ = serde_json::to_writer(&mut measure, value);
    json!({"bytes": measure.bytes, "sha256": hex::encode(measure.hash.finalize())})
}

impl Audit {
    /// Opens the record, for its owner alone to read: it holds what was
    /// asked, word for word.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(Permissions::from_mode(0o600))?;
        Ok(Self(Mutex::new((file, false))))
    }

    /// Appends `entry` with the time added. The line is on disk when this
    /// returns.
    pub fn record(&self, mut entry: Map<String, Value>) -> io::Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        entry.insert("ts".into(), now.into());
        let mut entry = Value::Object(entry);
        shorten(&mut entry);
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (file, torn) = &mut *guard;
        // After a line that was cut short, start on a line of its own.
        let mut line = if *torn {
            "\n".to_owned()
        } else {
            String::new()
        };
        line.push_str(&entry.to_string());
        line.push('\n');
        let written = file
            .write_all(line.as_bytes())
            .and_then(|()| file.sync_data());
        *torn = written.is_err();
        written
    }
}
