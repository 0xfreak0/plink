//! What a worker remembers about grants: how much of each budget is spent,
//! and which blocks are revoked. Both live in the worker's directory.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Call counts per budget, written to disk before a call runs, so that a
/// restart does not refill a budget.
pub struct Ledger {
    path: PathBuf,
    spent: HashMap<String, u64>,
    /// Calls being checked right now. They count as spent until they are
    /// charged or let go, and are never written to disk.
    held: HashMap<String, u64>,
}

impl Ledger {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let path = dir.join("spent.json");
        let spent = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path,
            spent,
            held: HashMap::new(),
        })
    }

    /// The name a budget is counted under: the identifier of the block
    /// that declares it, then its own. A block can therefore only charge
    /// counters of its own, whatever budget it names.
    pub fn key(block: &str, budget: &str) -> String {
        format!("{block}/{budget}")
    }

    fn count(&self, key: &str) -> u64 {
        let of = |map: &HashMap<String, u64>| map.get(key).copied().unwrap_or(0);
        of(&self.spent).saturating_add(of(&self.held))
    }

    /// The count so far under each of `keys`, in their order.
    pub fn spent(&self, keys: &[String]) -> Vec<u64> {
        keys.iter().map(|key| self.count(key)).collect()
    }

    /// The count so far under each of `keys`, and one call set aside
    /// under each until it is charged or let go.
    pub fn hold(&mut self, keys: &[String]) -> Vec<u64> {
        let counts = self.spent(keys);
        for key in keys {
            *self.held.entry(key.clone()).or_insert(0) += 1;
        }
        counts
    }

    /// Lets go of a call that was set aside and is not to be charged.
    pub fn release(&mut self, keys: &[String]) {
        for key in keys {
            if let Some(n) = self.held.get_mut(key) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    self.held.remove(key);
                }
            }
        }
    }

    /// Turns a call that was set aside into one that is spent, on disk.
    /// If it cannot be written the call counts for nothing.
    pub fn charge(&mut self, keys: &[String]) -> io::Result<()> {
        self.release(keys);
        if keys.is_empty() {
            return Ok(());
        }
        for key in keys {
            *self.spent.entry(key.clone()).or_insert(0) += 1;
        }
        let written = self.write();
        if written.is_err() {
            self.take_back(keys);
        }
        written
    }

    /// Gives back a call that was charged and then did not run.
    pub fn refund(&mut self, keys: &[String]) -> io::Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        self.take_back(keys);
        self.write()
    }

    fn take_back(&mut self, keys: &[String]) {
        for key in keys {
            if let Some(n) = self.spent.get_mut(key) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// Replaces the file whole, and makes the replacement itself last
    /// through a power cut.
    fn write(&self) -> io::Result<()> {
        let tmp = self.path.with_extension("json.tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&serde_json::to_vec(&self.spent)?)?;
        file.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => File::open(dir)?.sync_all(),
            _ => File::open(".")?.sync_all(),
        }
    }
}

/// A block identifier as the gate writes it: 128 hex characters, in lower
/// case. `None` for anything else.
fn identifier(text: &str) -> Option<String> {
    let text = text.trim();
    (text.len() == 128 && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

/// The block identifiers this worker refuses. Read on every check, so a
/// revocation takes effect on the next call.
pub fn revoked(dir: &Path) -> io::Result<HashSet<String>> {
    match fs::read_to_string(dir.join("revoked")) {
        Ok(text) => Ok(text
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e),
    }
}

/// Adds a block identifier to the worker's revoked list. Anything that
/// is not a whole identifier is refused, since it would revoke nothing.
pub fn revoke(dir: &Path, id: &str) -> io::Result<()> {
    let Some(id) = identifier(id) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a block identifier is 128 hex characters; copy it whole from `plink grant inspect`",
        ));
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("revoked"))?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    // One write, so that two revocations at once cannot run together.
    file.write_all(format!("{id}\n").as_bytes())?;
    file.sync_all()
}
