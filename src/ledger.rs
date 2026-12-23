//! What a worker remembers about grants: how much of each budget is spent,
//! and which blocks are revoked. Both live in the worker's directory.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Call counts per budget, written to disk before a call runs, so that a
/// restart does not refill a budget.
pub struct Ledger {
    path: PathBuf,
    spent: HashMap<String, u64>,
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
        Ok(Self { path, spent })
    }

    /// A budget is counted under the grant's root block, so that a block
    /// naming another grant's budget cannot spend it.
    fn key(root: &str, budget: &str) -> String {
        format!("{root}/{budget}")
    }

    /// The count so far for each of `budgets`.
    pub fn spent(&self, root: &str, budgets: &[String]) -> HashMap<String, u64> {
        budgets
            .iter()
            .map(|b| {
                let n = self.spent.get(&Self::key(root, b)).copied().unwrap_or(0);
                (b.clone(), n)
            })
            .collect()
    }

    /// Adds one call to each of `budgets` and writes the ledger to disk.
    pub fn charge(&mut self, root: &str, budgets: &[String]) -> io::Result<()> {
        if budgets.is_empty() {
            return Ok(());
        }
        for b in budgets {
            *self.spent.entry(Self::key(root, b)).or_insert(0) += 1;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut file = File::create(&tmp)?;
        file.write_all(&serde_json::to_vec(&self.spent)?)?;
        file.sync_all()?;
        fs::rename(&tmp, &self.path)
    }
}

/// The block identifiers this worker refuses. Read on every check, so a
/// revocation takes effect on the next call.
pub fn revoked(dir: &Path) -> io::Result<HashSet<String>> {
    match fs::read_to_string(dir.join("revoked")) {
        Ok(text) => Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        Err(e) => Err(e),
    }
}

/// Adds a block identifier to the worker's revoked list.
pub fn revoke(dir: &Path, id: &str) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("revoked"))?;
    writeln!(file, "{id}")?;
    file.sync_all()
}
