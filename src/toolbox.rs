//! A sample MCP server, so that a first run has something to serve:
//! `plink serve -- plink toolbox --files ./shared`.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::server::Tools;

/// Largest file `read_file` returns.
const MAX_FILE: u64 = 8 << 20;

pub struct Toolbox {
    /// The directory `read_file` serves, already resolved.
    files: Option<PathBuf>,
}

impl Toolbox {
    pub fn new(files: Option<PathBuf>) -> std::io::Result<Self> {
        let files = files.map(fs::canonicalize).transpose()?;
        Ok(Self { files })
    }

    fn read_file(&self, path: &str) -> Result<String, String> {
        let root = self.files.as_ref().ok_or("this toolbox serves no files")?;
        // One answer for a file that is missing and for one that is
        // elsewhere, so that a caller cannot learn what else is on the disk.
        let absent = || format!("{path}: no such file in the served directory");
        // Resolve links and `..` first, then compare: a path that leaves the
        // directory by any route is outside it.
        let full = fs::canonicalize(root.join(path)).map_err(|_| absent())?;
        if !full.starts_with(root) {
            return Err(absent());
        }
        // Open once and ask everything else of the open file, so that what
        // is checked is what is read. A link put there since the lookup is
        // not followed, and a pipe does not hold the server up.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&full)
            .map_err(|_| absent())?;
        let meta = file.metadata().map_err(|_| absent())?;
        // Where the open file really is, should a directory on the way
        // have been swapped for a link.
        let opened = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if !meta.is_file() || !opened.is_ok_and(|at| at.starts_with(root)) {
            return Err(absent());
        }
        if meta.len() > MAX_FILE {
            return Err(format!("{path}: larger than {MAX_FILE} bytes"));
        }
        // The file may have grown since it was measured.
        let mut bytes = Vec::new();
        file.take(MAX_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{path}: {e}"))?;
        if bytes.len() as u64 > MAX_FILE {
            return Err(format!("{path}: larger than {MAX_FILE} bytes"));
        }
        String::from_utf8(bytes).map_err(|_| format!("{path}: not a text file"))
    }
}

impl Tools for Toolbox {
    fn list(&self) -> Value {
        let text = |name: &str, description: &str, field: &str| {
            json!({
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": {field: {"type": "string"}},
                    "required": [field],
                },
            })
        };
        let mut tools = vec![text("echo", "Returns the text it is given.", "text")];
        if self.files.is_some() {
            tools.push(text(
                "read_file",
                "Returns a text file from the served directory.",
                "path",
            ));
        }
        Value::Array(tools)
    }

    fn call(
        &mut self,
        name: &str,
        arguments: &Value,
        _peer: Option<&str>,
    ) -> Result<String, String> {
        let field = |key: &str| {
            arguments[key]
                .as_str()
                .ok_or_else(|| format!("{name} needs a string {key:?}"))
        };
        match name {
            "echo" => field("text").map(str::to_owned),
            "read_file" => self.read_file(field("path")?),
            _ => Err(format!("no tool named {name:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_says_the_same_of_a_missing_file_and_one_outside() {
        let dir = tempfile::TempDir::new().unwrap();
        let served = dir.path().join("served");
        fs::create_dir(&served).unwrap();
        fs::write(served.join("notes.txt"), "notes").unwrap();
        fs::write(dir.path().join("outside.txt"), "private").unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside.txt"), served.join("link")).unwrap();
        std::os::unix::fs::symlink("notes.txt", served.join("inside")).unwrap();
        let toolbox = Toolbox::new(Some(served.clone())).unwrap();

        assert_eq!(toolbox.read_file("notes.txt").unwrap(), "notes");
        assert_eq!(toolbox.read_file("inside").unwrap(), "notes");
        let outside = dir.path().join("outside.txt");
        // Whatever is not served is refused in the same words.
        let said = |path: &str| {
            let refusal = toolbox.read_file(path).unwrap_err();
            refusal.strip_prefix(path).unwrap().to_owned()
        };
        let missing = said("missing.txt");
        for path in [
            "../missing.txt",
            "../outside.txt",
            "link",
            outside.to_str().unwrap(),
            "/etc/passwd",
            ".",
        ] {
            assert_eq!(said(path), missing, "{path}");
        }
    }

    #[test]
    fn read_file_is_not_held_up_by_a_pipe() {
        let dir = tempfile::TempDir::new().unwrap();
        let pipe = dir.path().join("pipe");
        let name = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        // SAFETY: `name` is a valid C string for the length of the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let toolbox = Toolbox::new(Some(dir.path().to_owned())).unwrap();
        // Nobody ever writes to the pipe: without care this never returns.
        assert!(toolbox.read_file("pipe").is_err());
    }
}
