//! A sample MCP server, so that a first run has something to serve:
//! `plink serve -- plink toolbox --files ./shared`.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::gate::open_at;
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
        let within = full.strip_prefix(root).map_err(|_| absent())?;
        // Go there from the served directory one name at a time, through
        // no link: a directory on the way that has been swapped for a
        // link since the lookup is not followed out, and what is checked
        // is what is read. A pipe does not hold the server up.
        let mut file = File::open(root).map_err(|_| absent())?;
        let mut names = within.components().peekable();
        while let Some(name) = names.next() {
            let name = CString::new(name.as_os_str().as_bytes()).map_err(|_| absent())?;
            let kind = match names.peek() {
                Some(_) => libc::O_DIRECTORY,
                None => 0,
            };
            file = open_at(&file, &name, kind).map_err(|_| absent())?;
        }
        let meta = file.metadata().map_err(|_| absent())?;
        if !meta.is_file() {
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
        fs::create_dir_all(served.join("a/b")).unwrap();
        fs::write(served.join("a/b/deep.txt"), "deep").unwrap();
        assert_eq!(toolbox.read_file("a/b/deep.txt").unwrap(), "deep");
        assert_eq!(toolbox.read_file("a/../notes.txt").unwrap(), "notes");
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
