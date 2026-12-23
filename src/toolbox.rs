//! A sample MCP server, so that a first run has something to serve:
//! `plink serve -- plink toolbox --files ./shared`.

use std::fs;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::server::Tools;

/// Largest file `read_file` returns.
const MAX_FILE: u64 = 512 * 1024;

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
        // Resolve links and `..` first, then compare: a path that leaves the
        // directory by any route is outside it.
        let full = fs::canonicalize(root.join(path)).map_err(|e| format!("{path}: {e}"))?;
        if !full.starts_with(root) {
            return Err(format!("{path}: outside the served directory"));
        }
        let size = fs::metadata(&full)
            .map_err(|e| format!("{path}: {e}"))?
            .len();
        if size > MAX_FILE {
            return Err(format!("{path}: larger than {MAX_FILE} bytes"));
        }
        fs::read_to_string(&full).map_err(|e| format!("{path}: {e}"))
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
