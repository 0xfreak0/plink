//! A small MCP caller for plink's own use: one tool call at a time over a
//! byte stream, with the grant attached.

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use crate::GRANT_META;
use crate::lines::{MAX_RESULT, read_line, write_line};

pub struct Remote<R, W> {
    reader: BufReader<R>,
    writer: W,
    grant: Option<String>,
    next: u64,
    buf: Vec<u8>,
}

impl<R, W> Remote<R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    pub fn new(reader: R, writer: W, grant: Option<String>) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
            grant,
            next: 1,
            buf: Vec::new(),
        }
    }

    /// Calls one tool and returns its result object.
    pub async fn call(&mut self, tool: &str, arguments: Value) -> Result<Value> {
        let id = self.next;
        self.next += 1;
        let mut meta = Map::new();
        if let Some(grant) = &self.grant {
            meta.insert(GRANT_META.to_owned(), grant.as_str().into());
        }
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments, "_meta": meta},
        });
        write_line(&mut self.writer, &request.to_string()).await?;
        loop {
            let line = read_line(&mut self.reader, &mut self.buf, MAX_RESULT)
                .await?
                .context("the other side closed before answering")?;
            let mut reply: Value =
                serde_json::from_str(&line).context("an answer that is not JSON")?;
            if reply["id"] != id {
                continue; // a notification about the call
            }
            if let Some(error) = reply.get("error") {
                bail!("{}", error["message"].as_str().unwrap_or("the call failed"));
            }
            return Ok(reply["result"].take());
        }
    }

    pub fn into_writer(self) -> W {
        self.writer
    }
}

/// The text of a tool result. `Err` holds the text when the tool, or the
/// gate in front of it, reported an error.
pub fn text(result: &Value) -> Result<String, String> {
    let text = result["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|part| part["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if result["isError"].as_bool() == Some(true) {
        Err(text)
    } else {
        Ok(text)
    }
}
