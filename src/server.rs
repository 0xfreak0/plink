//! The least of an MCP server: enough for plink's own tool sets (the sample
//! toolbox, the mailbox) to sit behind a gate or any MCP client.

use std::io;

use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};

use crate::PEER_META;
use crate::lines::{MAX_RESULT, read_line, write_line};

const VERSIONS: [&str; 2] = ["2026-07-28", "2025-11-25"];

/// A fixed set of tools.
pub trait Tools {
    /// The `tools` array of a `tools/list` result.
    fn list(&self) -> Value;

    /// Runs one tool. `peer` is the caller's endpoint ID when a gate
    /// supplied it. `Err` is text for the caller, reported as a tool error.
    fn call(&mut self, name: &str, arguments: &Value, peer: Option<&str>)
    -> Result<String, String>;
}

/// A tool result holding one piece of text.
pub fn text_result(text: &str, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
        "resultType": "complete",
    })
}

/// Answers MCP requests on a byte stream until it ends. Speaks both the
/// stateless revision and the older one that opens with `initialize`.
pub async fn serve<T, R, W>(name: &str, mut tools: T, reader: R, mut writer: W) -> io::Result<()>
where
    T: Tools,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let info = json!({"name": name, "version": env!("CARGO_PKG_VERSION")});
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    // Whatever stands in front has already held the request to its limit.
    while let Some(line) = read_line(&mut reader, &mut buf, MAX_RESULT).await? {
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let (Some(id), Some(method)) = (msg.get("id"), msg["method"].as_str()) else {
            continue; // a notification, or not a request
        };
        let params = &msg["params"];
        let result = match method {
            "initialize" => Ok(json!({
                "protocolVersion": params["protocolVersion"].as_str().unwrap_or(VERSIONS[1]),
                "capabilities": {"tools": {}},
                "serverInfo": info,
            })),
            "server/discover" => Ok(json!({
                "supportedVersions": VERSIONS,
                "capabilities": {"tools": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo": info},
                "resultType": "complete",
                "ttlMs": 60_000,
                "cacheScope": "public",
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": tools.list(),
                "resultType": "complete",
                "ttlMs": 60_000,
                "cacheScope": "public",
            })),
            "tools/call" => match params["name"].as_str() {
                Some(tool) => {
                    let empty = json!({});
                    let arguments = params.get("arguments").unwrap_or(&empty);
                    let peer = params["_meta"][PEER_META].as_str();
                    Ok(match tools.call(tool, arguments, peer) {
                        Ok(text) => text_result(&text, false),
                        Err(text) => text_result(&text, true),
                    })
                }
                None => Err((-32602, "tools/call needs a tool name")),
            },
            _ => Err((-32601, "method not found")),
        };
        let reply = match result {
            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            Err((code, message)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            }
        };
        write_line(&mut writer, &reply.to_string()).await?;
    }
    Ok(())
}
