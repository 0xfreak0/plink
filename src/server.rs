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
    loop {
        let line = match read_line(&mut reader, &mut buf, MAX_RESULT).await {
            Ok(Some(line)) => line,
            Ok(None) => break,
            // A line that is too long or not text has been read past. Its
            // ID went with it, so there is nobody to answer; the next
            // request is served as usual.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
            Err(e) => return Err(e),
        };
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let (Some(id), Some(method)) = (msg.get("id"), msg["method"].as_str()) else {
            continue; // a notification, or not a request
        };
        let params = &msg["params"];
        let result = match method {
            // A version this server does not speak is answered with one
            // it does, for the client to take or leave.
            "initialize" => Ok(json!({
                "protocolVersion": params["protocolVersion"]
                    .as_str()
                    .and_then(|asked| VERSIONS.iter().find(|v| **v == asked))
                    .unwrap_or(&VERSIONS[1]),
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo;

    impl Tools for Echo {
        fn list(&self) -> Value {
            json!([])
        }

        fn call(&mut self, _: &str, arguments: &Value, _: Option<&str>) -> Result<String, String> {
            Ok(arguments["text"].as_str().unwrap_or_default().to_owned())
        }
    }

    async fn replies(input: Vec<u8>) -> Vec<Value> {
        let mut out = Vec::new();
        serve("test", Echo, &input[..], &mut out).await.unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn initialize_names_only_a_version_the_server_speaks() {
        let ask = |id: u32, version: &str| {
            format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "id": id, "method": "initialize",
                    "params": {"protocolVersion": version}})
            )
        };
        let input = ask(1, "1999-01-01") + &ask(2, VERSIONS[0]);
        let replies = replies(input.into_bytes()).await;
        assert_eq!(replies[0]["result"]["protocolVersion"], VERSIONS[1]);
        assert_eq!(replies[1]["result"]["protocolVersion"], VERSIONS[0]);
    }

    #[tokio::test]
    async fn a_line_the_server_cannot_read_does_not_end_it() {
        let call = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": "still here"}}});
        let mut input = vec![b'x'; MAX_RESULT + 1];
        input.extend_from_slice(b"\n\xff\xfe\n");
        input.extend_from_slice(format!("{call}\n").as_bytes());
        let replies = replies(input).await;
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0]["id"], 7);
        assert_eq!(replies[0]["result"]["content"][0]["text"], "still here");
    }
}
