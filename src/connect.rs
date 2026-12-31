//! The caller's side: to an MCP client this is a stdio MCP server; what it
//! does is add the grant to each request and carry the lines to a worker.

use std::io;

use anyhow::Result;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use crate::audit::Audit;
use crate::lines::{MAX_REQUEST, read_line, too_long, write_line};
use crate::{GRANT_META, strict};

/// Puts the grant in a request's `_meta`, and notes a tool call in the
/// caller's own record, with `tags` saying whose call it was when several
/// callers share the record. `false` if the request is shaped so that
/// there is nowhere to put the grant.
pub fn present(
    msg: &mut Map<String, Value>,
    grant: &str,
    asked: Option<&Audit>,
    tags: &[(&str, Value)],
) -> bool {
    let call = msg.get("method").is_some_and(|m| m == "tools/call");
    let params = msg
        .entry("params")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(params) = params.as_object_mut() else {
        return false;
    };
    let meta = params
        .entry("_meta")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(meta) = meta.as_object_mut() else {
        return false;
    };
    meta.insert(GRANT_META.to_owned(), grant.into());
    if let Some(asked) = asked.filter(|_| call) {
        let mut entry = Map::new();
        for (name, value) in tags {
            entry.insert((*name).to_owned(), value.clone());
        }
        entry.insert(
            "tool".into(),
            params.get("name").cloned().unwrap_or_default(),
        );
        entry.insert(
            "arguments".into(),
            params.get("arguments").cloned().unwrap_or_default(),
        );
        let _ = asked.record(entry);
    }
    true
}

/// Adds the grant to a request. Anything else is returned as it came, so
/// that the gate, not this proxy, is what refuses a malformed line.
fn with_grant(line: String, grant: &str, asked: Option<&Audit>) -> String {
    let Ok(Value::Object(mut msg)) = strict::parse(&line) else {
        return line;
    };
    let request = msg.contains_key("method") && msg.contains_key("id");
    if request && present(&mut msg, grant, asked, &[]) {
        Value::Object(msg).to_string()
    } else {
        line
    }
}

/// Carries an MCP conversation between a local client (`input`, `output`)
/// and a worker (`send`, `recv`). Ends when the worker closes, or when the
/// client has closed and the worker has answered everything.
///
/// A line from the client that is too long or not text is answered here
/// with an error, and the conversation goes on.
pub async fn proxy<I, O, S, R>(
    input: I,
    output: O,
    mut send: S,
    recv: R,
    grant: &str,
    asked: Option<&Audit>,
    max_result: usize,
) -> Result<()>
where
    I: AsyncRead + Unpin,
    O: AsyncWrite + Unpin,
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    // Both directions write to the client: answers, and refusals made here.
    let output = Mutex::new(output);
    let up = async {
        let mut input = BufReader::new(input);
        let mut buf = Vec::new();
        loop {
            let line = match read_line(&mut input, &mut buf, MAX_REQUEST).await {
                Ok(Some(line)) => line,
                Ok(None) => break,
                // The line has been read past and its ID went with it.
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    let message = if too_long(&e) {
                        format!("a request may be at most {MAX_REQUEST} bytes")
                    } else {
                        "a request must be UTF-8 text".to_owned()
                    };
                    let refusal = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {"code": -32600, "message": message},
                    });
                    write_line(&mut *output.lock().await, &refusal.to_string()).await?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            if line.trim().is_empty() {
                continue;
            }
            write_line(&mut send, &with_grant(line, grant, asked)).await?;
        }
        send.shutdown().await?;
        anyhow::Ok(())
    };
    let down = async {
        let mut recv = BufReader::new(recv);
        let mut buf = Vec::new();
        while let Some(line) = read_line(&mut recv, &mut buf, max_result).await? {
            write_line(&mut *output.lock().await, &line).await?;
        }
        anyhow::Ok(())
    };
    tokio::pin!(up, down);
    tokio::select! {
        done = &mut down => done,
        sent = &mut up => {
            sent?;
            down.await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_line_too_long_is_refused_and_the_conversation_goes_on() {
        let mut input = vec![b'x'; MAX_REQUEST + 1];
        input.extend_from_slice(b"\n\xff\n{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}\n");
        // A worker that answers each line it gets with that line.
        let (send, worker_in) = tokio::io::duplex(1 << 16);
        let (mut worker_out, recv) = tokio::io::duplex(1 << 16);
        let worker = tokio::spawn(async move {
            let mut lines = BufReader::new(worker_in);
            let mut buf = Vec::new();
            while let Some(line) = read_line(&mut lines, &mut buf, 1 << 16).await.unwrap() {
                write_line(&mut worker_out, &line).await.unwrap();
            }
        });
        let mut output = Vec::new();
        proxy(&input[..], &mut output, send, recv, "grant", None, 1 << 16)
            .await
            .unwrap();
        worker.await.unwrap();

        let lines: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        for refusal in &lines[..2] {
            assert_eq!(refusal["error"]["code"], -32600);
            assert!(refusal["id"].is_null());
        }
        assert_eq!(lines[2]["id"], 5);
        assert_eq!(lines[2]["params"]["_meta"][GRANT_META], "grant");
    }
}
