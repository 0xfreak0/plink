//! The caller's side: to an MCP client this is a stdio MCP server; what it
//! does is add the grant to each request and carry the lines to a worker.

use anyhow::Result;
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::audit::Audit;
use crate::lines::{MAX_REQUEST, read_line, write_line};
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
pub async fn proxy<I, O, S, R>(
    input: I,
    mut output: O,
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
    let up = async {
        let mut input = BufReader::new(input);
        let mut buf = Vec::new();
        while let Some(line) = read_line(&mut input, &mut buf, MAX_REQUEST).await? {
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
            write_line(&mut output, &line).await?;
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
