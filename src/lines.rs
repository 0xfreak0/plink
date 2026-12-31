//! MCP's stdio framing: one JSON-RPC message per line, with a size cap.

use std::io;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Longest request accepted by default. A request may carry files, and it
/// is read whole before its grant can be checked: a worker that lets
/// strangers connect may want this lower.
pub const MAX_REQUEST: usize = 16 << 20;
/// Longest request a worker's own model may make of the gate.
pub const MAX_BRAIN_REQUEST: usize = 1 << 20;
/// Longest answer accepted by default. An answer may carry a file, such
/// as an image, as text.
pub const MAX_RESULT: usize = 32 << 20;

/// Whether a read failed because a line was over the limit. The rest of
/// that line has been thrown away and the stream can still be read.
pub fn too_long(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::InvalidData && e.get_ref().is_some_and(|inner| inner.is::<TooLong>())
}

#[derive(Debug)]
struct TooLong;

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a line longer than the limit")
    }
}

impl std::error::Error for TooLong {}

/// Reads one line of at most `max` bytes, without its terminator. `None`
/// at end of stream.
pub async fn read_line<R>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<Option<String>>
where
    R: AsyncBufRead + Unpin,
{
    buf.clear();
    // Two more than the limit, so that a line of exactly `max` bytes still
    // shows its terminator, whether that is one byte or two.
    let read = (&mut *reader)
        .take(max as u64 + 2)
        .read_until(b'\n', buf)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.len() > max {
            // All of the line was read, so the stream is already past it.
            *buf = Vec::new();
            return Err(io::Error::new(io::ErrorKind::InvalidData, TooLong));
        }
    } else if buf.len() > max {
        // Let go of what was read and skip to the end of the line, so
        // that the next read starts at the next message.
        *buf = Vec::new();
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                break;
            }
            match chunk.iter().position(|&b| b == b'\n') {
                Some(end) => {
                    reader.consume(end + 1);
                    break;
                }
                None => {
                    let all = chunk.len();
                    reader.consume(all);
                }
            }
        }
        return Err(io::Error::new(io::ErrorKind::InvalidData, TooLong));
    }
    String::from_utf8(std::mem::take(buf))
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Writes one line and flushes it.
pub async fn write_line<W>(writer: &mut W, line: &str) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(line.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_line_over_the_limit_is_skipped_and_the_next_one_is_read() {
        let text = format!("short\n{}\nafter\n", "x".repeat(100));
        let mut reader = tokio::io::BufReader::with_capacity(16, text.as_bytes());
        let mut buf = Vec::new();
        assert_eq!(
            read_line(&mut reader, &mut buf, 10).await.unwrap().unwrap(),
            "short"
        );
        assert!(too_long(
            &read_line(&mut reader, &mut buf, 10).await.unwrap_err()
        ));
        assert_eq!(
            read_line(&mut reader, &mut buf, 10).await.unwrap().unwrap(),
            "after"
        );
        assert!(
            read_line(&mut reader, &mut buf, 10)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_limit_counts_the_line_and_not_its_terminator() {
        // Exactly at the limit, with either terminator or none; then one over.
        let text = "0123456789\r\n0123456789\n0123456789x\r\n0123456789x\nafter\r\n0123456789";
        let mut reader = tokio::io::BufReader::with_capacity(4, text.as_bytes());
        let mut buf = Vec::new();
        for _ in 0..2 {
            assert_eq!(
                read_line(&mut reader, &mut buf, 10).await.unwrap().unwrap(),
                "0123456789"
            );
        }
        for _ in 0..2 {
            assert!(too_long(
                &read_line(&mut reader, &mut buf, 10).await.unwrap_err()
            ));
        }
        assert_eq!(
            read_line(&mut reader, &mut buf, 10).await.unwrap().unwrap(),
            "after"
        );
        assert_eq!(
            read_line(&mut reader, &mut buf, 10).await.unwrap().unwrap(),
            "0123456789"
        );
    }
}
