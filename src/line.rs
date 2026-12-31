//! A task's line back to the gate: how a worker's model reaches the
//! tools it was given, through `plink attach`.
//!
//! On Linux the line is a directory of named pipes, and no socket. A
//! model confined on a kernel older than Linux 7.1 may make no Unix
//! socket at all, because nothing there can hold one to the model's own
//! directory (see `brain`); a pipe is a file, and opening a file is what
//! Landlock decides. A descriptor handed down to the model would not do:
//! the programs that models are run by, Node and Python among them, close
//! what they inherit before they start anything.
//!
//! The directory holds:
//!
//! - `tickets`, from which `attach` takes the name of a pair of pipes
//!   that nobody else has;
//! - for each ticket, `<name>.in` (to the gate) and `<name>.out` (from
//!   it), removed once somebody has opened them.
//!
//! A model may open these and nothing more: the directory is the gate's,
//! and the model can add nothing to it and take nothing from it.
//!
//! Elsewhere the line is a Unix socket, as it always was.

use std::io;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub use pipes::{Listener, Reading, Writing, connect};
#[cfg(not(target_os = "linux"))]
pub use socket::{Listener, Reading, Writing, connect};

#[cfg(target_os = "linux")]
mod pipes {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Write as _;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::net::unix::pipe;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};
    use tokio::task::JoinSet;

    use super::*;

    /// The most conversations one task has at a time, counting pairs
    /// that are on offer and not yet taken.
    const SEATS: usize = 16;
    /// A ticket is a pair's number, in this many hex digits.
    const TICKET: usize = 8;
    /// How long `attach` waits for a ticket when every pair is taken.
    const WAIT: Duration = Duration::from_secs(10);

    /// The gate's half of a conversation that reads. A seat is held until
    /// it is dropped.
    pub struct Reading {
        pipe: pipe::Receiver,
        _seat: Option<OwnedSemaphorePermit>,
    }

    impl AsyncRead for Reading {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.pipe).poll_read(cx, buf)
        }
    }

    pub type Writing = pipe::Sender;

    /// A pair on offer: its number, the end the gate reads, and its seat.
    type Offer = (u32, pipe::Receiver, OwnedSemaphorePermit);

    pub struct Listener {
        dir: PathBuf,
        /// Held open for reading as well, so that the tickets in it are
        /// kept while nobody is taking one.
        tickets: File,
        next: u32,
        seats: Arc<Semaphore>,
        /// Each waits for somebody to open its pair. Dropped with this,
        /// so that a pair nobody took is not waited on for ever.
        offered: JoinSet<io::Result<Offer>>,
    }

    fn fifo(path: &Path) -> io::Result<()> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: `path` is a string that ends in a zero, and lives
        // through the call.
        match unsafe { libc::mkfifo(path.as_ptr(), 0o600) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Opens a pipe the gate made, without waiting for its other end and
    /// without following a link put in its place.
    fn open(path: &Path, read: bool, write: bool) -> io::Result<File> {
        std::fs::OpenOptions::new()
            .read(read)
            .write(write)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)
    }

    impl Listener {
        /// Makes `dir` and the line in it.
        pub fn bind(dir: &Path) -> io::Result<Self> {
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
            let tickets = dir.join("tickets");
            fifo(&tickets)?;
            Ok(Self {
                dir: dir.to_owned(),
                tickets: open(&tickets, true, true)?,
                next: 0,
                seats: Arc::new(Semaphore::new(SEATS)),
                offered: JoinSet::new(),
            })
        }

        /// What `attach` is given: `PLINK_MCP_SOCKET`.
        pub fn path(&self) -> &Path {
            &self.dir
        }

        fn pair(&self, number: u32) -> (PathBuf, PathBuf) {
            let name = format!("{number:0TICKET$x}");
            (
                self.dir.join(format!("{name}.in")),
                self.dir.join(format!("{name}.out")),
            )
        }

        /// Makes a pair and puts its ticket where `attach` will find it.
        fn offer(&mut self, seat: OwnedSemaphorePermit) -> io::Result<()> {
            let number = self.next;
            self.next = self.next.wrapping_add(1);
            let (inward, outward) = self.pair(number);
            fifo(&inward)?;
            fifo(&outward)?;
            // Opened before anyone can write to it: the kernel then says
            // nothing of this end until somebody has.
            let pipe = pipe::Receiver::from_file(open(&inward, true, false)?)?;
            self.offered.spawn(async move {
                pipe.readable().await?;
                Ok((number, pipe, seat))
            });
            // One write of a few bytes into a pipe is taken whole.
            self.tickets
                .write_all(format!("{number:0TICKET$x}").as_bytes())
        }

        /// The next conversation a model's `attach` has opened.
        pub async fn accept(&mut self) -> io::Result<(Reading, Writing)> {
            loop {
                tokio::select! {
                    Some(taken) = self.offered.join_next() => {
                        let Ok(Ok((number, pipe, seat))) = taken else {
                            continue;
                        };
                        let (inward, outward) = self.pair(number);
                        // `attach` opens both before it writes. If it is
                        // not there to read, it has gone already.
                        let writing = open(&outward, false, true).and_then(pipe::Sender::from_file);
                        let _ = std::fs::remove_file(inward);
                        let _ = std::fs::remove_file(outward);
                        if let Ok(writing) = writing {
                            let reading = Reading { pipe, _seat: Some(seat) };
                            return Ok((reading, writing));
                        }
                    }
                    Ok(seat) = self.seats.clone().acquire_owned() => self.offer(seat)?,
                }
            }
        }
    }

    /// `attach`'s side: takes a ticket and opens its pair.
    pub async fn connect(dir: &Path) -> io::Result<(Reading, Writing)> {
        let tickets = pipe::OpenOptions::new().open_receiver(dir.join("tickets"))?;
        let mut ticket = [0; TICKET];
        let taking = async {
            loop {
                tickets.readable().await?;
                match tickets.try_read(&mut ticket) {
                    Ok(TICKET) => return Ok(()),
                    Ok(_) => return Err(io::Error::other("the task is over")),
                    // Another `attach` took it first.
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
        };
        tokio::time::timeout(WAIT, taking).await.map_err(|_| {
            io::Error::other(format!(
                "the task already has {SEATS} conversations open, which is all it may have"
            ))
        })??;
        let name = std::str::from_utf8(&ticket)
            .ok()
            .filter(|name| name.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| io::Error::other("what was in `tickets` is not a ticket"))?;
        let writing = pipe::OpenOptions::new().open_sender(dir.join(format!("{name}.in")))?;
        let pipe = pipe::OpenOptions::new().open_receiver(dir.join(format!("{name}.out")))?;
        Ok((Reading { pipe, _seat: None }, writing))
    }
}

#[cfg(not(target_os = "linux"))]
mod socket {
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};

    use super::*;

    pub type Reading = OwnedReadHalf;
    pub type Writing = OwnedWriteHalf;

    pub struct Listener {
        path: PathBuf,
        listener: UnixListener,
    }

    impl Listener {
        /// Makes `dir` and the line in it.
        pub fn bind(dir: &Path) -> io::Result<Self> {
            std::fs::create_dir(dir)?;
            let path = dir.join("mcp.sock");
            let listener = UnixListener::bind(&path)?;
            Ok(Self { path, listener })
        }

        /// What `attach` is given: `PLINK_MCP_SOCKET`.
        pub fn path(&self) -> &Path {
            &self.path
        }

        /// The next conversation a model's `attach` has opened.
        pub async fn accept(&mut self) -> io::Result<(Reading, Writing)> {
            Ok(self.listener.accept().await?.0.into_split())
        }
    }

    /// `attach`'s side.
    pub async fn connect(path: &Path) -> io::Result<(Reading, Writing)> {
        Ok(UnixStream::connect(path).await?.into_split())
    }
}
