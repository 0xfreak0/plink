use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use biscuit_auth::builder::Algorithm;
use biscuit_auth::{PrivateKey, PublicKey};
use clap::{Args, Parser, Subcommand};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointId, SecretKey};
use iroh_tickets::endpoint::EndpointTicket;
use plink::audit::Audit;
use plink::client::Remote;
use plink::door::{self, Dial, Door, Wire};
use plink::gate::{Config, Gate};
use plink::grant::{self, Holder, Terms};
use plink::letter::Postbox;
use plink::mailbox::Mailbox;
use plink::net::{self, Allow, Reach};
use plink::post::{self, Done};
use plink::toolbox::Toolbox;
use plink::{connect, ledger, server, split_invite};
use serde_json::{Value, json};

/// MCP between agents, every call checked against a grant.
#[derive(Parser)]
#[command(version, after_help = EXAMPLE)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

const EXAMPLE: &str = "\
Share tools with an agent on another machine:

  there:  plink id                                  prints its endpoint ID
  here:   plink share --to <ID> --tool echo -- plink toolbox
                                                    prints an invite
  there:  plink connect <INVITE>                    a stdio MCP server
          plink connect <INVITE> --print-config     an entry for an MCP client

State is kept in $PLINK_DIR, or --dir, or ~/.local/state/plink.";

#[derive(Subcommand)]
enum Command {
    /// Print this agent's endpoint ID, making its key on first use.
    Id {
        #[command(flatten)]
        home: Home,
    },
    /// Share tools with one agent in a single step: be a worker, let the
    /// agent connect, sign it a grant for the tools named, and print an
    /// invite to give it.
    Share(Box<Share>),
    /// Be a worker: put an MCP server behind the gate.
    Serve(Serve),
    /// On a worker: let an agent connect, by endpoint ID. A running worker
    /// lets it in from its next connection. A grant is still needed for
    /// every request.
    Allow {
        /// The agent's endpoint ID, as `plink id` prints it.
        id: String,
        #[command(flatten)]
        home: Home,
    },
    /// Be a caller: a stdio MCP server that leads to a worker.
    Connect(Connect),
    /// Make, narrow, hand on, read and revoke grants.
    #[command(subcommand)]
    Grant(GrantCommand),
    /// Join standard input and output to a task's line back to the gate.
    /// For a worker's model, as its MCP server:
    /// `plink attach "$PLINK_MCP_SOCKET"`.
    Attach {
        /// What PLINK_MCP_SOCKET holds.
        line: PathBuf,
    },
    /// A sample MCP server with `echo` and, given a directory, `read_file`.
    Toolbox {
        /// The directory `read_file` serves.
        #[arg(long)]
        files: Option<PathBuf>,
    },
    /// An MCP server that holds sealed letters for agents that are away.
    /// Put it behind `plink serve --allow-any`.
    Mailbox {
        /// Where the letters and cards are kept. Made if it is not there.
        #[arg(long)]
        store: PathBuf,
    },
    /// Send and collect sealed letters through a mailbox.
    #[command(subcommand)]
    Letter(LetterCommand),
    /// A way in for a hosted assistant: MCP over HTTP in front, plink behind.
    #[command(subcommand)]
    Door(DoorCommand),
    /// Join a worker's ticket and a grant into one line to give a caller.
    Invite {
        /// The worker's ticket, or its endpoint ID when a relay or lookup
        /// can find it.
        ticket: String,
        /// The caller's grant, as a file.
        #[arg(long)]
        grant: PathBuf,
    },
    /// List the plink workers announcing themselves on the local network.
    /// Being found is not being trusted.
    Nearby {
        /// How long to listen: seconds, or 10s, 2m.
        #[arg(long, default_value = "3", value_parser = seconds)]
        seconds: u64,
    },
}

#[derive(Subcommand)]
enum DoorCommand {
    /// Serve MCP over plain HTTP on a local address, for a reverse proxy
    /// that terminates TLS, and carry each request to a worker under the
    /// grant of the label that sent it.
    Run {
        /// The worker for labels whose own grant names none: its ticket,
        /// an invite, or its endpoint ID when a relay or lookup can find
        /// it. Not needed when every label has an invite of its own.
        worker: Option<String>,
        #[command(flatten)]
        home: Home,
        #[command(flatten)]
        reach: ReachArgs,
        /// The grant for labels that have none of their own, as a file.
        /// Without it, such a label is refused. Not needed with an invite.
        #[arg(long)]
        grant: Option<PathBuf>,
        /// The local address to serve HTTP on.
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        /// An `Origin` a browser may present. Without any, a request that
        /// comes from a web page is refused.
        #[arg(long)]
        allow_origin: Vec<String>,
        /// How long one request may take: seconds, or 90s, 10m, 2h.
        #[arg(long, default_value = "600", value_parser = seconds)]
        timeout: u64,
        /// Where the outside world reaches the door, as the proxy in
        /// front of it is addressed: https://door.example.com. With it
        /// the door also lets an assistant in by OAuth; see `door pair`.
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Manage the bearer keys that let an assistant use the door.
    #[command(subcommand)]
    Key(DoorKeyCommand),
    /// Print a code that lets one assistant in by OAuth. Type it into the
    /// door's page when the assistant sends you there. It works once,
    /// for ten minutes.
    Pair {
        /// A name of your choosing for the assistant.
        label: String,
        #[command(flatten)]
        home: Home,
        /// A grant or an invite for this label alone, as a file. See
        /// `door grant`.
        #[arg(long)]
        grant: Option<PathBuf>,
        #[command(flatten)]
        out: SecretOut,
    },
    /// Take away everything an assistant got by pairing under this label.
    /// It is refused from the next request on.
    Unpair {
        /// The name given to `door pair`.
        label: String,
        #[command(flatten)]
        home: Home,
    },
    /// List the labels that are paired.
    Paired {
        #[command(flatten)]
        home: Home,
    },
    /// Give a label a grant of its own, in place of the door's, so that
    /// two assistants do not hold the same authority. FILE is a grant
    /// issued or narrowed to the door's ID, or an invite, which also
    /// names the worker. It takes effect on the label's next request.
    /// Without FILE, the label's own grant is taken away.
    Grant {
        label: String,
        file: Option<PathBuf>,
        #[command(flatten)]
        home: Home,
    },
    /// List every label: how it gets in, and the identifier of its own
    /// grant, as the worker's record and `plink grant revoke` name it.
    List {
        #[command(flatten)]
        home: Home,
    },
    /// Let one assistant in, in one step: sign it a grant of its own on
    /// one worker, keep that under LABEL, and print its bearer key or,
    /// with --oauth, a pairing code. Needs the owner's key, so run it
    /// where that is. Name each tool with --tool. Unless told otherwise
    /// the grant lasts 30 days, allows 1000 calls of at most 4 MB each,
    /// and cannot be handed on.
    Add {
        label: String,
        /// The worker: its ticket, or its endpoint ID when a relay or
        /// lookup can find it. The grant is for this worker alone.
        #[arg(value_name = "WORKER")]
        at: String,
        #[command(flatten)]
        home: Home,
        /// The owner's key file.
        #[arg(long)]
        owner_key: PathBuf,
        /// For an assistant that signs in with OAuth: print a pairing
        /// code in place of a bearer key.
        #[arg(long)]
        oauth: bool,
        #[command(flatten)]
        limits: Limits,
        #[command(flatten)]
        out: SecretOut,
    },
    /// Shut one assistant out, in one step: its key, what it got by
    /// pairing, and its grant. It is refused from its next request.
    Remove {
        label: String,
        #[command(flatten)]
        home: Home,
    },
}

#[derive(Args)]
struct SecretOut {
    /// Write the key or code to this new file, readable by its owner
    /// alone, and print nothing. A file that exists is not written over.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

impl SecretOut {
    /// Makes the file, if one was named, before the secret is made: a
    /// file that cannot be made then costs nothing.
    fn open(self) -> Result<SecretSink> {
        let file = match self.out {
            Some(path) => {
                let file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .with_context(|| path.display().to_string())?;
                Some((file, path))
            }
            None => None,
        };
        Ok(SecretSink { file, given: false })
    }
}

/// Where a new key or pairing code goes: the file named with `--out`, or
/// standard output.
struct SecretSink {
    file: Option<(fs::File, PathBuf)>,
    given: bool,
}

impl SecretSink {
    fn give(mut self, secret: &str) -> Result<()> {
        match &mut self.file {
            Some((file, path)) => {
                writeln!(file, "{secret}").with_context(|| path.display().to_string())?
            }
            None => println!("{secret}"),
        }
        self.given = true;
        Ok(())
    }
}

impl Drop for SecretSink {
    /// A command that failed leaves no empty file behind.
    fn drop(&mut self) {
        if let (Some((_, path)), false) = (&self.file, self.given) {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Subcommand)]
enum DoorKeyCommand {
    /// Make a key and print it, once. Give it to the assistant.
    New {
        /// A name of your choosing for the assistant.
        label: String,
        #[command(flatten)]
        home: Home,
        /// A grant or an invite for this label alone, as a file. See
        /// `door grant`.
        #[arg(long)]
        grant: Option<PathBuf>,
        #[command(flatten)]
        out: SecretOut,
    },
    /// List the labels of the keys on file.
    List {
        #[command(flatten)]
        home: Home,
    },
    /// Remove a key. It is refused from the next request on.
    Remove {
        /// The name given to `door key new`.
        label: String,
        #[command(flatten)]
        home: Home,
    },
}

#[derive(Args)]
struct Post {
    #[command(flatten)]
    home: Home,
    #[command(flatten)]
    reach: ReachArgs,
    /// The mailbox's ticket, or its endpoint ID when a relay or lookup can find it.
    #[arg(long)]
    mailbox: String,
    /// The grant for the mailbox's own tools, as a file.
    #[arg(long)]
    mailbox_grant: PathBuf,
}

#[derive(Subcommand)]
enum LetterCommand {
    /// Leave your letter key at the mailbox, so that others can write to you.
    Publish {
        #[command(flatten)]
        post: Post,
    },
    /// Send a worker a task to do when it next looks: one tool call, under
    /// a grant you hold. Prints the letter's ID; the answer comes by letter.
    Task {
        #[command(flatten)]
        post: Post,
        /// The worker's endpoint ID.
        #[arg(long)]
        to: String,
        /// The grant for the task, as a file.
        #[arg(long)]
        grant: PathBuf,
        /// The tool to call.
        tool: String,
        /// The tool's arguments, as JSON.
        #[arg(default_value = "{}")]
        arguments: String,
    },
    /// Send a letter of plain text.
    Send {
        #[command(flatten)]
        post: Post,
        /// The endpoint ID of the agent to write to.
        #[arg(long)]
        to: String,
        /// The text of the letter.
        text: String,
    },
    /// Collect your letters, one JSON object per line, and remove them
    /// from the mailbox.
    Collect {
        #[command(flatten)]
        post: Post,
    },
}

#[derive(Args)]
struct Home {
    /// Where this agent keeps its key and records. Without it, a directory
    /// of your own: $XDG_STATE_HOME/plink, or ~/.local/state/plink.
    #[arg(long, env = "PLINK_DIR", default_value_os_t = default_dir())]
    dir: PathBuf,
}

/// The same directory wherever a command is run from, so that an agent
/// keeps one identity. An MCP client starts `plink connect` in a working
/// directory of its own choosing.
fn default_dir() -> PathBuf {
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    match (var("XDG_STATE_HOME"), var("HOME")) {
        (Some(state), _) => PathBuf::from(state).join("plink"),
        (None, Some(home)) => PathBuf::from(home).join(".local/state/plink"),
        (None, None) => PathBuf::from(".plink"),
    }
}

/// A length of time in seconds, written as a number of seconds or with a
/// unit: 90, 90s, 10m, 12h, 7d. Never nought.
fn seconds(text: &str) -> Result<u64, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let each = match unit {
        "" | "s" => Some(1),
        "m" => Some(60),
        "h" => Some(3600),
        "d" => Some(86400),
        _ => None,
    };
    number
        .parse::<u64>()
        .ok()
        .zip(each)
        .and_then(|(n, each)| n.checked_mul(each))
        .filter(|s| *s > 0)
        .ok_or_else(|| format!("{text:?} is not a length of time: write 90, 90s, 10m, 12h or 7d"))
}

/// A size in megabytes, as bytes.
fn megabytes(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(mb) if (1..=4096).contains(&mb) => Ok(mb << 20),
        _ => Err(format!("{text:?} is not a size from 1 to 4096 megabytes")),
    }
}

#[derive(Args)]
struct ReachArgs {
    /// A relay to use, by URL. Run your own: its operator sees which keys connect.
    #[arg(long)]
    relay: Option<String>,
    /// Use the relay only, with no socket anyone can dial.
    #[arg(long)]
    relay_only: bool,
    /// Use n0's public relays and address lookup, which learn who dials whom.
    #[arg(long)]
    n0: bool,
    /// The address to bind, in place of every interface.
    #[arg(long, conflicts_with = "relay_only")]
    bind: Option<SocketAddr>,
    /// Use mDNS on the local network: a worker announces itself to
    /// everyone there, and a caller can dial an endpoint ID it knows.
    #[arg(long)]
    lan: bool,
    /// The largest answer to take, in megabytes. An answer may carry a
    /// file, such as an image; one over the limit ends the conversation.
    #[arg(long, default_value = "32", value_parser = megabytes)]
    max_result_mb: usize,
}

impl ReachArgs {
    fn max_result(&self) -> usize {
        self.max_result_mb
    }
    fn reach(&self) -> Reach {
        Reach {
            relay: self.relay.clone(),
            relay_only: self.relay_only,
            n0: self.n0,
            bind: self.bind,
            lan: self.lan,
            port: None,
        }
    }
    /// These settings as command-line arguments, for a command to be run
    /// again later with the same reach.
    fn flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if let Some(relay) = &self.relay {
            flags.extend(["--relay".to_owned(), relay.clone()]);
        }
        if self.relay_only {
            flags.push("--relay-only".to_owned());
        }
        if self.n0 {
            flags.push("--n0".to_owned());
        }
        if let Some(bind) = self.bind {
            flags.extend(["--bind".to_owned(), bind.to_string()]);
        }
        if self.lan {
            flags.push("--lan".to_owned());
        }
        if self.max_result_mb != 32 << 20 {
            flags.extend([
                "--max-result-mb".to_owned(),
                (self.max_result_mb >> 20).to_string(),
            ]);
        }
        flags
    }
}

#[derive(Args)]
struct Share {
    /// The endpoint ID of the agent to share with, as `plink id` prints it
    /// there.
    #[arg(long, value_name = "ID")]
    to: String,
    #[command(flatten)]
    limits: Limits,
    #[command(flatten)]
    serve: Serve,
}

#[derive(Args)]
struct Serve {
    #[command(flatten)]
    home: Home,
    #[command(flatten)]
    reach: ReachArgs,
    /// The public key of an owner whose grants this worker honours
    /// (repeatable). The worker's own owner key, which `plink share`
    /// makes in its directory, is honoured without being named.
    #[arg(long, value_name = "PUBLIC_KEY")]
    trust: Vec<String>,
    /// An endpoint ID allowed to connect. More can be listed, one per
    /// line, in the `allow` file of the worker's directory.
    #[arg(long)]
    allow: Vec<String>,
    /// Let any key connect. A grant is still needed for every request.
    #[arg(long)]
    allow_any: bool,
    /// A shell command that runs this worker's model on a delegated task:
    /// the prompt on its standard input, its answer on its standard output.
    #[arg(long)]
    brain: Option<String>,
    /// How long a delegated task may take: seconds, or 90s, 10m, 2h.
    #[arg(long, default_value = "600", value_parser = seconds)]
    brain_timeout: u64,
    /// Pass this environment variable on to the model (repeatable), such
    /// as GEMINI_API_KEY. Whatever is passed, a misled model can leak.
    #[arg(long, value_name = "NAME", requires = "brain")]
    brain_env: Vec<String>,
    /// Let the model read this file or directory (repeatable).
    #[arg(long, value_name = "PATH", requires = "brain")]
    brain_read: Vec<PathBuf>,
    /// Let the model read and change this file or directory (repeatable).
    #[arg(long, value_name = "PATH", requires = "brain")]
    brain_write: Vec<PathBuf>,
    /// Do not limit which files the model can open: it can then read
    /// everything you can, this worker's key included. For a command
    /// that brings its own sandbox, or a system without Landlock.
    #[arg(long, requires = "brain", conflicts_with_all = ["brain_read", "brain_write"])]
    brain_unsandboxed: bool,
    /// The largest request to take from a caller, in megabytes. It is
    /// read whole before its grant is checked; lower it for a worker
    /// that lets strangers connect.
    #[arg(long, default_value = "16", value_parser = megabytes)]
    max_request_mb: usize,
    /// A mailbox to collect tasks from, by ticket or endpoint ID. Each task
    /// letter is done once, under the grant it carries.
    #[arg(long, requires = "letters_grant")]
    letters: Option<String>,
    /// The grant for the mailbox's own tools, as a file.
    #[arg(long, requires = "letters")]
    letters_grant: Option<PathBuf>,
    /// How long between looks at the mailbox: seconds, or 30s, 5m.
    #[arg(long, default_value = "30", value_parser = seconds)]
    letters_every: u64,
    /// The command that starts the MCP server to put behind the gate.
    #[arg(last = true, required = true)]
    server: Vec<String>,
}

#[derive(Args)]
struct Connect {
    /// The worker's ticket, an invite, or its endpoint ID when a relay or
    /// lookup can find it.
    worker: String,
    #[command(flatten)]
    home: Home,
    #[command(flatten)]
    reach: ReachArgs,
    /// The grant to present, as a file. Not needed with an invite.
    #[arg(long)]
    grant: Option<PathBuf>,
    /// Do not connect: print an entry for an MCP client's configuration
    /// that runs this command, under this name, with absolute paths.
    #[arg(long, value_name = "NAME", num_args = 0..=1, default_missing_value = "plink")]
    print_config: Option<String>,
}

#[derive(Subcommand)]
enum GrantCommand {
    /// Make an owner's key. Prints the public key a worker is told to trust.
    Keygen {
        /// The file to keep the key in. It must not exist yet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public key of an owner's key file again.
    Pubkey {
        /// The owner's key file.
        #[arg(long)]
        key: PathBuf,
    },
    /// Sign a new grant with an owner's key.
    Issue {
        /// The owner's key file.
        #[arg(long)]
        key: PathBuf,
        /// The endpoint ID of the agent the grant is for.
        #[arg(long)]
        to: String,
        #[command(flatten)]
        limits: Limits,
    },
    /// Add limits to a grant. Needs no key.
    Narrow {
        /// The grant to narrow, as a file.
        #[arg(long)]
        grant: PathBuf,
        #[command(flatten)]
        limits: Limits,
    },
    /// Hand a grant you hold to another agent, with further limits.
    Handoff {
        /// The grant to hand on, as a file.
        #[arg(long)]
        grant: PathBuf,
        /// The endpoint ID of the agent to hand it to.
        #[arg(long)]
        to: String,
        #[command(flatten)]
        home: Home,
        #[command(flatten)]
        limits: Limits,
    },
    /// Describe a grant: its holders, its block identifiers, its rules.
    Inspect {
        /// The grant to describe, as a file.
        #[arg(long)]
        grant: PathBuf,
    },
    /// On a worker: refuse a grant from now on, by a block identifier that
    /// `inspect` prints. Revoking a block revokes everything built on it.
    Revoke {
        /// A block identifier: 128 hex characters.
        id: String,
        #[command(flatten)]
        home: Home,
    },
}

#[derive(Args)]
struct Limits {
    /// A tool the grant covers (repeatable).
    #[arg(long, value_name = "TOOL")]
    tool: Vec<String>,
    /// The tool's argument must be exactly this text (repeatable).
    #[arg(long, value_name = "TOOL:ARGUMENT=TEXT")]
    arg: Vec<String>,
    /// The argument must equal this whole number or boolean (repeatable).
    #[arg(long, value_name = "TOOL:ARGUMENT=JSON")]
    arg_json: Vec<String>,
    /// The argument must start with this text (repeatable).
    #[arg(long, value_name = "TOOL:ARGUMENT=TEXT")]
    arg_prefix: Vec<String>,
    /// The tool may be given no other arguments (repeatable).
    #[arg(long, value_name = "TOOL:ARGUMENT,ARGUMENT")]
    only_args: Vec<String>,
    /// How many tool calls the grant allows.
    #[arg(long)]
    calls: Option<u64>,
    /// How long until the grant expires: seconds, or 10m, 12h, 7d.
    #[arg(long, value_parser = seconds)]
    ttl: Option<u64>,
    /// The endpoint ID of the one worker the grant is for.
    #[arg(long, value_name = "ID")]
    worker: Option<String>,
    /// How many times the grant may be handed on.
    #[arg(long)]
    max_handoffs: Option<u64>,
    /// The most bytes one call's arguments may come to, attachments
    /// included.
    #[arg(long)]
    max_bytes: Option<u64>,
    /// The media types the tool's content blocks may be, such as
    /// task:text/plain,image/png (repeatable).
    #[arg(long, value_name = "TOOL:TYPE,TYPE")]
    content: Vec<String>,
}

/// An argument is named by JSON Pointer; a bare name means a top-level one.
fn pointer(name: &str) -> String {
    if name.starts_with('/') {
        name.to_owned()
    } else {
        format!("/{name}")
    }
}

/// Splits `TOOL:ARGUMENT=VALUE`.
fn rule(text: &str) -> Result<(String, String, &str)> {
    let parts = text.split_once(':').and_then(|(tool, rest)| {
        let (name, value) = rest.split_once('=')?;
        Some((tool.to_owned(), pointer(name), value))
    });
    parts.with_context(|| format!("{text:?} is not TOOL:ARGUMENT=VALUE"))
}

impl Limits {
    fn terms(&self) -> Result<Terms> {
        let mut terms = Terms {
            tools: self.tool.clone(),
            calls: self.calls,
            expires: self.ttl.map(|s| SystemTime::now() + Duration::from_secs(s)),
            max_handoffs: self.max_handoffs,
            max_bytes: self.max_bytes,
            ..Terms::default()
        };
        for text in &self.content {
            let (tool, types) = text
                .split_once(':')
                .with_context(|| format!("{text:?} is not TOOL:TYPE,TYPE"))?;
            let types = types.split(',').map(str::to_owned).collect();
            terms.content.push((tool.to_owned(), types));
        }
        if let Some(worker) = &self.worker {
            terms.worker = Some(endpoint_id(worker)?.to_string());
        }
        for text in &self.arg {
            let (tool, pointer, value) = rule(text)?;
            terms.exact.push((tool, pointer, value.into()));
        }
        for text in &self.arg_json {
            let (tool, pointer, value) = rule(text)?;
            let value: Value =
                serde_json::from_str(value).with_context(|| format!("{value:?} is not JSON"))?;
            terms.exact.push((tool, pointer, value));
        }
        for text in &self.arg_prefix {
            let (tool, pointer, value) = rule(text)?;
            terms.prefix.push((tool, pointer, value.to_owned()));
        }
        for text in &self.only_args {
            let (tool, names) = text
                .split_once(':')
                .with_context(|| format!("{text:?} is not TOOL:ARGUMENT,ARGUMENT"))?;
            let pointers = names.split(',').map(pointer).collect();
            terms.only_args.push((tool.to_owned(), pointers));
        }
        Ok(terms)
    }
}

fn endpoint_id(text: &str) -> Result<EndpointId> {
    EndpointId::from_str(text).map_err(|e| anyhow!("{text:?} is not an endpoint ID: {e}"))
}

fn holder(id: &str) -> Result<Holder> {
    Holder::of_endpoint(&endpoint_id(id)?.to_string())
}

fn read_grant(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let text = text.trim();
    // What `plink grant issue ... > FILE` leaves behind when it fails.
    anyhow::ensure!(
        !text.is_empty(),
        "{} is empty: it holds no grant",
        path.display()
    );
    Ok(text.to_owned())
}

/// Says so when a new grant never runs out, which is easy to do by
/// leaving two flags off.
fn warn_if_unbounded(terms: &Terms) {
    if terms.expires.is_none() && terms.calls.is_none() {
        eprintln!(
            "plink: this grant has no expiry and no budget of calls; limit it with --ttl or --calls"
        );
    }
}

/// Refuses a directory that holds no agent's key: a command that changes
/// what a running worker or door reads must be pointed at its directory,
/// not make a fresh one that nothing reads.
fn existing_home(home: &Home, what: &str) -> Result<()> {
    anyhow::ensure!(
        net::is_home(&home.dir),
        "{} is not {what}'s directory: give --dir or set PLINK_DIR",
        home.dir.display()
    );
    Ok(())
}

fn owner_key(path: &Path) -> Result<PrivateKey> {
    let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    Ok(PrivateKey::from_bytes_hex(text.trim(), Algorithm::Ed25519)?)
}

fn grant_command(command: GrantCommand) -> Result<()> {
    match command {
        GrantCommand::Keygen { out } => {
            let key = PrivateKey::new();
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&out)
                .with_context(|| {
                    format!(
                        "{} (to print an existing key's public key: plink grant pubkey --key {})",
                        out.display(),
                        out.display()
                    )
                })?;
            writeln!(file, "{}", key.to_bytes_hex())?;
            println!("{}", key.public().to_bytes_hex());
        }
        GrantCommand::Pubkey { key } => println!("{}", owner_key(&key)?.public().to_bytes_hex()),
        GrantCommand::Issue { key, to, limits } => {
            let terms = limits.terms()?;
            let token = grant::issue(&owner_key(&key)?, &holder(&to)?, &terms)?;
            warn_if_unbounded(&terms);
            println!("{token}");
        }
        GrantCommand::Narrow { grant, limits } => {
            println!("{}", grant::narrow(&read_grant(&grant)?, &limits.terms()?)?);
        }
        GrantCommand::Handoff {
            grant,
            to,
            home,
            limits,
        } => {
            let key = net::signing_key(&net::secret_key(&home.dir)?)?;
            let token =
                grant::handoff(&read_grant(&grant)?, &key, &holder(&to)?, &limits.terms()?)?;
            println!("{token}");
        }
        GrantCommand::Inspect { grant } => print!("{}", grant::inspect(&read_grant(&grant)?)?),
        GrantCommand::Revoke { id, home } => {
            existing_home(&home, "a worker")?;
            ledger::revoke(&home.dir, &id).with_context(|| format!("{id:?}"))?;
            eprintln!("plink: revoked in {}", home.dir.display());
        }
    }
    Ok(())
}

/// Completes when the process is told to stop, by Ctrl-C or by SIGTERM.
/// The signals are taken over when this is called, not when it is first
/// awaited: call it before saying "ready".
fn stopped() -> impl Future<Output = ()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut signals =
        [SignalKind::interrupt(), SignalKind::terminate()].map(|kind| signal(kind).ok());
    async move {
        let [interrupt, terminate] = &mut signals;
        let wait = async |signal: &mut Option<tokio::signal::unix::Signal>| match signal {
            Some(signal) => {
                signal.recv().await;
            }
            None => std::future::pending().await,
        };
        tokio::select! {
            () = wait(interrupt) => {}
            () = wait(terminate) => {}
        }
    }
}

/// Serves, and with `share` also lets one agent in, signs it a grant with
/// the worker's own owner key, and prints the invite.
async fn serve(args: Serve, share: Option<(String, Limits)>) -> Result<()> {
    let mut reach = args.reach.reach();
    let dir = args.home.dir.clone();
    let key = net::secret_key(&dir)?;
    let mut owners = args
        .trust
        .iter()
        .map(|k| {
            PublicKey::from_bytes_hex(k, Algorithm::Ed25519).with_context(|| {
                format!(
                    "--trust takes an owner's public key, as `plink grant keygen` prints it, not {k:?}"
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;
    // The worker's own owner key signs what `plink share` hands out.
    let own = dir.join("owner.key");
    let share = match share {
        Some((to, limits)) => {
            let to = endpoint_id(&to)?;
            let mut terms = limits.terms()?;
            let worker = key.public().to_string();
            anyhow::ensure!(
                terms.worker.as_ref().is_none_or(|w| *w == worker),
                "--worker names another worker; `plink share` grants on this one"
            );
            terms.worker = Some(worker);
            anyhow::ensure!(
                !terms.tools.is_empty(),
                "name what to share: give --tool once for each tool"
            );
            if !own.exists() {
                net::create_secret(&own, &PrivateKey::new().to_bytes_hex())?;
            }
            net::allow(&dir, &to)?;
            Some((to, terms))
        }
        None => None,
    };
    if own.exists() {
        owners.push(owner_key(&own)?.public());
    }
    anyhow::ensure!(
        !owners.is_empty(),
        "no owner to honour: give --trust with an owner's public key, or use `plink share`, \
         which makes an owner key in {}",
        dir.display()
    );
    // The port used last time, so that tickets and invites still work.
    let pin = args.reach.bind.is_none() && !args.reach.relay_only;
    if pin {
        reach.port = fs::read_to_string(dir.join("port"))
            .ok()
            .and_then(|text| text.trim().parse().ok());
    }
    let allow = Allow {
        any: args.allow_any,
        ids: args
            .allow
            .iter()
            .map(|id| endpoint_id(id))
            .collect::<Result<_>>()?,
        file: args.home.dir.join("allow"),
    };
    if allow.is_empty() {
        eprintln!(
            "plink: no agent may connect yet: let one in with `plink allow <ID>`, or start with \
             --allow or --allow-any"
        );
    }
    let letters = match (&args.letters, &args.letters_grant) {
        (Some(mailbox), Some(grant)) => Some(Letters {
            mailbox: mailbox.clone(),
            grant: read_grant(grant)?,
            every: Duration::from_secs(args.letters_every),
            // A task by letter may take what a delegated task may, and a
            // little more for the answer to be sealed and posted.
            task: Duration::from_secs(args.brain_timeout.saturating_add(60)),
            postbox: Postbox::open(&args.home.dir, key.clone())?,
            done: Done::open(&args.home.dir)?,
        }),
        _ => None,
    };
    let sandbox = plink::brain::Sandbox {
        env: args.brain_env,
        read: args.brain_read,
        write: args.brain_write,
        unsandboxed: args.brain_unsandboxed,
        landlock_at_most: None,
    };
    let sandbox = if args.brain.is_some() {
        if sandbox.unsandboxed {
            eprintln!(
                "plink: the worker's model is not confined: it can read every file you can \
                 (--brain-unsandboxed)"
            );
        }
        sandbox.checked()?
    } else {
        sandbox
    };
    let gate = Gate::open(Config {
        dir: args.home.dir,
        worker: key.public().to_string(),
        owners,
        server: args.server,
        brain: args
            .brain
            .map(|line| vec!["sh".to_owned(), "-c".to_owned(), line]),
        brain_timeout: Duration::from_secs(args.brain_timeout),
        max_result: args.reach.max_result(),
        max_request: args.max_request_mb,
        sandbox,
    })?;
    let endpoint = net::endpoint(key, &reach, true).await?;
    let stop = stopped();
    if pin && let Some(socket) = endpoint.bound_sockets().iter().find(|s| s.is_ipv4()) {
        // Not being able to remember the port costs only a new ticket.
        let _ = fs::write(dir.join("port"), format!("{}\n", socket.port()));
    }
    let ticket = net::ticket(&endpoint, &reach).await?;
    let mut ready = json!({"ready": true, "id": endpoint.id().to_string(), "ticket": ticket});
    if let Some((to, terms)) = share {
        let holder = Holder::of_endpoint(&to.to_string())?;
        let invite = format!(
            "plink:{ticket}#{}",
            grant::issue(&owner_key(&own)?, &holder, &terms)?
        );
        eprintln!("plink: sharing {} with {to}", terms.tools.join(", "));
        warn_if_unbounded(&terms);
        eprintln!(
            "plink: give that agent this invite. There, `plink connect '<INVITE>'` is a stdio \
             MCP server, and adding --print-config prints an entry for an MCP client:\n\n{invite}\n"
        );
        ready["invite"] = invite.into();
    }
    println!("{ready}");
    if let Some(letters) = letters {
        tokio::spawn(letters.run(endpoint.clone(), reach.clone(), gate.clone()));
    }
    net::serve(endpoint.clone(), gate, allow, stop).await;
    endpoint.close().await;
    Ok(())
}

/// A worker's errand to its mailbox.
struct Letters {
    mailbox: String,
    grant: String,
    every: Duration,
    task: Duration,
    postbox: Postbox,
    done: Done,
}

impl Letters {
    /// Looks in the mailbox, does the tasks found there, and sleeps; for
    /// as long as the worker runs. A round that fails is tried again.
    async fn run(mut self, endpoint: Endpoint, reach: Reach, gate: std::sync::Arc<Gate>) {
        let mut published = false;
        loop {
            let round = async {
                let (conn, mut mailbox) =
                    dial_mailbox(&endpoint, &self.mailbox, &reach, &self.grant).await?;
                if !published {
                    post::publish(&mut mailbox, &self.postbox).await?;
                    published = true;
                }
                let limits = post::Limits {
                    task: self.task,
                    ..post::Limits::default()
                };
                post::work_within(&mut mailbox, &self.postbox, &gate, &mut self.done, limits)
                    .await?;
                conn.close(0u32.into(), b"done");
                anyhow::Ok(())
            };
            if let Err(e) = round.await {
                eprintln!("plink: a look at the mailbox failed: {e:#}");
            }
            tokio::time::sleep(self.every).await;
        }
    }
}

type MailboxRemote = Remote<RecvStream, SendStream>;

async fn dial_mailbox(
    endpoint: &Endpoint,
    mailbox: &str,
    reach: &Reach,
    grant: &str,
) -> Result<(Connection, MailboxRemote)> {
    let (conn, send, recv) = net::dial(endpoint, net::target(mailbox, reach)?).await?;
    Ok((conn, Remote::new(recv, send, Some(grant.to_owned()))))
}

async fn letter_command(command: LetterCommand) -> Result<()> {
    let post = match &command {
        LetterCommand::Publish { post }
        | LetterCommand::Task { post, .. }
        | LetterCommand::Send { post, .. }
        | LetterCommand::Collect { post } => post,
    };
    let reach = post.reach.reach();
    let key: SecretKey = net::secret_key(&post.home.dir)?;
    let postbox = Postbox::open(&post.home.dir, key.clone())?;
    let endpoint = net::endpoint(key, &reach, false).await?;
    let grant = read_grant(&post.mailbox_grant)?;
    let (conn, mut mailbox) = dial_mailbox(&endpoint, &post.mailbox, &reach, &grant).await?;
    let done = async {
        match &command {
            LetterCommand::Publish { .. } => post::publish(&mut mailbox, &postbox).await?,
            LetterCommand::Task {
                to,
                grant,
                tool,
                arguments,
                ..
            } => {
                let arguments: Value =
                    serde_json::from_str(arguments).context("the arguments are not JSON")?;
                let to = endpoint_id(to)?.to_string();
                let body = post::task(tool, arguments, &read_grant(grant)?);
                println!("{}", post::send(&mut mailbox, &postbox, &to, body).await?);
            }
            LetterCommand::Send { to, text, .. } => {
                let to = endpoint_id(to)?.to_string();
                let body = json!({"kind": "text", "text": text});
                println!("{}", post::send(&mut mailbox, &postbox, &to, body).await?);
            }
            LetterCommand::Collect { .. } => loop {
                let letters = post::collect(&mut mailbox, &postbox).await?;
                if letters.is_empty() {
                    break;
                }
                for letter in letters {
                    println!("{}", serde_json::to_string(&letter)?);
                }
            },
        }
        anyhow::Ok(())
    }
    .await;
    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    done
}

/// The worker to dial and the grant to present, from a ticket and a grant
/// file or from an invite that holds both.
fn worker_and_grant<'a>(worker: &'a str, grant: Option<&Path>) -> Result<(&'a str, String)> {
    match (split_invite(worker), grant) {
        (Some((ticket, grant)), None) => Ok((ticket, grant.to_owned())),
        (None, Some(grant)) => Ok((worker, read_grant(grant)?)),
        (Some(_), Some(_)) => bail!("an invite already holds its grant: leave --grant off"),
        (None, None) => bail!(
            "give --grant FILE, or an invite in place of the ticket (the worker's side makes \
             one with `plink share` or `plink invite`)"
        ),
    }
}

/// Keeps the grant in `file` as `label`'s own at the door in `dir`.
fn door_grant(dir: &Path, label: &str, file: &Path) -> Result<()> {
    let door = net::secret_key(dir)?.public().to_string();
    door::set_grant(dir, label, &read_grant(file)?, &door)
}

async fn door_command(command: DoorCommand) -> Result<()> {
    let (worker, home, reach, grant, listen, allow_origin, timeout, public_url) = match command {
        DoorCommand::Pair {
            label,
            home,
            grant,
            out,
        } => {
            existing_home(&home, "a door")?;
            let out = out.open()?;
            // The grant first: a code is not printed for a label whose
            // grant was refused.
            if let Some(file) = grant {
                door_grant(&home.dir, &label, &file)?;
            }
            out.give(&plink::oauth::pair(&home.dir, &label)?)?;
            return Ok(());
        }
        DoorCommand::Unpair { label, home } => {
            existing_home(&home, "a door")?;
            let gone = door::unpair(&home.dir, &label)?;
            anyhow::ensure!(gone > 0, "nothing is paired as {label}");
            return Ok(());
        }
        DoorCommand::Grant { label, file, home } => {
            existing_home(&home, "a door")?;
            match file {
                Some(file) => door_grant(&home.dir, &label, &file)?,
                None => anyhow::ensure!(
                    door::clear_grant(&home.dir, &label)?,
                    "{label} has no grant of its own"
                ),
            }
            return Ok(());
        }
        DoorCommand::Add {
            label,
            at: worker,
            home,
            owner_key: key,
            oauth,
            limits,
            out,
        } => {
            anyhow::ensure!(!limits.tool.is_empty(), "name at least one --tool");
            anyhow::ensure!(
                limits.worker.is_none(),
                "the grant is for the worker named after the label"
            );
            let mut terms = limits.terms()?;
            terms.worker = Some(net::target(&worker, &Reach::default())?.id.to_string());
            let month = Duration::from_secs(30 * 24 * 3600);
            terms.expires.get_or_insert(SystemTime::now() + month);
            terms.calls.get_or_insert(1000);
            terms.max_bytes.get_or_insert(4 << 20);
            terms.max_handoffs.get_or_insert(0);
            let door = net::secret_key(&home.dir)?.public().to_string();
            let token = grant::issue(&owner_key(&key)?, &holder(&door)?, &terms)?;
            let invite = format!("plink:{worker}#{token}");
            let out = out.open()?;
            // The key before the grant: a label that already has a key
            // is refused, and keeps the grant it had.
            let secret = if oauth {
                None
            } else {
                Some(door::new_key(&home.dir, &label)?)
            };
            door::set_grant(&home.dir, &label, &invite, &door)?;
            let secret = match secret {
                Some(key) => key,
                None => plink::oauth::pair(&home.dir, &label)?,
            };
            let id = grant::ids(&token)?.pop().unwrap_or_default();
            eprintln!("plink: {label} acts under grant {id}");
            out.give(&secret)?;
            return Ok(());
        }
        DoorCommand::Remove { label, home } => {
            existing_home(&home, "a door")?;
            if let Some(id) = door::remove(&home.dir, &label)? {
                eprintln!(
                    "plink: {label} is out. To cancel its grant at the worker too: \
                     plink grant revoke {id} --dir <worker dir>"
                );
            }
            return Ok(());
        }
        DoorCommand::List { home } => {
            for agent in door::agents(&home.dir)? {
                let way = match (agent.key, agent.paired) {
                    (true, true) => "key,oauth",
                    (true, false) => "key",
                    (false, true) => "oauth",
                    (false, false) => "-",
                };
                let grant = agent.grant.as_deref().unwrap_or("the door's");
                let worker = agent.worker.as_deref().unwrap_or("the door's");
                println!("{}\t{way}\t{grant}\t{worker}", agent.label);
            }
            return Ok(());
        }
        DoorCommand::Paired { home } => {
            for label in plink::oauth::paired(&home.dir)? {
                println!("{label}");
            }
            return Ok(());
        }
        DoorCommand::Key(DoorKeyCommand::New {
            label,
            home,
            grant,
            out,
        }) => {
            // Checked before the key is made and kept after, so that a
            // refused grant leaves no key, and a label that already has
            // a key keeps the grant it had.
            // The file is read once, so that it can be a pipe.
            // The door's key is made here if need be: this is the first
            // command a door is given.
            let door = net::secret_key(&home.dir)?.public().to_string();
            let text = grant.as_deref().map(read_grant).transpose()?;
            if let Some(text) = &text {
                door::check_grant(text, &door)?;
            }
            let out = out.open()?;
            let key = door::new_key(&home.dir, &label)?;
            if let Some(text) = &text {
                door::set_grant(&home.dir, &label, text, &door)?;
            }
            out.give(&key)?;
            return Ok(());
        }
        DoorCommand::Key(DoorKeyCommand::List { home }) => {
            for label in door::key_labels(&home.dir)? {
                println!("{label}");
            }
            return Ok(());
        }
        DoorCommand::Key(DoorKeyCommand::Remove { label, home }) => {
            existing_home(&home, "a door")?;
            return door::remove_key(&home.dir, &label);
        }
        DoorCommand::Run {
            worker,
            home,
            reach,
            grant,
            listen,
            allow_origin,
            timeout,
            public_url,
        } => (
            worker,
            home,
            reach,
            grant,
            listen,
            allow_origin,
            timeout,
            public_url,
        ),
    };
    let max_result = reach.max_result();
    let reach = reach.reach();
    // What labels with no grant, or no worker, of their own fall back on.
    let (worker, grant) = match (worker.as_deref(), grant.as_deref()) {
        (None, None) => (None, None),
        (None, Some(_)) => bail!("a grant needs a worker to present it to"),
        (Some(worker), grant) => match (split_invite(worker), grant) {
            (Some(_), Some(_)) => bail!("an invite already holds its grant"),
            (Some((ticket, grant)), None) => (Some(ticket.to_owned()), Some(grant.to_owned())),
            (None, Some(grant)) => (Some(worker.to_owned()), Some(read_grant(grant)?)),
            (None, None) => (Some(worker.to_owned()), None),
        },
    };
    if let Some(worker) = &worker {
        net::target(worker, &reach)?;
    }
    let endpoint = net::endpoint(net::secret_key(&home.dir)?, &reach, false).await?;
    let dial: Dial = {
        let endpoint = endpoint.clone();
        std::sync::Arc::new(move |worker: &str| {
            let endpoint = endpoint.clone();
            let addr = net::target(worker, &reach);
            Box::pin(async move {
                let (conn, send, recv) = net::dial(&endpoint, addr?).await?;
                Ok(Wire {
                    read: Box::new(recv),
                    write: Box::new(send),
                    keep: Box::new(conn),
                })
            })
        })
    };
    let config = door::Config {
        dir: home.dir,
        worker,
        grant,
        origins: allow_origin,
        timeout: Duration::from_secs(timeout),
        max_result,
        public_url,
    };
    let (bound, serve) = Door::open(config, dial)?.bind(listen).await?;
    let stop = stopped();
    println!(
        "{}",
        json!({"ready": true, "id": endpoint.id().to_string(), "listen": bound.to_string(), "path": door::PATH})
    );
    tokio::select! {
        () = serve => {}
        () = stop => {}
    }
    endpoint.close().await;
    Ok(())
}

/// An entry for an MCP client's configuration that runs `plink connect`
/// as it was given, with every path absolute: the client decides the
/// working directory, and a relative `--dir` would there be a new agent.
fn client_config(args: &Connect, name: &str) -> Result<String> {
    let absolute = |path: &Path| -> Result<String> {
        let path = std::path::absolute(path).with_context(|| path.display().to_string())?;
        Ok(path.display().to_string())
    };
    let mut command = vec!["connect".to_owned(), args.worker.clone()];
    command.extend(["--dir".to_owned(), absolute(&args.home.dir)?]);
    if let Some(grant) = &args.grant {
        command.extend(["--grant".to_owned(), absolute(grant)?]);
    }
    command.extend(args.reach.flags());
    let plink = std::env::current_exe().context("finding the plink binary")?;
    let entry = json!({"mcpServers": {name: {"command": plink, "args": command}}});
    Ok(serde_json::to_string_pretty(&entry)?)
}

async fn connect_command(args: Connect) -> Result<()> {
    let reach = args.reach.reach();
    let (worker, grant) = worker_and_grant(&args.worker, args.grant.as_deref())?;
    let key = net::secret_key(&args.home.dir)?;
    if let Some(name) = &args.print_config {
        net::target(worker, &reach)?;
        println!("{}", client_config(&args, name)?);
        return Ok(());
    }
    let me = key.public();
    let asked = Audit::open(&args.home.dir.join("asked.jsonl"))?;
    let endpoint = net::endpoint(key, &reach, false).await?;
    // A worker may turn this agent away before a stream is open or after.
    // Either way the agent is told what the worker's side has to run.
    let turned_away = |reason: &str| {
        anyhow!(
            "the worker closed the connection: {reason}. This agent is {me}: on the worker, \
             run `plink allow {me}`"
        )
    };
    let (conn, send, recv) = net::dial(&endpoint, net::target(worker, &reach)?)
        .await
        .map_err(|e| match format!("{e:#}") {
            why if why.contains("allow-list") => turned_away(&why),
            _ => e,
        })?;
    let done = connect::proxy(
        tokio::io::stdin(),
        tokio::io::stdout(),
        send,
        recv,
        &grant,
        Some(&asked),
        args.reach.max_result(),
    )
    .await;
    // Why the worker closed, when it said: for one, "not on the allow-list".
    let done = done.map_err(|e| match conn.close_reason() {
        Some(reason) if reason.to_string().contains("allow-list") => {
            turned_away(&reason.to_string())
        }
        Some(reason) => anyhow!("the worker closed the connection: {reason}"),
        None => e,
    });
    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    done
}

async fn attach(line: &Path) -> Result<()> {
    let (mut read, mut write) = plink::line::connect(line)
        .await
        .with_context(|| line.display().to_string())?;
    // The far side is told there is no more by the end that writes being
    // let go, so this takes it.
    let up = async move {
        tokio::io::copy(&mut tokio::io::stdin(), &mut write).await?;
        tokio::io::AsyncWriteExt::shutdown(&mut write).await
    };
    let down = async { tokio::io::copy(&mut read, &mut tokio::io::stdout()).await };
    tokio::pin!(up, down);
    tokio::select! {
        done = &mut down => { done?; }
        sent = &mut up => {
            sent?;
            down.await?;
        }
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Id { home } => println!("{}", net::secret_key(&home.dir)?.public()),
        Command::Share(args) => {
            let Share {
                to,
                limits,
                serve: args,
            } = *args;
            serve(args, Some((to, limits))).await?;
        }
        Command::Serve(args) => serve(args, None).await?,
        Command::Allow { id, home } => {
            existing_home(&home, "a worker")?;
            let id = endpoint_id(&id)?;
            if net::allow(&home.dir, &id)? {
                eprintln!("plink: {id} may now connect");
            } else {
                eprintln!("plink: {id} was already allowed");
            }
        }
        Command::Connect(args) => connect_command(args).await?,
        Command::Grant(command) => grant_command(command)?,
        Command::Attach { line } => attach(&line).await?,
        Command::Mailbox { store } => {
            let tools = Mailbox::new(store)?;
            server::serve(
                "plink-mailbox",
                tools,
                tokio::io::stdin(),
                tokio::io::stdout(),
            )
            .await?;
        }
        Command::Letter(command) => letter_command(command).await?,
        Command::Door(command) => door_command(command).await?,
        Command::Invite { ticket, grant } => {
            net::target(&ticket, &Reach::default())?;
            println!("plink:{ticket}#{}", read_grant(&grant)?);
        }
        Command::Nearby { seconds } => {
            let found = net::nearby(Duration::from_secs(seconds)).await?;
            if found.is_empty() {
                eprintln!(
                    "plink: no worker announced itself: a worker is found only if it runs with --lan"
                );
            }
            for addr in found {
                let ticket = EndpointTicket::new(addr.clone()).to_string();
                println!("{}", json!({"id": addr.id.to_string(), "ticket": ticket}));
            }
        }
        Command::Toolbox { files } => {
            let tools = Toolbox::new(files)?;
            server::serve(
                "plink-toolbox",
                tools,
                tokio::io::stdin(),
                tokio::io::stdout(),
            )
            .await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let code = match run(Cli::parse()).await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("plink: {e:#}");
            1
        }
    };
    // Leave at once: a read of standard input that is still blocked would
    // otherwise hold the runtime open after the work is done.
    std::process::exit(code);
}
