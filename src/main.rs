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
use iroh::EndpointId;
use plink::audit::Audit;
use plink::gate::{Config, Gate};
use plink::grant::{self, Holder, Terms};
use plink::net::{self, Allow, Reach};
use plink::toolbox::Toolbox;
use plink::{connect, ledger, server};
use serde_json::Value;

/// MCP between agents, every call checked against a grant.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print this agent's endpoint ID, making its key on first use.
    Id {
        #[command(flatten)]
        home: Home,
    },
    /// Be a worker: put an MCP server behind the gate.
    Serve(Serve),
    /// Be a caller: a stdio MCP server that leads to a worker.
    Connect(Connect),
    /// Make, narrow, hand on, read and revoke grants.
    #[command(subcommand)]
    Grant(GrantCommand),
    /// Join standard input and output to a task's socket. For a worker's
    /// model, as its MCP server: `plink attach "$PLINK_MCP_SOCKET"`.
    Attach { socket: PathBuf },
    /// A sample MCP server with `echo` and, given a directory, `read_file`.
    Toolbox {
        /// The directory `read_file` serves.
        #[arg(long)]
        files: Option<PathBuf>,
    },
}

#[derive(Args)]
struct Home {
    /// Where this agent keeps its key and records.
    #[arg(long, env = "PLINK_DIR", default_value = ".plink")]
    dir: PathBuf,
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
    #[arg(long)]
    bind: Option<SocketAddr>,
}

impl ReachArgs {
    fn reach(&self) -> Reach {
        Reach {
            relay: self.relay.clone(),
            relay_only: self.relay_only,
            n0: self.n0,
            bind: self.bind,
        }
    }
}

#[derive(Args)]
struct Serve {
    #[command(flatten)]
    home: Home,
    #[command(flatten)]
    reach: ReachArgs,
    /// The public key of an owner whose grants this worker honours.
    #[arg(long, required = true)]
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
    /// Seconds a delegated task may take.
    #[arg(long, default_value_t = 600)]
    brain_timeout: u64,
    /// The command that starts the MCP server to put behind the gate.
    #[arg(last = true, required = true)]
    server: Vec<String>,
}

#[derive(Args)]
struct Connect {
    /// The worker's ticket, or its endpoint ID when a relay or lookup can find it.
    worker: String,
    #[command(flatten)]
    home: Home,
    #[command(flatten)]
    reach: ReachArgs,
    /// The grant to present, as a file.
    #[arg(long)]
    grant: PathBuf,
}

#[derive(Subcommand)]
enum GrantCommand {
    /// Make an owner's key. Prints the public key a worker is told to trust.
    Keygen {
        #[arg(long)]
        out: PathBuf,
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
        #[arg(long)]
        grant: PathBuf,
        #[command(flatten)]
        limits: Limits,
    },
    /// Hand a grant you hold to another agent, with further limits.
    Handoff {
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
        #[arg(long)]
        grant: PathBuf,
    },
    /// On a worker: refuse a grant from now on, by a block identifier that
    /// `inspect` prints. Revoking a block revokes everything built on it.
    Revoke {
        id: String,
        #[command(flatten)]
        home: Home,
    },
}

#[derive(Args)]
struct Limits {
    /// A tool the grant covers.
    #[arg(long)]
    tool: Vec<String>,
    /// TOOL:ARGUMENT=TEXT: the tool's argument must be exactly this text.
    #[arg(long)]
    arg: Vec<String>,
    /// TOOL:ARGUMENT=JSON: the argument must equal this whole number or boolean.
    #[arg(long)]
    arg_json: Vec<String>,
    /// TOOL:ARGUMENT=TEXT: the argument must start with this text.
    #[arg(long)]
    arg_prefix: Vec<String>,
    /// TOOL:ARGUMENT,ARGUMENT: the tool may be given no other arguments.
    #[arg(long)]
    only_args: Vec<String>,
    /// How many tool calls the grant allows.
    #[arg(long)]
    calls: Option<u64>,
    /// Seconds until the grant expires.
    #[arg(long)]
    ttl: Option<u64>,
    /// The endpoint ID of the one worker the grant is for.
    #[arg(long)]
    worker: Option<String>,
    /// How many times the grant may be handed on.
    #[arg(long)]
    max_handoffs: Option<u64>,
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
            ..Terms::default()
        };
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
    Ok(text.trim().to_owned())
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
                .with_context(|| out.display().to_string())?;
            writeln!(file, "{}", key.to_bytes_hex())?;
            println!("{}", key.public().to_bytes_hex());
        }
        GrantCommand::Issue { key, to, limits } => {
            let token = grant::issue(&owner_key(&key)?, &holder(&to)?, &limits.terms()?)?;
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
            if hex::decode(&id).is_err() {
                bail!("{id:?} is not a block identifier");
            }
            fs::create_dir_all(&home.dir)?;
            ledger::revoke(&home.dir, &id)?;
        }
    }
    Ok(())
}

async fn serve(args: Serve) -> Result<()> {
    let reach = args.reach.reach();
    let key = net::secret_key(&args.home.dir)?;
    let owners = args
        .trust
        .iter()
        .map(|k| PublicKey::from_bytes_hex(k, Algorithm::Ed25519))
        .collect::<Result<Vec<_>, _>>()
        .context("--trust takes an owner's public key")?;
    let allow = Allow {
        any: args.allow_any,
        ids: args
            .allow
            .iter()
            .map(|id| endpoint_id(id))
            .collect::<Result<_>>()?,
        file: args.home.dir.join("allow"),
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
    })?;
    let endpoint = net::endpoint(key, &reach, true).await?;
    let ticket = net::ticket(&endpoint, &reach).await?;
    println!(
        "{}",
        serde_json::json!({"ready": true, "id": endpoint.id().to_string(), "ticket": ticket})
    );
    tokio::select! {
        () = net::serve(endpoint.clone(), gate, allow) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    endpoint.close().await;
    Ok(())
}

async fn connect_command(args: Connect) -> Result<()> {
    let reach = args.reach.reach();
    let grant = read_grant(&args.grant)?;
    let key = net::secret_key(&args.home.dir)?;
    let asked = Audit::open(&args.home.dir.join("asked.jsonl"))?;
    let endpoint = net::endpoint(key, &reach, false).await?;
    let (conn, send, recv) = net::dial(&endpoint, net::target(&args.worker, &reach)?).await?;
    let done = connect::proxy(
        tokio::io::stdin(),
        tokio::io::stdout(),
        send,
        recv,
        &grant,
        Some(&asked),
    )
    .await;
    // Why the worker closed, when it said: for one, "not on the allow-list".
    let done = done.map_err(|e| match conn.close_reason() {
        Some(reason) => anyhow!("the worker closed the connection: {reason}"),
        None => e,
    });
    conn.close(0u32.into(), b"done");
    endpoint.close().await;
    done
}

async fn attach(socket: &Path) -> Result<()> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .with_context(|| socket.display().to_string())?;
    let (mut read, mut write) = stream.into_split();
    let up = async {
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
        Command::Serve(args) => serve(args).await?,
        Command::Connect(args) => connect_command(args).await?,
        Command::Grant(command) => grant_command(command)?,
        Command::Attach { socket } => attach(&socket).await?,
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
