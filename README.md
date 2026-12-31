# plink

<img src="docs/img/plink.svg" alt="plink mascot: a water drop holding a key" width="140" align="right">

plink lets an AI agent on one machine use tools on another machine,
within limits you sign.

- **The tools** are any [MCP](https://modelcontextprotocol.io) server.
- **The limits** are a grant: which tools, which argument values, how
  many calls, and until when. The machine that has the tools checks every
  call against the grant.
- **The connection** is made by public key and encrypted between the two
  machines. By default no account, API key or hosted service is involved.

A hosted assistant such as Claude cannot run plink. It connects to a
door: an HTTPS address on a server you run, where it presents a bearer
key or signs in with OAuth, and acts under a grant of its own.

Terms used below:

- **Worker**: the side that has the tools and checks each call.
- **Caller**: the side that asks for a tool to be run.
- **Owner**: the key a worker trusts to sign grants.
- **Holder**: the agent a grant is issued to. Only its key can use it.

It is built on existing protocols:

- [iroh](https://github.com/n0-computer/iroh): connections addressed by
  public key, through NAT.
- [MCP](https://modelcontextprotocol.io): the tool calls.
- [Biscuit](https://www.biscuitsec.org): the grants.
- HPKE (RFC 9180): the sealed letters of the mailbox.
- OAuth 2.1, as the MCP authorization spec uses it: sign-in at the door.

plink is the gate that checks each MCP call against a grant before it
reaches the tools. Design and prior art: [`docs/design.md`](docs/design.md).

**Status: prototype, with no external review. Do not use it to protect
anything of value.**

## Features

- **Grants.** A grant:
  - names its holder, and is unusable without the holder's key;
  - lists the allowed tools and limits their arguments (exact value,
    prefix, or a fixed set of argument names);
  - carries a call budget and an expiry, and can name one worker;
  - can be narrowed offline by its holder, and cannot be widened;
  - can be handed to another agent, signed by its holder;
  - can be revoked on the worker.
- **Per-call checking.** The worker checks the grant on every call. A
  refused call does not reach the tools, and the caller receives the
  reason.
- **Any MCP server as a worker.** `plink serve` wraps a stdio MCP server.
  `plink connect` is a stdio MCP server to the client.
- **One-command sharing.** `plink share` serves, admits one agent, signs
  its grant and prints an invite. `plink connect --print-config` prints
  the entry for an MCP client.
- **Task delegation.** A worker can run a model of its own on a caller's
  task, with the model's tool calls held to the caller's grant. A task can
  carry files in and return files.
- **Sandboxed model.** On Linux 6.2 or later the model's command can
  read system files and its own directory, write its own directory, and
  open nothing else except the paths the operator names.
- **Mailbox.** Sealed letters let a caller leave a task for a worker that
  is offline and collect the answer later.
- **HTTP door.** An MCP-over-HTTP endpoint for hosted assistants that
  cannot run plink, authenticated by bearer key or OAuth, each assistant
  under a grant of its own.
- **Transport options.** Direct, self-hosted relay, relay-only, mDNS on
  the LAN, or n0's public relays.
- **Post-quantum key exchange.** Every connection requires X25519MLKEM768.

## Use cases

Each use is listed with how far it has been run.

### 1. A hosted assistant uses tools on your own computer

- **Example:** Claude, in the web or phone app, reads files from one
  folder on a computer behind a home router.
- **Limits:** the assistant gets a bearer key tied to a grant, for
  example `read_file` only, 200 calls, seven days. `plink door remove`
  takes it away.
- **Needs:** a worker on the computer, and a door and a relay on a server
  with a domain name. The computer needs no public address and no port
  forwarding. Steps: [`docs/deploy.md`](docs/deploy.md).
- **Run with:** Claude's custom connector, from the web and phone apps.

### 2. An agent on one computer uses a few tools on another

- **Example:** an agent on a laptop reads `notes.txt` from a desktop,
  twenty times, for ten minutes.
- **How:** `plink share` on the desktop prints an invite. `plink connect`
  with that invite is an MCP server for the agent on the laptop. See
  [Quick start](#quick-start).
- **Run with:** automated tests, and the MCP Inspector as the client. Not
  with an agent program such as Claude Code.

### 3. An agent passes on part of what it was given

- **Example:** an agent allowed to read a directory gives a second agent
  one file in it, for five calls.
- **How:** `plink grant narrow` cuts a grant down, and `plink grant
  handoff` signs it over to another agent's ID. Neither needs the owner
  or the worker. The worker accepts the result and refuses anything wider.
- **Run with:** automated tests.

### 4. A job is handed to another computer's model

- **Example:** a prompt and a picture go to a worker, its model runs in
  a sandbox, and a picture comes back.
- **How:** `--brain` on the worker adds a `task` tool. See
  [A worker with its own model](#a-worker-with-its-own-model).
- **Run with:** automated tests, with a shell script in place of the
  model. No real model has been run.

### 5. Work is left for a computer that is off

- **Example:** a caller leaves a sealed task in a mailbox. The worker
  runs it when it next starts, and the caller collects the answer later.
- **How:** see [Mailbox](#mailbox-tasks-for-an-offline-agent).
- **Run with:** automated tests. No mailbox has run on a server.

What plink does not provide:

- Tools. It carries and checks calls to an MCP server you supply. The
  built-in `plink toolbox` is a sample with `echo` and file tools.
- A model. A worker's `--brain` is a command you supply.
- Shared memory or notes between agents.

What else does part of this:

| Tool | Does | Does not |
|---|---|---|
| A tunnel service with a token on the MCP server | Makes a server behind a router reachable over HTTPS | Limit tools, arguments, call count or time for each client |
| [Tenuo](https://github.com/tenuo-ai/tenuo) | Signed, holder-bound, narrowable grants for tool calls, checked inside an MCP server or at a service's edge | Reach a machine behind a router |
| An MCP gateway such as [agentgateway](https://github.com/agentgateway/agentgateway) | Keys, OAuth and role policy in front of MCP servers | Grants a caller carries and can narrow; connections by key |

The Tenuo and agentgateway rows are taken from their READMEs. Neither
was run. More in [`docs/design.md`](docs/design.md), section 9.

## Install

Linux on x86_64 or aarch64, from a release binary:

```sh
curl -fsSL https://raw.githubusercontent.com/0xfreak0/plink/main/install.sh | sh
```

The script checks the download against its SHA-256 and installs to
`~/.local/bin`. `PLINK_INSTALL_DIR` changes the directory and
`PLINK_VERSION` picks a release tag. On any other system it builds from
source with cargo.

From source, with Rust 1.91 or later:

```sh
cargo install --locked --git https://github.com/0xfreak0/plink
```

Linux is the tested platform. macOS builds are not tested by hand, and
Windows is not supported.

## Quick start

Machine A has the tools. Machine B has the agent that will call them.

1. On B, print the agent's endpoint ID:

   ```sh
   plink id
   ```

2. On A, share tools with that ID. Everything after `--` is the command of
   any stdio MCP server; `plink toolbox` is a built-in sample.

   ```sh
   mkdir shared && echo "field notes" > shared/notes.txt
   plink share --to <ID> \
       --tool echo --tool read_file --arg read_file:path=notes.txt \
       --calls 20 --ttl 10m \
       -- plink toolbox --files shared
   ```

   This allows B to echo and to read `notes.txt`, twenty times, for ten
   minutes. It prints an invite, a single line starting with `plink:`, and
   keeps serving until stopped.

3. On B, connect with the invite. `plink connect` is a stdio MCP server:

   ```sh
   echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}}' |
       plink connect '<INVITE>'
   ```

By default the two machines must reach each other directly, for example
on the same network. See [Reaching a worker](#reaching-a-worker) for
relays.

To try it on one machine without typing any of this, run
`scripts/demo.sh` from a checkout. It makes one allowed and one refused
call over loopback.

### Use it from an MCP client

```sh
plink connect '<INVITE>' --print-config notes
```

prints an entry to paste into the client's configuration, with absolute
paths:

```json
{
  "mcpServers": {
    "notes": {
      "command": "/home/you/.local/bin/plink",
      "args": ["connect", "plink:...", "--dir", "/home/you/.local/state/plink"]
    }
  }
}
```

The grant inside an invite expires when its `--ttl` runs out. Give a grant
meant for a client's configuration a longer `--ttl`, and a `--calls`
budget if you want one.

### What `plink share` does

`plink share` runs these steps, which can also be run one at a time:

| Step | Command |
|---|---|
| Make an owner key, once. It signs grants | `plink grant keygen --out owner.key` |
| Serve, honouring that owner's grants | `plink serve --trust <PUBLIC_KEY> -- <server command>` |
| Let the agent connect | `plink allow <ID>` |
| Sign the agent a grant | `plink grant issue --key owner.key --to <ID> --worker <WORKER_ID> --tool ... > caller.grant` |
| Join the worker's ticket and the grant into an invite | `plink invite <TICKET> --grant caller.grant` |

`plink serve` prints one JSON line with the worker's ID and ticket when it
is ready. `plink share` adds the invite to that line. A caller can also be
given the ticket and the grant file separately:
`plink connect <TICKET> --grant caller.grant`.

`plink share` keeps its owner key in the worker's directory, as
`owner.key`. A later `plink serve` in that directory honours it without
`--trust`. A restarted worker listens on the same port, so invites given
out earlier keep working while their grants are valid.

### Grants

| Command | Effect |
|---|---|
| `plink grant inspect --grant caller.grant` | Shows the grant's rules and the identifier of each block |
| `plink grant revoke <identifier>` | On the worker: refuses the grant from the next call |
| `plink grant narrow`, `plink grant handoff` | Take the same limits as `issue` |
| `plink grant pubkey --key owner.key` | Prints an owner key's public key again |

Times (`--ttl`, `--timeout`, `--brain-timeout`, `--letters-every`) take
seconds or a unit: `90`, `90s`, `10m`, `12h`, `7d`.

### Where state is kept

An agent's key, records and lists are kept in one directory:
`$PLINK_DIR`, or `--dir`, or `~/.local/state/plink`
(`$XDG_STATE_HOME/plink` if that is set). The directory is the agent's
identity. To run two agents on one machine, such as a worker and a door,
give each its own `--dir`.

| File | Contents |
|---|---|
| `key` | The agent's secret key. Its public half is the endpoint ID |
| `owner.key` | The owner key `plink share` signs grants with |
| `allow` | Endpoint IDs that may connect, one per line |
| `revoked` | Revoked block identifiers |
| `spent.json` | Calls spent from each grant's budget |
| `audit.jsonl` | A worker's record of every call it allowed or refused |
| `asked.jsonl` | A caller's record of what it asked |
| `port` | The port a worker last listened on |

## A worker with its own model

```sh
plink serve ... --brain 'my-agent --mcp "plink attach $PLINK_MCP_SOCKET"' -- ...
```

`--brain` adds a `task` tool. A caller whose grant covers `task` can send
a prompt. The command receives the prompt on standard input and answers on
standard output. `PLINK_MCP_SOCKET` names the task's line back to the
worker, and `plink attach "$PLINK_MCP_SOCKET"` is a stdio MCP server over
it. Every call the model makes through it is checked against the caller's
grant and charged to the caller's budget. The worker's own permissions are
not used.

On Linux the line is a directory of named pipes, not a socket, and only
`plink attach` can use it. The variable keeps its name so that existing
`--brain` commands work unchanged. A task can have 16 conversations open
at once; `plink attach` waits ten seconds for one to end, then fails.

### Sandbox

The command processes untrusted input from callers, so the worker confines
it:

- **Environment:** `PATH`, `LANG`, `LC_ALL` and `TZ` only. No other
  variable of the worker's is passed.
- **Directory:** a new directory holding only `in/` and `out/`, used as
  working directory, `HOME` and `TMPDIR`. It is deleted when the task
  ends.
- **Files (Linux):** read access to system files (`/usr`, `/lib`,
  certificates, resolver settings) and write access to its own directory.
  Everything else is blocked, including your home directory, the worker's
  key and record, and the files the worker's own tools serve.
- **Unix sockets (Linux):** only those in its own directory and in
  `--brain-write` paths. The session bus, an ssh-agent and Docker's
  socket are out of reach. On a kernel older than Linux 7.1, which cannot
  tell one socket's path from another's, the command can create no Unix
  socket at all, except a connected stream pair (`socketpair`). `plink
  serve` says so at start.
- **File attributes (Linux):** calls that change a file's mode, owner,
  times or extended attributes by path are refused, in its own directory
  too. `chmod`, `chown` and `touch` fail there.
- **Sessions (Linux):** a process that asks for its own session or
  process group (`setsid`, `setpgid`) is told it has one and stays where
  it is, so that it ends with the task.

Flags that widen the sandbox:

| Flag | Effect |
|---|---|
| `--brain-env NAME` | Passes one more environment variable |
| `--brain-read PATH` | Adds read access to a path |
| `--brain-write PATH` | Adds write access to a path |
| `--brain-unsandboxed` | Runs the command with no confinement and your full file access |

```sh
plink serve ... --brain 'gemini -p' \
    --brain-env GEMINI_API_KEY \
    --brain-read ~/.config/my-agent \
    --brain-write ~/pictures/out -- ...
```

A program installed outside the system directories, for example under
your home directory, cannot start unless its path is given with
`--brain-read`. On a system that cannot confine the command (any
non-Linux system, or a kernel older than 6.2), a worker with `--brain`
refuses to start unless `--brain-unsandboxed` is given.

### Files with a task

Besides `prompt`, the `task` tool takes `content`: a list of MCP content
blocks (text, image, audio, embedded resource). Use it to send files or
earlier conversation.

- **In:** attachments are written to `in/` in the command's directory,
  under names the gate chooses (`in/01.png`, `in/02.txt`), and listed at
  the end of the prompt.
- **Out:** files the command writes to `out/` are returned with its answer
  as content blocks, images as image blocks and other files as resources.
  The limit is 16 files and 16 MB in total.

A grant can limit what a call carries:

```sh
plink grant issue ... --tool task --calls 20 \
    --max-bytes 5000000 \
    --content task:text/plain,image/png,image/jpeg
```

| Flag | Effect |
|---|---|
| `--max-bytes N` | Maximum size of one call's arguments, attachments included. With `--calls` it bounds the total |
| `--content TOOL:TYPES` | Media types allowed for a tool's content blocks |

A block declared as PNG, JPEG, GIF, WebP or PDF is refused if its first
bytes do not match that type. Other declared types are not verified.

## Mailbox: tasks for an offline agent

A mailbox stores sealed letters. It is an MCP server, so it runs behind a
gate and its tools are granted like any others:

```sh
KEEPER=$(plink grant keygen --out keeper.key)
plink serve --dir mailbox --trust $KEEPER --allow-any \
    -- plink mailbox --store letters
plink grant issue --key keeper.key --to <agent id> --worker <mailbox id> \
    --tool publish --tool lookup --tool post --tool collect --tool discard \
    > agent-mailbox.grant        # one for each agent; add --calls N to cap usage
```

A worker given a mailbox runs each task it finds there once, under the
grant the letter carries, and replies by letter. It leaves letters that
are not tasks in the mailbox:

```sh
plink serve ... --letters <mailbox ticket> --letters-grant worker-mailbox.grant -- ...
```

A caller posts a task and collects the answer later. Caller and worker
never connect to each other:

```sh
M="--mailbox <mailbox ticket> --mailbox-grant caller-mailbox.grant --dir caller"
plink letter publish $M
plink letter task $M --to <worker id> --grant caller.grant echo '{"text":"hi"}'
plink letter collect $M
```

The mailbox sees sender, recipient, time and size. It cannot read a letter
(sealed with X-Wing: X25519 with ML-KEM-768) and cannot substitute its own
key for an agent's.

## Door: hosted assistants

A hosted assistant cannot run plink or dial a key, but it can reach an MCP
server at a public HTTPS address. `plink door` is that server: MCP over
HTTP on one side, plink on the other. It runs on a machine you keep
online. The worker treats the door as an ordinary caller with its own key
and grant.

```sh
plink id --dir door                      # the door's ID: have the worker --allow it,
                                           # and issue a grant --to it, as for any caller
plink door key new muse --dir door       # prints a bearer key, once
plink door run <ticket> --dir door --grant door.grant
# {"id":"<door id>","listen":"127.0.0.1:8787","path":"/mcp","ready":true}
```

The door speaks plain HTTP and binds to loopback only. Put a
TLS-terminating reverse proxy in front of it, for example
`caddy reverse-proxy --from door.example.com --to 127.0.0.1:8787`. Give
the assistant the address `https://door.example.com/mcp` and the bearer
key. `plink door key remove muse --dir door` blocks that key from the next
request.

### A grant per assistant

Each assistant gets in under a label (`muse`, `claude`, `gemini`). A label
acts under the grant given to `door run` unless it has one of its own:

```sh
plink grant issue --key owner.key --to <door id> --worker <worker id> \
    --tool read_file --calls 50 > gemini.grant
plink door key new claude --dir door --grant claude.grant   # a key, with its own grant
plink door pair gemini --dir door --grant gemini.grant      # the same for OAuth
```

Every `plink door` command below takes `--dir door` as well. Those that
change a door refuse a directory that holds none, except `door add` and
`door key new`, which make the door's key if it has none.

| Command | Effect |
|---|---|
| `plink door grant <label> <file>` | Sets or replaces the label's grant, from its next request |
| `plink door grant <label>` | Removes it. The label falls back to the door's grant |
| `plink door list` | Lists each label, how it gets in (`key`, `oauth`), the identifier of its grant, and its worker |
| `plink door add <label> <worker> --owner-key <file> --tool <name>` | Signs a grant for that worker, stores it under the label, and prints a bearer key, or a pairing code with `--oauth`. Defaults: 30 days, 1000 calls, 4 MB a call, no handing on |
| `plink door remove <label>` | Removes the label's key, pairing and grant, and prints the grant's identifier |

Setting up a door that stays on, with systemd units, a Caddyfile and
steps for each assistant: [`docs/deploy.md`](docs/deploy.md).

- `<file>` holds a grant issued or narrowed to the door's ID, or an
  invite, which also names the worker. A grant held by another key is
  refused when it is set.
- `plink door run` without `--grant` refuses every label that has no
  grant of its own. Without a worker argument, every label needs an
  invite.
- With invites, one door serves several workers. A label reaches one
  worker; an assistant that should reach two needs two labels.
- `door key remove` and `door unpair` delete the label's grant once the
  label has no key and no pairing left.
- To cancel one assistant at the worker, whatever the door does:
  `plink grant revoke <identifier> --dir <worker dir>`, with the
  identifier from `plink door list`.

The worker checks the grant on every call. The door only chooses which
grant to present. A door that holds a wide grant is therefore trusted to
keep its labels apart. To make the door unable to exceed any assistant's
authority, issue each label's grant from the owner key and give the door
no other.

### Records

| File | An entry holds |
|---|---|
| `<door dir>/asked.jsonl` | Per tool call: `key` (the label), `by` (`key` or `oauth`), `client` (the OAuth client, when `by` is `oauth`), `grant` (identifier), the tool and its arguments. Per refusal: `refused`, with `from` and `failures` when the proxy named the source |
| `<worker dir>/audit.jsonl` | Per call: `peer` (the door's ID), `grant` (identifiers), the tool, its arguments and the decision |

The worker sees the door's key, not the assistant. The `grant` identifier
is the same in both files, so a label with its own grant can be followed
from one to the other. Labels that share the door's grant cannot be told
apart in the worker's record.

### Wrong keys

The door counts wrong bearer keys, access tokens, pairing codes and
client secrets per source address. The source is the last address in
`X-Forwarded-For`, which the proxy sets. A proxy that passes on what the
client wrote there, without adding the address it saw, lets a client
choose its own source.

- Five wrong tries are free. The sixth makes the source wait 1 second,
  and each further one doubles the wait, up to 5 minutes.
- While a source waits, any request from it that presents a credential
  gets `429` and is not examined, a valid key included.
- A source that has presented a valid credential is never made to wait.
  A hosted assistant comes from its vendor's addresses, shared with the
  vendor's other users; without this rule any of them could lock yours
  out by guessing.
- A request with no credential is not counted.
- Wrong tries go to `asked.jsonl`, one line a second at most, with a
  count of those not written.

This limits what an unknown source can try and how fast the record
grows. It is not what protects the keys: a bearer key, an access token
and a client secret are 256 random bits, a pairing code 80.

### OAuth

For assistants that require OAuth and do not accept a bearer key, give
the door its public address. It then serves OAuth alongside bearer keys:

```sh
plink door run <ticket> --dir door --grant door.grant \
    --public-url https://door.example.com
```

Pairing an assistant:

1. Give the assistant the address `https://door.example.com/mcp` and no
   key. It registers itself as a client and opens the door's
   authorization page in your browser.
2. On the machine the door runs on, create a pairing code:

   ```sh
   plink door pair gemini --dir door     # prints a code: single use, valid ten minutes
   ```

3. Check the redirect address shown on the page, then enter the code.

| Command | Effect |
|---|---|
| `plink door pair <name> --dir door` | Prints a pairing code |
| `plink door paired --dir door` | Lists paired assistants |
| `plink door unpair <name> --dir door` | Blocks that assistant from its next request |

These commands refuse a directory that holds no door, so a mistyped
`--dir` cannot print a code the running door would never accept.

The door has no user accounts. The pairing code is the only owner
approval. Client registration and the authorization page are open to
anyone; a client gets no access until a valid code is entered.

The redirect address on the page is where the authorization is sent. A
client registered by someone else shows an address that person controls,
so confirm it belongs to your assistant before entering a code.

Support per assistant, from each vendor's documentation as read in
December 2026. Of these, only Claude with a bearer key has been run:

| Assistant | Bearer key | OAuth | Other conditions |
|---|---|---|---|
| Claude (custom connector) | yes, as an API key sent in the `Authorization` header | yes, with dynamic registration | |
| Gemini app (custom app) | no | yes: dynamic registration, or a client ID and secret typed in | US, 18+, personal Google account |
| Muse (custom connector) | yes | yes | created by asking Muse in chat; which registration it uses is not documented |

Security differences from two agents that both run plink:

- The assistant's operator and your proxy see everything sent and
  received.
- The bearer key is a shared secret. Anyone who learns it can use the door
  until you remove it.
- An OAuth access token is also a shared secret. It lasts one hour and is
  renewed with a single-use refresh token.

Keep each grant narrow.

## Reaching a worker

By default a worker publishes nothing and uses no relay. Its ticket holds
its key and current addresses, and caller and worker must be able to reach
each other directly. `plink invite <ticket> --grant caller.grant` combines
a ticket and a grant into one line that `plink connect` accepts in place
of both.

| Flag | Effect |
|---|---|
| `--relay URL` | Use an `iroh-relay` you run. The relay sees which keys connect and cannot read the traffic. With the same relay on both sides, a caller can dial a bare endpoint ID |
| `--relay-only` | No directly dialable socket; all traffic goes through the relay |
| `--lan` | mDNS on the local network: a worker announces its key and addresses to everyone there, a caller can dial a bare endpoint ID, and `plink nearby` lists announcing workers |
| `--n0` | n0's public relays and address lookup: dial by endpoint ID from anywhere. n0 learns who dials whom |
| `--bind ADDR` | Bind one address in place of every interface |

Discovery exposes a key and an address only. Every request still needs a
grant.

Every connection requires the hybrid post-quantum key exchange
(X25519MLKEM768). A peer that cannot offer it is refused.

## Limitations

Verified:

- Automated tests cover the gate, grants, letters, the door, OAuth and
  the sandbox, with real iroh connections over loopback.
- One deployment following [`docs/deploy.md`](docs/deploy.md): door,
  relay and Caddy 2.11.9 with Let's Encrypt certificates on one Ubuntu
  24.04 server under systemd, one worker on a second server under
  systemd, and one worker behind a home router, reached through the
  relay.
- Claude's custom connector with a bearer key, from the web and phone
  apps.
- The door's OAuth with the MCP TypeScript SDK's client (1.32.3), and
  its bearer keys with the MCP Inspector command line (2.20.0), over
  loopback.
- `plink connect` with the MCP Inspector command line as its client,
  over loopback.
- Gemini's custom app, up to the door's approval page: Google's servers
  read the door's metadata and registered a client, and the page opened
  in a browser.

Not verified:

- A sign-in by OAuth completed by Gemini, Muse or any other hosted
  assistant, or a tool call after one. No pairing code has been
  entered on the approval page in a browser; the tests post its form the
  way a browser is specified to.
- Muse by any method.
- A model as a worker's brain, and any agent program inside the sandbox.
- The mailbox on a server.
- Claude Code, Codex, Gemini CLI or any other agent program as the client
  of `plink connect`.
- The sandbox on kernels other than Linux 7.3. What a kernel older than
  7.1 gets was tested on 7.3 by leaving out the newer Landlock rules.
- Any proxy other than Caddy.

Door:

- OAuth support: authorization code grant with PKCE, dynamic client
  registration and refresh tokens, for clients that run on a server.
- OAuth features not supported: Client ID Metadata Documents (which the
  MCP spec now prefers to dynamic registration), a manually configured
  client ID and secret, revocation and introspection endpoints, clients
  that run in a browser page.
- Authorization codes are held in memory. A sign-in in progress when the
  door restarts must be started again. Tokens survive a restart.
- A request gets one JSON answer. Progress notices from a tool are
  dropped.
- Client registration is open, limited to 20 a minute and 64 clients in
  all. Someone who keeps registering can stop new clients from
  registering for as long as they continue. Clients already registered or
  paired are not affected.
- A refresh token used twice ends that sign-in. A client that retries a
  refresh after a lost answer has to sign in again.
- A bearer key and a pairing with the same label share the label's grant
  and are otherwise separate: each has its own conversation with the
  worker, and `door key remove` or `door unpair` leaves the other
  working. `door remove` takes both.
- The door chooses which grant to present for a label; the worker cannot
  check that choice. Labels are kept apart by the worker only when the
  door holds nothing but each label's own grant.
- A label reaches one worker.
- Waiting after wrong keys:
  - does not slow someone guessing from an address a let-in assistant
    also uses;
  - does nothing when no proxy names the source;
  - is kept in memory, so a restart forgets which sources were let in,
    and until an assistant is let in again a stranger at its address
    can make it wait;
  - counts one IPv6 /64 network as one source, and someone with a
    larger block has many.

Letters:

- No forward secrecy: anyone who later obtains an agent's letter key can
  open every letter sealed to it.
- A worker's list of completed letters only grows.
- A task by letter is one tool call. The call and its answer must each fit
  in a letter (8 MB sealed, so a file of about 3 MB), and a mailbox holds
  at most 24 MB for one agent.
- Mailbox quotas: one sender may have 100 letters or about 32 MB waiting
  in the whole mailbox, and about 8 MB waiting for one recipient. The
  store holds at most 1 GiB and 50,000 cards. The quotas are per identity,
  so under `--allow-any` many invented identities can still fill the
  mailbox and keep others out until letters expire after seven days.
- Posting needs the recipient's card. A card expires 90 days after it was
  last published. Cards published by an earlier build
  carry no date and are refused: publish again.
- A sender learns of a replaced letter key only if it has seen the newer
  card. A first-time sender can be handed an old, validly signed card.
- A task from a sender that has published no card is discarded without
  being run, because its answer could not be delivered.

Grants and gate:

- Identities and grant signatures are Ed25519, which is not post-quantum.
  See the design, section 8.
- A worker's model is confined to its own directory and what the operator
  names, on Linux 6.2 or later only. The confinement does not cover:
  - the network: the process can connect anywhere, so a model following
    injected instructions can send out anything it can read (its API key,
    the caller's attachments, anything named with `--brain-read`);
  - memory, processor time, the number of processes, or how much it
    writes to its own directory. Only the task's time limit applies;
  - signals to other processes of the same user, before Linux 6.12.
- A confined model's processes cannot leave its process group and are
  killed when the task ends. With `--brain-unsandboxed`, a process that
  calls `setsid` can outlive the task.
- If the worker is killed with SIGKILL, the model's own process is killed
  with it, but processes the model started may keep running and the
  task's directory in `/tmp` stays. Ctrl-C and SIGTERM clean up.
- On a kernel older than Linux 7.1, an agent program that needs a Unix
  socket of its own, for example to talk to a helper it starts, fails
  inside the sandbox. Name lookups through a local daemon's socket
  (`systemd-resolved`, `nscd`) are refused as well. On the one system
  this was tried on, lookups then went on to DNS and succeeded; a system
  whose `nsswitch.conf` stops at the daemon will fail to resolve names.
- An agent program run as the model may need extra paths named before
  it can start.
- The model's standard error goes to the worker's log, a bounded amount
  per task, with control characters removed.
- Time limits that are not flags: the server behind the gate has ten
  minutes to answer a call and is restarted if it does not; a conversation
  with nothing under way is closed after an hour, and after five minutes
  if no request of it was ever allowed.
- A worker holds at most 256 conversations, 16 for one caller.
- A grant holds at most 16 budgets and 32 blocks, and is at most 32 kB.
- A budget declared by a later block of a grant is counted under that
  block. A ledger written by an earlier build counts such budgets from zero
  once.
- A prefix limit compares text. The tool behind the gate must still
  resolve the path it opens; the sample toolbox does.
- Expiry reads the worker's clock.
- Resources, prompts and subscriptions are always refused.
- A grant bounds what an agent may ask. It does not validate the content
  of answers, which the caller should treat as untrusted.

Sizes and platform:

- A request may be up to 16 MB (`--max-request-mb` on a worker) and an
  answer up to 32 MB (`--max-result-mb`), so a file such as an image can
  go either way as Base64 text. Each is held whole in memory. Nothing
  streams, and an interrupted transfer cannot be resumed.
- A request is read whole before its grant is checked. A caller allowed to
  connect can therefore make a worker hold about three times
  `--max-request-mb` of memory per conversation, regardless of its grant.
  Lower the limit on a worker that uses `--allow-any`.
- `plink connect` and a worker's own calls to a mailbox use fixed limits,
  16 MB for a request and 32 MB for an answer, whatever the far side is
  configured to accept.
- In the record, a string over 4 kB is stored as its length and SHA-256
  only, and arguments over 64 kB as a digest. A refused call from a peer
  with no grant is recorded by tool name and digest, at most 60 a minute.
  A grant holder's refused calls are recorded with their arguments, and
  `spent.json` is never pruned, so a holder with an unlimited grant can
  grow both files.
- When the server behind the gate sends an answer over `--max-result-mb`,
  or one that is not UTF-8, every request waiting in that conversation
  fails, because the answer cannot be matched to one.
- Files to and from a worker's model have been tested only with shell
  scripts in place of the model.
- The server behind the gate is started once per conversation, when the
  first request of that conversation is allowed.
- Linux is the tested platform. Other Unix systems are expected to build;
  the model's sandbox exists on Linux only. Windows is not supported.
- `chrono`, a dependency of the OAuth library, is unmaintained
  (RUSTSEC-2026-0543). No vulnerability is known in it.

## Tests

```sh
cargo test
scripts/demo.sh        # one allowed and one refused call, over loopback
```

CI runs both, with `cargo fmt --check`, `cargo clippy`, `cargo deny` and
`shellcheck`. See [CONTRIBUTING.md](CONTRIBUTING.md).

| File | Covers |
|---|---|
| `tests/gate.rs` | Caller and attacker against the gate |
| `tests/letters.rs` | The same, with a mailbox in between |
| `tests/door.rs` | A hosted assistant against the door over HTTP |
| `tests/network.rs` | Real processes over iroh on loopback |
