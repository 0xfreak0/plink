# plink

plink lets an agent on one machine call MCP tools held by an agent on
another machine, under a signed grant that limits which tools, which
arguments, how many calls and for how long. It needs no API key and no
hosted service.

It is built on three existing protocols:

- [iroh](https://github.com/n0-computer/iroh): connections addressed by
  public key, through NAT.
- [MCP](https://modelcontextprotocol.io): the tool calls.
- [Biscuit](https://www.biscuitsec.org): the grants.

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
- **Task delegation.** A worker can run a model of its own on a caller's
  task, with the model's tool calls held to the caller's grant. A task can
  carry files in and return files.
- **Sandboxed model.** On Linux 6.2 or later the model's command is
  confined to its own directory plus the paths the operator names.
- **Mailbox.** Sealed letters let a caller leave a task for a worker that
  is offline and collect the answer later.
- **HTTP door.** An MCP-over-HTTP endpoint for hosted assistants that
  cannot run plink, authenticated by bearer key or OAuth, each assistant
  under a grant of its own.
- **Transport options.** Direct, self-hosted relay, relay-only, mDNS on
  the LAN, or n0's public relays.
- **Post-quantum key exchange.** Every connection requires X25519MLKEM768.

## Use cases

- Two agents with different owners sharing a limited set of tools across
  machines.
- Giving another agent read access to one file or directory for a fixed
  time and number of calls.
- Handing a whole task to a remote agent that has its own model.
- Queuing work for an agent that is not online.
- Exposing a narrow set of tools to a cloud-hosted assistant.

## Quick start

```sh
cargo build --release && cd target/release

OWNER=$(./plink grant keygen --out owner.key)   # the key that authorises callers
CALLER=$(./plink id --dir caller)               # the calling agent's key

# The worker: any MCP server behind the gate. Here, the built-in sample.
mkdir shared && echo "field notes" > shared/notes.txt
./plink serve --dir worker --trust $OWNER --allow $CALLER \
    -- ./plink toolbox --files shared
# {"id":"<worker id>","ready":true,"ticket":"<ticket>"}

# The caller may echo, and read one file, twenty times, for ten minutes.
./plink grant issue --key owner.key --to $CALLER --worker <worker id> \
    --tool echo --tool read_file --arg read_file:path=notes.txt \
    --calls 20 --ttl 600 > caller.grant

echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}}' |
    ./plink connect <ticket> --dir caller --grant caller.grant
```

To use it from an MCP client, configure
`plink connect <ticket> --dir caller --grant caller.grant` as the server
command.

Grant commands:

| Command | Effect |
|---|---|
| `plink grant inspect --grant caller.grant` | Shows the grant's rules and the identifier of each block |
| `plink grant revoke <identifier> --dir worker` | The worker refuses the grant from the next call |
| `plink grant narrow`, `plink grant handoff` | Take the same limits as `issue` |

## A worker with its own model

```sh
./plink serve ... --brain 'my-agent --mcp "plink attach $PLINK_MCP_SOCKET"' -- ...
```

`--brain` adds a `task` tool. A caller whose grant covers `task` can send
a prompt. The command receives the prompt on standard input and answers on
standard output. `PLINK_MCP_SOCKET` names a socket that speaks MCP. Every
call the model makes through that socket is checked against the caller's
grant and charged to the caller's budget. The worker's own permissions are
not used.

### Sandbox

The command processes untrusted input from callers, so the worker confines
it:

- **Environment:** `PATH`, `LANG`, `LC_ALL` and `TZ` only. No other
  variable of the worker's is passed.
- **Directory:** a new empty directory, used as working directory, `HOME`
  and `TMPDIR`.
- **Files (Linux):** read access to system files (`/usr`, `/lib`,
  certificates, resolver settings) and write access to its own directory.
  Everything else is blocked, including your home directory, the worker's
  key and record, and the files the worker's own tools serve.

Flags that widen the sandbox:

| Flag | Effect |
|---|---|
| `--brain-env NAME` | Passes one more environment variable |
| `--brain-read PATH` | Adds read access to a path |
| `--brain-write PATH` | Adds write access to a path |
| `--brain-unsandboxed` | Runs the command with no confinement and your full file access |

```sh
./plink serve ... --brain 'gemini -p' \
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
./plink grant issue ... --tool task --calls 20 \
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
KEEPER=$(./plink grant keygen --out keeper.key)
./plink serve --dir mailbox --trust $KEEPER --allow-any \
    -- ./plink mailbox --store letters
./plink grant issue --key keeper.key --to <agent id> --worker <mailbox id> \
    --tool publish --tool lookup --tool post --tool collect --tool discard \
    > agent-mailbox.grant        # one for each agent; add --calls N to cap usage
```

A worker given a mailbox runs each task it finds there once, under the
grant the letter carries, and replies by letter:

```sh
./plink serve ... --letters <mailbox ticket> --letters-grant worker-mailbox.grant -- ...
```

A caller posts a task and collects the answer later. Caller and worker
never connect to each other:

```sh
M="--mailbox <mailbox ticket> --mailbox-grant caller-mailbox.grant --dir caller"
./plink letter publish $M
./plink letter task $M --to <worker id> --grant caller.grant echo '{"text":"hi"}'
./plink letter collect $M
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
./plink id --dir door                      # the door's ID: have the worker --allow it,
                                           # and issue a grant --to it, as for any caller
./plink door key new muse --dir door       # prints a bearer key, once
./plink door run <ticket> --dir door --grant door.grant
# {"id":"<door id>","listen":"127.0.0.1:8787","path":"/mcp","ready":true}
```

The door speaks plain HTTP and binds to loopback only. Put a
TLS-terminating reverse proxy in front of it, for example
`caddy reverse-proxy --from door.example.com --to 127.0.0.1:8787`. Give
the assistant the address `https://door.example.com/mcp` and the bearer
key. `plink door key remove muse` blocks that key from the next request.

### A grant per assistant

Each assistant gets in under a label (`muse`, `claude`, `gemini`). A label
acts under the grant given to `door run` unless it has one of its own:

```sh
./plink grant issue --key owner.key --to <door id> --worker <worker id> \
    --tool read_file --calls 50 > gemini.grant
./plink door key new claude --dir door --grant claude.grant   # a key, with its own grant
./plink door pair gemini --dir door --grant gemini.grant      # the same for OAuth
```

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
| `<door dir>/asked.jsonl` | Per tool call: `key` (the label), `by` (`key` or `oauth`), `grant` (identifier), the tool and its arguments. Per refusal: `refused`, with `from` and `failures` when the proxy named the source |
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
./plink door run <ticket> --dir door --grant door.grant \
    --public-url https://door.example.com
```

Pairing an assistant:

1. Give the assistant the address `https://door.example.com/mcp` and no
   key. It registers itself as a client and opens the door's
   authorization page in your browser.
2. On the machine the door runs on, create a pairing code:

   ```sh
   ./plink door pair gemini --dir door     # prints a code: single use, valid ten minutes
   ```

3. Check the redirect address shown on the page, then enter the code.

| Command | Effect |
|---|---|
| `plink door pair <name>` | Prints a pairing code |
| `plink door paired` | Lists paired assistants |
| `plink door unpair <name>` | Blocks that assistant from its next request |

The door has no user accounts. The pairing code is the only owner
approval. Client registration and the authorization page are open to
anyone; a client gets no access until a valid code is entered.

The redirect address on the page is where the authorization is sent. A
client registered by someone else shows an address that person controls,
so confirm it belongs to your assistant before entering a code.

Documented support per assistant, as read on 2026-12-23. None of it has
been tested against the real services:

| Assistant | Bearer key | OAuth | Other conditions |
|---|---|---|---|
| Claude (custom connector) | yes, as a request header | yes, with dynamic registration | |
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

Testing:

- Run on one machine only. The tests use real iroh connections over
  loopback. Tried once each by hand, with both ends on the same machine: a
  local relay over plain HTTP, mDNS, and `--n0`.
- Untested: any NAT, a relay behind TLS, a second machine, a real model as
  a worker's brain, a stock MCP client on `plink connect`.
- The door has not been used with a hosted assistant. It was driven by the
  MCP Inspector command line (2.20.0) and by `curl`, and its OAuth by the
  MCP TypeScript SDK's client (1.32.3), all over loopback with no proxy in
  front. A proxy was in front once: Caddy, with its own certificate, on
  the same machine, driven by `curl`.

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
- Grants per label were run by automated tests only.
- The setup in `docs/deploy.md` was rehearsed once on one machine with
  loopback addresses. Its unit files have not run under systemd, and
  nothing in it has run on a server with a public address.
- Waiting after wrong keys was run by automated tests, where the test
  wrote the source address, and once by hand behind Caddy 2.11.9 with
  its own certificate, on one machine. Caddy replaced an
  `X-Forwarded-For` the client had written with the address it saw. No
  other proxy, no certificate a browser would trust and no request from
  another machine has been tried.

Letters:

- No forward secrecy: anyone who later obtains an agent's letter key can
  open every letter sealed to it.
- A worker's list of completed letters only grows.
- A task by letter is one tool call. The call and its answer must each fit
  in a letter (8 MB sealed, so a file of about 3 MB), and a mailbox holds
  at most 24 MB for one agent.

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
- The confinement was tested with adversarial shell scripts on one kernel
  (7.3). No real agent program has been run inside it. One may need extra
  paths named before it can start.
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
  connect can therefore make a worker hold `--max-request-mb` of memory
  per conversation, regardless of its grant. Lower the limit on a worker
  that uses `--allow-any`.
- In the record, a string over 4 kB is stored as its length and SHA-256
  only.
- Files to and from a worker's model have been tested only with shell
  scripts in place of the model.
- The server behind the gate is started once per conversation.
- Unix only.

## Tests

```sh
cargo test
```

| File | Covers |
|---|---|
| `tests/gate.rs` | Caller and attacker against the gate |
| `tests/letters.rs` | The same, with a mailbox in between |
| `tests/door.rs` | A hosted assistant against the door over HTTP |
| `tests/network.rs` | Real processes over iroh on loopback |
