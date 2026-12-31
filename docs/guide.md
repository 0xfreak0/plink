# Using plink

Commands and files for workers and callers. The [README](../README.md)
has the short version. The door for hosted assistants is in
[door.md](door.md), and what has and has not been verified is in
[limits.md](limits.md).

Terms:

- **Worker**: the side that has the tools and checks each call.
- **Caller**: the side that asks for a tool to be run.
- **Owner**: the key a worker trusts to sign grants.
- **Holder**: the agent a grant is issued to. Only its key can use it.

The install script reads two variables: `PLINK_INSTALL_DIR` changes the
directory from `~/.local/bin`, and `PLINK_VERSION` picks a release tag.

## Use it from an MCP client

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

## What `plink share` does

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

## Grants

A grant:

- names its holder, and is unusable without the holder's key;
- lists the allowed tools and limits their arguments (exact value,
  prefix, or a fixed set of argument names);
- carries a call budget and an expiry, and can name one worker;
- can be narrowed offline by its holder, and cannot be widened;
- can be handed to another agent, signed by its holder;
- can be revoked on the worker.

The worker checks the grant on every call. A refused call does not reach
the tools, and the caller receives the reason.

| Command | Effect |
|---|---|
| `plink grant inspect --grant caller.grant` | Shows the grant's rules and the identifier of each block |
| `plink grant revoke <identifier>` | On the worker: refuses the grant from the next call |
| `plink grant narrow`, `plink grant handoff` | Take the same limits as `issue` |
| `plink grant pubkey --key owner.key` | Prints an owner key's public key again |

Times (`--ttl`, `--timeout`, `--brain-timeout`, `--letters-every`) take
seconds or a unit: `90`, `90s`, `10m`, `12h`, `7d`.

## Where state is kept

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

## Related tools

Other tools that do part of this:

| Tool | Does | Does not |
|---|---|---|
| A tunnel service with a token on the MCP server | Makes a server behind a router reachable over HTTPS | Limit tools, arguments, call count or time for each client |
| [Tenuo](https://github.com/tenuo-ai/tenuo) | Signed, holder-bound, narrowable grants for tool calls, checked inside an MCP server or at a service's edge | Reach a machine behind a router |
| An MCP gateway such as [agentgateway](https://github.com/agentgateway/agentgateway) | Keys, OAuth and role policy in front of MCP servers | Grants a caller carries and can narrow; connections by key |

The Tenuo and agentgateway rows are taken from their READMEs. Neither
was run. More in [`docs/design.md`](design.md), section 9.

## Tests

```sh
cargo test
scripts/demo.sh        # one allowed and one refused call, over loopback
```

CI runs both, with `cargo fmt --check`, `cargo clippy`, `cargo deny` and
`shellcheck`. See [CONTRIBUTING.md](../CONTRIBUTING.md).

| File | Covers |
|---|---|
| `tests/gate.rs` | Caller and attacker against the gate |
| `tests/letters.rs` | The same, with a mailbox in between |
| `tests/door.rs` | A hosted assistant against the door over HTTP |
| `tests/network.rs` | Real processes over iroh on loopback |
