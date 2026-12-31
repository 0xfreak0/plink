# plink

<img src="docs/img/plink.svg" alt="plink mascot: a water drop with a key" width="130" align="right">

plink lets an AI agent on one computer use tools on another, within
limits you sign.

The tools are any [MCP](https://modelcontextprotocol.io) server. The
limits are a grant: which tools, which argument values, how many calls,
until when. The computer that has the tools checks every call against
the grant, and a call outside it never reaches the tools. The two
computers connect by public key, encrypted end to end. By default there
is no account, API key or hosted service between them.

Hosted assistants such as Claude can't run plink. For them there is a
door, an HTTPS address on a server you run. The assistant presents a
bearer key or signs in with OAuth, and works under a grant of its own.

plink is a prototype and nobody outside has reviewed it. Don't use it to
protect anything that matters.

## Try it

Machine A has the tools. Machine B has the agent that will call them.

On B, print the agent's ID:

```sh
plink id
```

On A, share two tools with that ID. Everything after `--` is the command
of any stdio MCP server; `plink toolbox` is a built-in sample.

```sh
mkdir shared && echo "field notes" > shared/notes.txt
plink share --to <ID> \
    --tool echo --tool read_file --arg read_file:path=notes.txt \
    --calls 20 --ttl 10m \
    -- plink toolbox --files shared
```

B may now echo and read `notes.txt`, twenty times, for ten minutes. The
command prints an invite, one line starting with `plink:`, and keeps
serving.

On B, connect with the invite. `plink connect` is a stdio MCP server, so
an MCP client can launch it, or you can pipe a request in:

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"notes.txt"}}}' |
    plink connect '<INVITE>'
```

The two machines have to reach each other directly, for example on the
same network, unless you add a relay. `scripts/demo.sh` runs an allowed
and a refused call on one machine.

## What it's for

- Letting Claude read a folder on a computer at home. The computer needs
  no public address or port forwarding; a small server runs the door and
  a relay. This has been run with Claude's custom connector, from the web
  and phone apps. Setup is in [docs/deploy.md](docs/deploy.md).
- Letting an agent on a laptop use a few tools on a desktop, as in the
  example above.
- Passing on part of a grant. The agent holding one can narrow it and
  hand it to another agent without asking whoever signed it. The computer
  with the tools refuses anything wider than the original.
- Handing a job to another computer's model. That computer runs the
  model in a sandbox on a prompt and files, and returns its answer and
  files.
- Leaving a task for a computer that is off. It goes into a mailbox as a
  sealed letter, and the answer is collected later.

The last four have run in the automated tests, and the second also with
the MCP Inspector as the client. No real model has been run; the tests
use a shell script in its place.

plink has no tools and no model of its own. You supply the MCP server
and, for the fourth item, the model's command.

## How it works

plink is a gate between a caller and an MCP server. The parts around it
are existing protocols:

- [iroh](https://github.com/n0-computer/iroh) makes the connection, by
  public key and through NAT. Every connection requires the hybrid
  post-quantum key exchange X25519MLKEM768.
- [Biscuit](https://www.biscuitsec.org) tokens are the grants.
- HPKE (RFC 9180) seals the letters.
- OAuth 2.1, as the MCP authorization spec uses it, is the sign-in at the
  door.

To reach an MCP server behind a router and nothing more, a tunnel with a
token is simpler. [Tenuo](https://github.com/tenuo-ai/tenuo), by its
README, checks signed grants inside an MCP server. The design and other
prior art are in [docs/design.md](docs/design.md).

## Install

Linux on x86_64 or aarch64, from a release binary:

```sh
curl -fsSL https://raw.githubusercontent.com/0xfreak0/plink/main/install.sh | sh
```

The script checks the download against its SHA-256 and installs to
`~/.local/bin`. On any other system it builds from source with cargo.

From source, with Rust 1.91 or later:

```sh
cargo install --locked --git https://github.com/0xfreak0/plink
```

Linux is the tested platform. On macOS a CI job builds plink and runs
the tests, without the model's sandbox, which exists on Linux only; see
[docs/limits.md](docs/limits.md). Windows is not supported.

## Documentation

- [docs/guide.md](docs/guide.md): MCP client setup, grants, relays, a
  worker with its own model and its sandbox, the mailbox.
- [docs/door.md](docs/door.md): the door, bearer keys, OAuth, a grant
  per assistant.
- [docs/deploy.md](docs/deploy.md): a door, relay and worker that stay
  on, with systemd units and a Caddyfile.
- [docs/limits.md](docs/limits.md): what has been verified, what has not,
  and every known limit.
- [docs/design.md](docs/design.md): the design and prior art.

## Limits

The full list is in [docs/limits.md](docs/limits.md). The ones to know
first:

- No outside security review.
- Identities and grant signatures are Ed25519, which is not post-quantum.
  Only the key exchange is.
- Through the door, the assistant's vendor and your TLS proxy see
  everything sent and received, and a bearer key works for anyone who
  learns it.
- The model's sandbox exists on Linux only and leaves the network open.
- Nothing streams. By default a request is at most 16 MB and an answer
  32 MB.
- Of the hosted assistants, only Claude with a bearer key has been run.
  Gemini reached the door's sign-in page; Muse has not been tried.

## Tests

```sh
cargo test
scripts/demo.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities:
[SECURITY.md](SECURITY.md). License: MIT.
