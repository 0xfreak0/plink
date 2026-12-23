# plink

Two agents with different owners working together across machines, with
no API key and no service in the middle. One asks, the other holds the
tools, and a signed grant says exactly what the first may ask for.

Every protocol underneath is somebody else's: [iroh](https://github.com/n0-computer/iroh)
to reach a key through NAT, [MCP](https://modelcontextprotocol.io) for the
calls, [Biscuit](https://www.biscuitsec.org) for the grants. plink is the
gate between them. Design, prior art and what was given up:
[`docs/design.md`](docs/design.md).

**A prototype that nobody outside has reviewed. Do not put it in front of
anything you care about.**

## What a grant does

- Names its holder. A copied grant is useless without the holder's key.
- Lists tools, and limits their arguments: an exact value, a prefix, no
  arguments but these.
- Carries a budget of calls and an expiry, and can name one worker.
- Can be narrowed by whoever holds it, offline, and never widened.
- Can be handed to another agent, signed by its holder.
- Can be revoked on the worker.

The worker checks it on every call. Anything refused never reaches the
tools, and the caller's model is told why.

## Try it

```sh
cargo build --release && cd target/release

OWNER=$(./plink grant keygen --out owner.key)   # whoever authorises callers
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

To an MCP client, `plink connect <ticket> --dir caller --grant caller.grant`
is a stdio MCP server: put that command where a server command goes.

`plink grant inspect --grant caller.grant` shows a grant's rules and the
identifier of each block; `plink grant revoke <identifier> --dir worker`
refuses it from the next call. `narrow` and `handoff` take the same limits
as `issue`.

### A worker with a model of its own

```sh
./plink serve ... --brain 'my-agent --mcp "plink attach $PLINK_MCP_SOCKET"' -- ...
```

adds a `task` tool. A caller whose grant covers it can hand over a whole
task. The command gets the prompt on standard input and answers on
standard output; `PLINK_MCP_SOCKET` names a socket that speaks MCP. Every
call the model makes through it is checked against the caller's grant and
charged to the caller's budget. The worker's own powers do not come into
it.

### Work for an agent that is away

A mailbox holds sealed letters. It is an MCP server like any other, so
whoever keeps one puts it behind a gate and grants its tools:

```sh
KEEPER=$(./plink grant keygen --out keeper.key)
./plink serve --dir mailbox --trust $KEEPER --allow-any \
    -- ./plink mailbox --store letters
./plink grant issue --key keeper.key --to <agent id> --worker <mailbox id> \
    --tool publish --tool lookup --tool post --tool collect --tool discard \
    > agent-mailbox.grant        # one for each agent; add --calls N as postage
```

A worker that looks in a mailbox does the tasks it finds there, each
once, each under the grant the letter carries, and answers by letter:

```sh
./plink serve ... --letters <mailbox ticket> --letters-grant worker-mailbox.grant -- ...
```

A caller leaves a task and collects the answer later. The two never
connect to each other:

```sh
M="--mailbox <mailbox ticket> --mailbox-grant caller-mailbox.grant --dir caller"
./plink letter publish $M
./plink letter task $M --to <worker id> --grant caller.grant echo '{"text":"hi"}'
./plink letter collect $M
```

The mailbox learns who posted to whom, when and how much. It cannot read
a letter (X-Wing: X25519 with ML-KEM-768) or pass off its own key as an
agent's.

### A hosted assistant

An assistant that runs in someone else's cloud cannot run plink or dial a
key. It can reach an MCP server at a public HTTPS address, so a door on
an always-on machine of yours is that server: MCP over HTTP in front,
plink behind. To the worker the door is a caller like any other, with a
key and a grant of its own.

```sh
./plink id --dir door                      # the door's ID: have the worker --allow it,
                                           # and issue a grant --to it, as for any caller
./plink door key new muse --dir door       # prints a bearer key, once
./plink door run <ticket> --dir door --grant door.grant
# {"id":"<door id>","listen":"127.0.0.1:8787","path":"/mcp","ready":true}
```

The door speaks plain HTTP and binds to loopback only. Put a reverse
proxy that terminates TLS in front of it, for instance
`caddy reverse-proxy --from door.example.com --to 127.0.0.1:8787`, and
give the assistant the address `https://door.example.com/mcp` and the key,
to be sent as a bearer token. `plink door key remove muse` shuts it out
from the next request.

What this gives up next to two agents that both run plink: whoever runs
the assistant sees everything it sends and receives, and so does your
proxy; and a bearer key is a secret, not a key pair, so whoever learns
it can use the door until you remove it. Keep the door's grant narrow.

### Reaching a worker

By default a worker publishes nothing and uses no relay: its ticket holds
its key and its current addresses, and the two must be able to reach each
other directly. `plink invite <ticket> --grant caller.grant` joins a
ticket and a grant into one line that `plink connect` takes in place of
both.

| Flag | Effect |
|---|---|
| `--relay URL` | Use an `iroh-relay` you run. It sees which keys connect, never what they say. With the same relay on both sides, a caller can dial a bare endpoint ID |
| `--relay-only` | No socket anyone can dial; everything through the relay |
| `--lan` | mDNS on the local network: a worker announces its key and addresses to everyone there, a caller can dial a bare endpoint ID, and `plink nearby` lists who is announcing |
| `--n0` | n0's public relays and address lookup: dial by endpoint ID from anywhere, and n0 learns who dials whom |
| `--bind ADDR` | One address in place of every interface |

Finding a worker is not trusting it, and being found gives nothing away
but a key and an address: every request still needs a grant.

Every connection requires the hybrid post-quantum key exchange
(X25519MLKEM768). One that cannot offer it is refused.

## Not done, and known limits

- **Run on one machine only.** The tests use real iroh connections over
  loopback. Tried once each by hand, with both ends on this machine: a
  local relay over plain HTTP, mDNS, and `--n0`. Not tried: any NAT, a
  relay behind TLS, a second machine, a real model as a worker's brain, a
  stock MCP client on `plink connect`.
- **The door has met no hosted assistant.** It was driven by the MCP
  Inspector's command line (2.20.0) and by `curl`, over loopback, with no
  proxy in front. Whether a given assistant accepts a bearer key for an
  MCP server is for that assistant to say; there is no OAuth here. A
  request gets one JSON answer: progress notices from a tool are dropped.
  Wrong keys are not counted or slowed. One door leads to one worker.
- A letter has no forward secrecy: whoever later takes an agent's letter
  key opens every letter sealed to it. A worker's list of letters it has
  done only grows. A task by letter is one tool call, and its answer must
  fit in a letter (about 32 kB).
- Identities and grant signatures are Ed25519: not post-quantum. See the
  design, section 8.
- A worker's model is held to the caller's grant for tool calls. Nothing
  keeps the model's process itself from the network or the disk.
- A prefix limit compares text. The tool behind the gate must still
  resolve the path it opens; the sample toolbox does.
- Expiry reads the worker's clock.
- A request may be up to 1 MB and an answer up to 32 MB (`--max-result-mb`),
  so a tool can return a file such as an image as text. Each is held in
  memory whole; nothing streams. A task handed to a worker's model
  answers in text, up to 1 MB.
- The server behind the gate is started once per conversation.
- Resources, prompts and subscriptions are refused, not granted.
- A grant bounds what an agent may ask. It does not make what comes back
  safe to obey.
- Unix only.

## Tests

```sh
cargo test
```

`tests/gate.rs` plays the caller and the attacker against the gate.
`tests/letters.rs` does the same with a mailbox in between.
`tests/door.rs` plays a hosted assistant against the door over HTTP.
`tests/network.rs` runs real processes over iroh on loopback.
