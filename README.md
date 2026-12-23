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

### Reaching a worker

By default a worker publishes nothing and uses no relay: its ticket holds
its key and its current addresses, and the two must be able to reach each
other directly.

| Flag | Effect |
|---|---|
| `--relay URL` | Use an `iroh-relay` you run. It sees which keys connect, never what they say |
| `--relay-only` | No socket anyone can dial; everything through the relay |
| `--n0` | n0's public relays and address lookup: dial by endpoint ID from anywhere, and n0 learns who dials whom |
| `--bind ADDR` | One address in place of every interface |

Every connection requires the hybrid post-quantum key exchange
(X25519MLKEM768). One that cannot offer it is refused.

## Not done, and known limits

- **Run on one machine only.** The tests use real iroh connections over
  loopback. No relay, no NAT and no second machine have been tried.
- Identities and grant signatures are Ed25519: not post-quantum. See the
  design, section 8.
- A worker's model is held to the caller's grant for tool calls. Nothing
  keeps the model's process itself from the network or the disk.
- A prefix limit compares text. The tool behind the gate must still
  resolve the path it opens; the sample toolbox does.
- Expiry reads the worker's clock.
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
`tests/network.rs` runs two processes over iroh.
