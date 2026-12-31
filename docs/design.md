# plink: design

Status: sections 4 and 10 are built and tested on one machine; what is
not is listed in the README. Written 2026-12-23; versions and links
were checked that day. Where a claim was not checked against its
source, it says so.

## 1. The idea

QUOKKA's idea, kept whole: two agents owned by different people work
together across machines with no API key and no server in the middle.
What one may ask of the other is a signed grant that names its holder,
can be narrowed offline by whoever holds it, carries a budget, and is
enforced by the side being asked. A task handed to the other side's
model runs under the caller's grant, not the worker's own powers.

QUOKKA proved the idea and built every layer itself: a UDP transport, a
handshake, NAT traversal, a grant format, a bridge protocol. It has run
between real machines twice (one home network; three cloud machines
behind Linux's address translation). Nobody outside has reviewed any
of it.

plink keeps the idea and writes none of the protocols. Each layer is an
existing protocol with other users and other reviewers. plink is the
piece that joins them, and the only part that is new is the gate: the
code that reads a call, reads a grant, and says yes or no.

What that buys beyond QUOKKA:

- **Any MCP server is a worker, any MCP client is a caller.** QUOKKA's
  worker offers four built-in tools, and an MCP client reaches it
  through an adapter on top of the bridge. Here MCP is what crosses
  the wire: both ends speak it to a local proxy and neither knows
  plink exists.
- **Agents that cannot send UDP can take part.** The relay path is
  HTTPS. This was QUOKKA's parked TCP carrier.
- **NAT traversal that has met many routers.** QUOKKA's has met
  Linux's translator and no other, and falls back to a borrowed port
  when either side's translator is symmetric.
- **Stream cancellation, stateless reset, migration and congestion
  control** come with QUIC, where QUOKKA had to build each.

## 2. The rule

No new wire format, no new handshake, no new token format, no new
cryptography. If a feature has no established protocol to stand on, it
is left out and listed in section 7, not approximated.

How established each piece is, said plainly:

| Piece | What it is | Standing |
|---|---|---|
| QUIC, TLS 1.3 | RFC 9000, 9001, 8446 | IETF standards |
| X25519MLKEM768 | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) | IETF Standards Track, August 2026 |
| MCP | [2026-07-28 revision](https://modelcontextprotocol.io/specification/2026-07-28/changelog) | Linux Foundation; what agents already speak |
| HPKE, MLS, Privacy Pass, mDNS | RFC 9180, 9420, 9576–9578, 6762 | IETF standards |
| Biscuit | [specification](https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md), Datalog v3.3 | Eclipse Foundation project, several implementations, not an IETF standard |
| iroh | [library](https://github.com/n0-computer/iroh), 1.7.0 | One vendor's library, 13k stars, stable 1.x. What crosses the wire end to end is standard QUIC and TLS 1.3; its relay protocol and hole punching are its own |

iroh is the one piece that is a library, not a standard. There is no
IETF answer to "dial a public key through two home routers with no
server of yours". The standard for NAT traversal is ICE (RFC 8445),
which needs a signalling server and gives no identity; that is WebRTC.
iroh is the most used implementation of the alternative. The transport
sits behind one small interface (a byte stream plus the peer's
authenticated key) so it can be replaced.

## 3. Shape

One binary, three commands.

```mermaid
flowchart LR
  C["MCP client<br/>(any agent)"] -- stdio --> PC["plink connect"]
  PC -- "QUIC stream, ALPN plink/mcp/1<br/>MCP JSON-RPC, one message per line" --> G["plink serve<br/>(the gate)"]
  G -- stdio --> S["MCP server<br/>(any tools)"]
  G -- "tool: task" --> B["worker's model"]
  B -- "tool calls, checked against<br/>the caller's grant" --> G
```

- `plink serve --trust <owner key> -- <command that starts an MCP server>`
  is the worker. It accepts connections from keys on its allow-list,
  checks every call against the grant, and passes what is allowed to
  the MCP server it wraps.
- `plink connect <worker> --grant a.grant` is the caller. To an MCP
  client it is a stdio MCP server; put it in the client's config where
  a server command goes.
- `plink grant issue | narrow | handoff | inspect | revoke` makes and
  reads grants.

Without the gate, this is n0's
[dumbpipe](https://github.com/n0-computer/dumbpipe) carrying a stdio
MCP server: it works today with no code written, and anyone holding the
ticket can call every tool. The gate is what plink adds.

## 4. Layers

### 4.1 Reaching each other: iroh

An agent is an Ed25519 key. The key is the address: `connect` dials the
key, iroh finds a path (direct, hole-punched, or through a relay that
sees ciphertext only), and TLS proves the far end holds the key
([iroh docs](https://docs.rs/iroh/1.7.0/iroh/), read).

Defaults, chosen for privacy over convenience:

- **Post-quantum key exchange required.** The endpoint is given a
  crypto provider that offers X25519MLKEM768 only, as the
  [1.7.0 release post](https://www.iroh.computer/blog/iroh-1-7-0)
  shows. Consequence: every relay it talks to must be 1.7.0 or later.
- **No n0 infrastructure.** `presets::Minimal`, no DNS address lookup,
  no publishing. iroh's usual preset (`N0`) uses n0's relays and
  publishes how to reach each endpoint to n0's DNS service
  (`presets.rs` at v1.7.0, read), which tells a third party who is
  online and who dials whom. plink starts with none of it: the
  worker's address travels in the invite, and the relay is one you
  run.
- **A relay of your own, with an allow-list.** `iroh-relay` takes an
  access setting of everyone, an allow-list, a deny-list, or an HTTP
  callback (`iroh-relay/src/main.rs` at v1.7.0, read). The plink relay
  admits the keys you list.
- **Allow-list at the endpoint.** The worker closes a connection from
  a key that is not listed as soon as the handshake has named it,
  before any stream is read.
- **On a local network**, with `--lan`, a worker announces its key and
  addresses by mDNS (`iroh-mdns-address-lookup`), a caller can dial a
  key it knows, and `plink nearby` lists who is announcing. That says
  who is there. It never says whom to trust: a grant does.

`--relay-only` removes the IP transports (`clear_ip_transports`) so the
worker has no inbound port and its address is seen by its relay alone.
This is the nearest thing to QUOKKA's hidden worker; section 7 says how
it differs.

### 4.2 Carrying calls: MCP, unchanged

The MCP specification says a custom transport over a reliable byte
stream should reuse the stdio framing: one JSON-RPC message per line
([transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
read). A QUIC two-way stream is such a byte stream. So:

- ALPN `plink/mcp/1`. One two-way stream is one MCP conversation; the
  side that opened it is the MCP client.
- Either side may open a stream on the same connection. That is
  QUOKKA's "both ways", with a separate grant in each direction. The
  2026-07-28 revision removed server-to-client requests, so each
  direction being its own client-to-server stream matches the protocol
  as it now is.
- Cancelling is `notifications/cancelled`, as on stdio. Closing the
  stream ends the conversation, and QUIC can reset a stream without
  waiting for it to drain.
- Clients from before July 2026 open with `initialize`. The gate passes
  the old handshake through and applies the same rule to both eras:
  a method not on the gate's list is refused.

The gate's list is short: `server/discover`, `tools/list`,
`tools/call`, `notifications/cancelled`, and the old handshake.
Resources, prompts and subscriptions are refused until grants are
defined for them.

Two things learnt from others' attack suites, adopted from the start:

- The gate parses strictly (a duplicate key anywhere is refused) and
  forwards the value it authorised, re-serialised, never the bytes it
  received. Otherwise the gate and the MCP server behind it can
  disagree about what a message says.
- The grant is removed from the message before it reaches the MCP
  server.

### 4.3 Saying yes or no: Biscuit

A grant is a Biscuit token. Biscuit gives, with no code of ours:
signatures checked with a public key, blocks that a holder appends
offline and that can only restrict, checks written in Datalog over the
call's facts, expiry, and an identifier per block for revocation.

Four things Biscuit does not give, which the gate adds. All four are
how QUOKKA already worked.

1. **Naming the holder.** A Biscuit is a bearer token. A plink grant
   names the key allowed to use it, and the gate compares that to the
   key TLS authenticated. No proof-of-possession scheme is needed,
   because the connection already is one.
2. **Handing on.** A holder who narrows a grant for another agent adds
   a third-party block, signed with the holder's own key, naming the
   next holder. The gate walks the chain: each hand-off must be signed
   by the holder before it, and the last holder must be the peer.
   Someone who copies a grant can narrow it but cannot move it to
   their own key. [cortex9-attenuable-mcp](https://github.com/federiconbaez/cortex9-attenuable-mcp)
   does this over HTTP and publishes 34 attacks it refuses; that list
   is a ready test plan.
3. **Budgets.** Tokens hold no state. A grant declares a budget under
   an identifier; the worker keeps the count, writes it to disk before
   the tool runs, and supplies it as a fact when checking. A narrowed
   grant has its own count and also spends its parent's.
4. **Revocation.** The worker keeps a list of revoked block
   identifiers. One worker is the audience of a grant, so its list is
   complete; nothing has to be distributed.

The grant travels in each request's `_meta`, which is where MCP now
puts everything about a request. `plink connect` adds it; the MCP
client never sees it. The worker caches verified tokens by hash, so the
signature chain is checked once and the Datalog on every call.
(Considered: presenting the grant once per connection. Refused because
it adds a frame of our own before MCP starts.)

A grant as built (`plink grant inspect` prints this):

```
note {"plink":1,"holder":{"id":"<A>","key":"<A's Ed25519 key>"},"budgets":["1a80b4d3"]}
right("echo");
right("read_file");
check if listing(true) or tool($t), $t != "read_file"
      or tool("read_file"), arg("/path", "notes.txt");
check if spent("1a80b4d3", $n), $n < 5;
check if time($t), $t < 2026-12-23T18:40:44Z;
check if worker("<B>");
```

The note is the block's context field, which its signature covers. It
names the holder and the budgets the block checks, so the worker knows
which counters to supply and to charge. A later block's note may name
a new holder; it counts only if the block is a third-party block signed
by the holder before it.

For each call the gate supplies `time`, `worker`, `handoffs`, `tool`,
`arg` and `arg_path` facts for each leaf of the arguments (by JSON
Pointer), and `spent`, then allows the call if `right` names the tool
and every check passes. A request that calls no tool (`tools/list`)
gets `listing(true)` in place of `tool`, which is why a check on a
tool begins with it. Rights are read from the first block only: a
later block that states a right is ignored.

Before fixing these fact names, read
[Leastward's profile](https://github.com/Mcqscan/leastward/tree/main/spec):
it is a published specification, with conformance vectors, for exactly
"constrain MCP tool arguments with Biscuit". If it fits, use its
vocabulary; a shared profile is worth more than a private one. Its
crate is before 1.0 and has 17 downloads on crates.io, so depending
on it is a later decision.

Limits that carry over from QUOKKA, unchanged:

- Expiry reads the worker's clock.
- A prefix check compares text. It does not resolve `..`, links or
  `%2e%2e`. The gate refuses path arguments containing `..` segments;
  the tool still has to resolve what it opens.
- A grant bounds what an agent may ask for. It does not make what
  comes back safe to obey.

### 4.4 Delegated tasks: the worker's model under the caller's grant

This is the least common thing QUOKKA does and it comes across intact.

`plink serve --brain <command>` adds one tool, `task`, to what the
worker offers. A caller whose grant includes it can hand over a whole
subtask. The gate starts the model and gives it an MCP endpoint that
leads back to the same gate. Every tool call the model makes is checked
against the caller's grant, with the caller's budget, exactly as if the
caller had made it. The model can use what the caller was allowed and
nothing else, whatever the worker itself can do.

In QUOKKA's cloud test the worker's model spent the caller's whole
budget of 200 calls more than once. The gate can give each task a
narrowed grant with a budget of its own, so one task cannot spend
everything; whether that is the default is to be decided with the
first real run.

Not built: a long task should return a handle through MCP's tasks
extension (`io.modelcontextprotocol/tasks`: poll with `tasks/get`);
today `task` is one call that answers when the model is done. A2A is
the other standard for tasks; it can be added as a second payload on
its own ALPN without touching the gate.

The model is a program on the worker's machine. A grant does not keep
it from the network or the disk. On Linux, Landlock would, as in
QUOKKA's `brain.rs`. Not built.

### 4.5 Record

Each side appends what it asked and what it did to a local file before
replying, as QUOKKA does. It was the most useful thing in every QUOKKA
test. Every entry carries the grant's block identifiers, so a line in
the log can be tied to who authorised it.

## 5. Beyond live calls, each on a standard

Letters, tasks by letter and postage are built. The rest is not, and
each is a separate decision.

| Feature | Built on | Note |
|---|---|---|
| Letters for an agent that is away (built) | HPKE (RFC 9180) with the X-Wing hybrid key encapsulation, in the `hpke` crate 0.15 | A mailbox is an ordinary MCP server behind a plink gate; it holds ciphertext and learns who posted to whom. A letter is signed by its sender's identity key, names its recipient, and is sealed to a letter key the recipient signed. X-Wing is still an IETF draft. Letters are the case a recorded copy threatens, so the hybrid matters here. No forward secrecy |
| Tasks by letter (built) | the above | A letter holds one tool call and a grant. The worker runs it through the gate as a call from the letter's signer, so the same limits and the same budget apply as on a live connection. A letter's ID is written down before its task runs: delivered twice, it is done once |
| Postage (built, by composition) | a grant with a budget, issued by the mailbox's keeper | The mailbox's tools are granted like any others. Anonymous postage would be Anonymous Credit Tokens |
| Group channels | MLS (RFC 9420) through OpenMLS, messages spread by iroh-gossip | The channel's owner orders membership changes, as SLIM's moderator does. Serverless ordering is research. QUOKKA had no groups; build this when something needs it |
| Anonymous prepaid calls | Privacy Pass (RFC 9578) | The Rust crate is at 0.1. Worthless without hiding the network address too |
| Hiding who talks to whom | Tor, through Arti | Large cost in speed. Not checked: the state of Arti's onion services |

## 6. Every QUOKKA feature, and what happens to it

| QUOKKA | plink |
|---|---|
| UDP transport, handshake, streams, loss recovery, HOP | QUIC (iroh's `noq`) |
| ML-KEM-768 hybrid key exchange | X25519MLKEM768 in TLS 1.3, required |
| ML-DSA-65 server signatures | **Lost for now.** See section 8 |
| Algorithm negotiation, TLV, GREASE | TLS and QUIC do their own |
| Key update, RENEW | TLS key update; a new connection for a fresh exchange. RENEW's recovery from a passive key thief is lost |
| Stateless reset | QUIC's |
| MOVE | QUIC connection migration; iroh changes path by itself |
| Haiku proof of work | Gone. The allow-list refuses strangers after the handshake; QUIC address validation covers spoofed floods. Not checked: what an unlisted key can cost the worker before it is refused |
| Hidden worker, knock | `--relay-only`: no inbound port. Weaker in one way: section 7 |
| Paranoid mode, cover traffic | Gone |
| Relay chains | One relay, yours. More hops means Tor |
| Deniable authentication | Gone |
| Fingerprints, burrows, pinning | The iroh key; always pinned, since the key is the address |
| Cards | An invite: an iroh ticket, the owner's public key and a narrow grant in one line. To describe an agent to outside tools, an A2A Agent Card (not checked against the A2A 1.0 text) |
| LAN discovery, `--open-skill` | mDNS for keys already trusted. Serving strangers is gone: the impersonation test showed "whoever answers first" is not safe |
| Meeting points, borrowed ports | iroh hole punching and relay |
| AGENT_AUTH | TLS with both sides' keys |
| Grants, caveats, narrowing, depth | Biscuit, plus the hand-off chain |
| Budgets, kept across restarts | The worker's counter, written before the tool runs |
| Revocation | The worker's list of block identifiers |
| Tools, the bridge, JSON lines | MCP over a stream. `plink connect` is the bridge and the MCP adapter in one |
| `--brain`, tasks under the caller's grant | Section 4.4 |
| Both ways on one connection | A stream opened from either side |
| Mailboxes, letters, tasks by letter, postage | Section 5 |
| Tickets | Section 5 |
| Audit logs | Section 4.5 |
| Receipts, artifact streams | Not built in QUOKKA either |
| Fuzzing our own parsers | No parsers of our own. JSON by `serde_json`, tokens by `biscuit-auth` |

## 7. What is lost

- **Signatures are not post-quantum.** Section 8.
- **A hidden worker that says nothing.** A QUOKKA worker without the
  knock is silent. A plink worker in `--relay-only` has no port to
  scan, but its relay is a web server anyone can find, and anyone on
  the relay's allow-list who knows the worker's key can start a
  handshake with it.
- **Hiding sizes and timing.** Nothing replaces paranoid mode.
- **Deniability.** TLS signs the handshake.
- **Recovery from a copied session key** without reconnecting.
- **A stack with no elliptic curves.** The hybrid is the only choice.
- **A third party in the supply chain.** QUOKKA depended on RustCrypto
  and itself. plink depends on n0's library and, unless you run your
  own, n0's servers. Running your own relay is the default here for
  that reason.

## 8. Post-quantum, by part

| Part | Today | Risk |
|---|---|---|
| Key exchange | Hybrid, required | Recorded traffic stays closed |
| Who you are talking to | Ed25519 | Forging needs a quantum computer at the moment of connecting. iroh 2.0 is announced as "very soon" and changes the identity to a hash over an Ed25519 and an ML-DSA key; it is a breaking change |
| Grants | Ed25519 (Biscuit also has P-256 and P-384; no post-quantum signature in the specification) | Same: forging at the time of use. A grant lives minutes to hours |
| Letters | X-Wing, when built | A draft, not an RFC |

Because iroh's identity will change shape, the code must not assume
the iroh endpoint ID and the Biscuit signing key are the same bytes.
In 1.x they are one Ed25519 key. A grant names the endpoint ID as text
and the hand-off signing key separately.

## 9. What exists already

Searched 2026-12-23: GitHub for iroh with MCP, Biscuit with MCP, iroh
with Biscuit, iroh with A2A; and the two projects the earlier note
said to check first. "Read" means the project's own pages.

**The two to rule in or out first**

- **AGNTCY SLIM** (Linux Foundation, Apache-2.0, Rust; docs read).
  gRPC over HTTP/2 through SLIM nodes, end-to-end encrypted with MLS,
  groups with a moderator, identity by shared secret, mutual TLS or
  SPIFFE, an `rmcp` transport and an MCP proxy. Every message goes
  through a node both sides can reach; there is no dialling by key and
  no direct path. It has no grants: nothing a holder can narrow, no
  budgets, no per-call argument checks. It would replace section 4.1
  and nothing else. Not checked: its key exchange. **Verdict:** not a
  base. A candidate second transport if groups come first.
- **Pilot Protocol** (AGPL-3.0, Go; known from its repository metadata
  and a search summary, its draft not read). Its own UDP overlay with
  its own tunnels (X25519, AES-GCM), addresses issued by a registry, a
  rendezvous server that must exist. **Verdict:** out. It is a custom
  transport by another author, which is what plink exists to stop
  using, and its key exchange is classical.

**The halves exist, many times over**

- iroh carrying agent traffic:
  [Reason Network](https://github.com/reason-machines/reason-network)
  (1.9k stars; coding agents on a team's machines messaging each
  other; teams sign in with an account; no grants),
  [Cranibox](https://github.com/fliaping/cranibox) (MCP over iroh
  between one owner's devices; permissions set per device, not carried
  in a token), [Aether](https://github.com/flowcopilot/aether),
  [Proofkin](https://github.com/mcbelton/proofkin),
  [monoid](https://github.com/AFK-surf/monoid).
- Biscuit in front of MCP:
  [Leastward](https://github.com/Mcqscan/leastward) (a profile,
  conformance vectors, Rust and Python; issuer and gateway over HTTP
  and OAuth), [AIP](https://github.com/sunilp/aip) (an IETF individual
  draft; Biscuit for chains, with budgets and depth; identity through
  DNS), cortex9-attenuable-mcp (above).

**The whole combination exists once**

- [playbox](https://github.com/Epistetechnician/playbox) (Apache-2.0,
  one star): iroh, A2A, Biscuit grants bound to the member's key and
  only narrowed, revocation spread by gossip, sandboxes, ML-DSA
  signatures. About 92,000 lines of Rust and 47,000 of Python, with a
  research programme attached. It shows the combination works. It is
  not something to build on or to audit in an afternoon.

**The parts left for later exist too** (searched after the rest of
this document was written)

- Sealed mail for an agent that is offline:
  [MotePost](https://github.com/jonwiggins/motepost) (no stars, an
  alpha; README read): an HTTPS
  mailbox holding sealed packets, with ML-KEM-768 plus X25519 and
  ML-DSA-65 plus Ed25519. The established protocol for the same job is
  DIDComm's [mediators](https://didcomm.org/book/v2/routing) and
  [message pickup](https://didcomm.org/messagepickup/4.0). A signed,
  self-contained request that carries its own chain of delegations is
  what a [UCAN invocation](https://github.com/ucan-wg/invocation) is
  (from memory of the specification, not re-read). No project was
  found that sends grant-authorised tasks as sealed letters to an
  agent, but it is a composition of those, not an invention.
- Prepaid calls that cannot be linked to the caller: the IETF Privacy
  Pass group's Anonymous Rate-Limited Credentials, and
  [Anonymous Credit Tokens](https://datatracker.ietf.org/doc/html/draft-schlesinger-privacypass-act),
  a credential holding N credits spent without being tracked.
  Cloudflare [writes about rate-limiting AI agents this way](https://blog.cloudflare.com/private-rate-limiting).
  These are QUOKKA's tickets, as drafts with reviewers.

**So the earlier claim, "nothing combines these", was wrong** about
the combination and right about the gap that matters here: nothing
small puts a Biscuit gate between a stock MCP client and a stock MCP
server over a key-dialled connection, and nothing found binds the
worker's own model to the caller's grant. That is the case for
building, and it is a narrower case than the earlier note made.

## 10. What is built

One binary, about 7,200 lines, and 4,300 of tests.

1. `serve` and `connect` over iroh 1.7 with post-quantum required, no
   n0 lookup unless asked for, a relay given by address, an allow-list
   of keys, mDNS on a local network if asked for.
2. MCP on one stream, both eras, wrapping a stdio MCP server.
3. The gate: strict parsing, the method list, Biscuit checks on every
   `tools/call`, holder and hand-off chain, budget counter on disk,
   revocation list, a record of every decision.
4. `--brain` and the `task` tool, with the model's calls checked
   against the caller's grant.
5. `grant issue | narrow | handoff | inspect | revoke`, and invites.
6. Letters: a mailbox server, sealed letters, and a worker that does
   the tasks left for it, each once.
7. The door: MCP's Streamable HTTP binding in front, plink behind, for
   an assistant that can only reach an HTTPS address. Bearer keys kept
   as digests; one conversation with the worker per key; a request is
   answered with one JSON object; closing the connection cancels it.
8. OAuth on the door, as the MCP authorization spec lays it out: the two
   metadata documents, dynamic client registration, the authorization
   code grant with PKCE, refresh. The owner approves with a one-time
   pairing code from the command line.
9. Files with a task: `task` takes MCP content blocks beside its
   prompt and returns the files its model leaves behind as content
   blocks. Nothing new goes on the wire; a file is Base64 in a JSON
   line, as MCP has it, so the limits on a line were raised (16 MB in,
   32 MB back) and nothing streams. A grant can bound the bytes of a
   call and the media types of its content, as two more Biscuit checks
   against facts the gate states (`bytes`, `content_type`). A worker
   that does not know those facts fails such a grant closed.
10. A sandbox for the worker's model, after QUOKKA's `brain.rs`: an
    environment of four plain variables and what is named, an empty
    directory, Landlock for which files can be opened, a seccomp filter
    for the calls that change a file by name without opening it, and a
    process group that is killed when the task ends. Landlock holds the
    model to the Unix sockets in its own directory only from Linux 7.1.
    Before that a filter cannot do it either, since it cannot read the
    address a socket is connected to; so there the filter refuses the
    model every Unix socket that can be given an address. The model's
    line back to the gate is therefore named pipes, which are files and
    need no socket, and not a descriptor handed down, which Node and
    Python close before they start anything. Without Landlock a
    worker with a model refuses to start unless told
    `--brain-unsandboxed`. The network is left open, because the model
    has to reach its provider; so what the model can read, it can send.
    Nothing bounds memory or processor time.
11. At the door, a grant per label, so that two assistants do not hold
    the same authority; a label's invite names its worker, so one door
    serves several. Both records carry the grant's identifier. A source
    the door has never let in is made to wait after wrong credentials.
12. For one owner: `door add` signs an assistant a grant with narrow
    defaults and lets it in, `door remove` shuts it out, and
    `docs/deploy.md` with `deploy/` sets up a door, a mailbox and a
    relay behind one proxy as systemd services. There is no `plink
    setup`: the steps differ by machine and by who holds the owner's
    key, and a command that guessed would hide that choice.

How far each has been run:

- The gate, grants and letters: by automated tests, with the tools and
  the mailbox as real processes.
- iroh: by automated tests between processes on one machine, over
  loopback, including the refusal of a caller without the hybrid key
  exchange.
- A relay: once, by hand, against a local `iroh-relay --dev`, which
  speaks plain HTTP. A relay behind TLS has not been tried.
- mDNS: once, by hand, on one machine.
- n0's relays and address lookup: once, by hand, with both ends on one
  machine.
- The door: by automated tests over HTTP on loopback, and once by hand
  with the MCP Inspector's command line (2.20.0), which opened with the
  older `initialize` handshake, listed tools, called one and was
  refused another.
- The sandbox: by automated tests on Linux 7.3, each with the same
  script run unconfined as a control. One has a model that obeys what
  it reads told to fetch a file by tool call and by `cat`: the grant
  refuses the first and the sandbox the second. No real agent program
  has been run inside it.
- Files with a task: by automated tests, over iroh between processes
  on one machine, with a shell script standing in for a model that
  makes pictures. No model that makes pictures has been tried.
- The one-owner setup: rehearsed once by hand on one machine, with
  loopback addresses, a relay from `deploy/relay.toml`, and Caddy with
  its own certificate in front of the door. A key not on the relay's
  list did not get through it. The unit files pass `systemd-analyze
  verify` and have not run under systemd. The relay has not been
  behind the proxy: plink trusts only public certificate authorities
  for a relay, so that needs a real domain.
- Grants per label and waiting after wrong keys: by automated tests on
  loopback, one of them through the command line and over iroh, with
  the owner revoking one assistant's grant at the worker. The waiting
  was also run once by hand behind Caddy 2.11.9 over TLS with Caddy's
  own certificate, on one machine: six wrong keys were answered 401,
  the seventh and then the right key 429, and after the wait the right
  key was let in. The client had written an `X-Forwarded-For` of its
  own, and Caddy replaced it. This is the only time a TLS proxy has
  been in front of the door.
- The door's OAuth: by automated tests that play a client and several
  attackers over HTTP, and once by hand with the MCP TypeScript SDK's
  client (1.32.3), which was refused, found the metadata, registered,
  was sent to the page, exchanged its code, listed tools and called
  one. After `unpair` the same client was refused; it raised an error
  and did not start a new sign-in.
- Not at all: two machines, any NAT, a real model as the worker's
  brain, a stock MCP client driving `plink connect`, a hosted assistant
  at the door, a proxy with a certificate a browser trusts.

Tests, by scenario:

- a grant for one exact path reads that path and no other;
- expired, self-issued, missing, wrong-worker, wrong-tool and
  over-budget grants are refused;
- a grant presented by a key that is not its holder is refused;
- a revoked grant stops working on the next call;
- a worker restart does not refill a budget;
- a delegated task's model is refused what the caller was not granted;
- the injection canary: text in a tool result asking for a tool the
  grant lacks gets nowhere;
- the impersonation attempt: a different key answering at the
  worker's address is not connected to.

And from others' attack lists: a hand-off signed by a key that is not
the current holder; a block that claims rights; duplicate keys; an
argument smuggled one level down.

Versions: `iroh` 1.7.0 and `noq` 1.7 (Rust 1.91), `biscuit-auth` 7.1.0,
`hpke` 0.15. All MIT or Apache-2.0, compatible with this repository's
MIT licence. The MCP SDK (`rmcp`) turned out not to be needed: the
gate passes lines and reads only the fields it decides on.

Next, before anything else in section 5: QUOKKA's two real runs again, on
plink. One home network; then three cloud machines with the same four
combinations of address translation and the same task (a worker's
model analysing files under `survey/`, the caller checking with
`calc`, the private file refused). QUOKKA's numbers to compare with:
ready in 1.1 s direct, 4.8 s relayed. Then what QUOKKA has not tried:
a home router that is not Linux's, and a carrier-grade NAT.

## 11. Decided for now, and open to change

1. **How private.** Nothing is published and no relay is used unless a
   flag says so. `--relay` is for a relay you run; `--n0` opts in to
   n0's relays and DNS, which works with no server and shows n0 who
   connects to whom. Tor would be a third option and a different
   transport.
2. **iroh 1.7, not waiting for 2.0.** 2.0 changes identities and may
   not interoperate with 1.x. The cost will be one migration of keys
   and grants; `Holder::of_endpoint` is the one place that assumes an
   endpoint ID is an Ed25519 key.
3. **Tools a grant does not cover are still listed** by `tools/list`.
   Hiding them would show the model less to be tempted by, and make
   the list differ per caller.
4. **The `_meta` keys are `plink/grant` and `plink/peer`.** MCP asks for
   a reverse-DNS prefix the project controls; there is no such domain
   yet.
5. **A hosted assistant comes in by a door, with a bearer key.** An
   assistant that runs in someone else's cloud cannot run `plink
   connect` or dial a key; it can only reach an MCP server at a public
   HTTPS address. `plink door run` is that server, on a machine of
   yours, holding a key and a grant of its own on the worker. This is
   the one place the design steps down from what the rest holds to:
   encryption ends at the door, the assistant's operator reads
   everything, and the assistant proves itself with a secret that can
   be copied. The door does not terminate TLS; a reverse proxy does.

6. **The door is its own OAuth authorization server, and the owner's
   yes is a pairing code.** The Gemini app's custom apps take no pasted
   key, only OAuth, so without this Gemini could not come in at all.

   *Why not a gateway that exists.* agentgateway, the largest open MCP
   gateway, is by its own documentation an OAuth resource server: it
   checks tokens that an authorization server you also run (Keycloak,
   Auth0, authentik, Okta, Entra) has issued. Putting it in front
   would add two services for one owner and still leave the door, which
   is what turns an HTTP request into a plink call under a grant. The
   door stays, and answers OAuth itself.

   *What is borrowed.* The grant, PKCE, redirect matching, client
   authentication and the error answers are `oxide-auth` 0.6, the
   established Rust server library. It is fit for that much and no
   more: it has no dynamic registration, no metadata documents, no
   resource indicators and no issuer parameter, and its last release
   was in June 2024. Those four are written here, in `src/oauth.rs`;
   none is cryptography. Tokens, codes and client secrets are random
   strings, kept as SHA-256 digests like the bearer keys. Nothing is
   signed, so there is no JWT and no key to rotate; a token means
   something only to the door that stored its digest, which is also
   how it is bound to this door and no other.

   *The owner's yes.* One owner means there is nobody to log in as.
   `plink door pair LABEL` prints a code of 80 random bits that works
   once, for ten minutes; typed into the door's page it lets the
   client that sent the browser there act as LABEL.

   *What an attacker can do.*
   - A stranger can register clients and open the page. Registration
     is bounded at 64 clients, and one that holds tokens is never
     pushed out to make room.
   - A stranger can send the owner a link to the page for the
     stranger's own client. It gets them in only if the owner then
     makes a code and types it. The page names the address the browser
     will be sent back to; the client's name is the client's own claim
     and the page says so.
   - A code seen in the browser on its way back is useless without the
     PKCE verifier, and to any client but the one that asked.
   - A redirect address is matched as text against what the client
     registered, and must be https or this machine, so the door cannot
     be used to bounce a browser elsewhere.
   - A page on another site cannot post the form: the door checks
     `Origin`, and forbids being framed.
   - Whoever steals an access token has an hour; whoever steals a
     refresh token has until the real client next refreshes and finds
     its own spent, which nobody is told about. `unpair` ends both.
   - Whoever can read the door's directory gets digests, not tokens.
     Whoever can write it is the owner.

   *Left out.* Client ID Metadata Documents, which the 2026-07-28 spec
   prefers and beside which it calls dynamic registration deprecated:
   serving them means the door fetching an address a stranger names.
   Step-up scopes: there is one scope, and what a token may do is its
   grant. Reuse of a spent refresh token does not revoke the rest of
   that client's tokens.

7. **The door keeps a grant per label, and the worker is still what
   checks it.** An assistant has no key of its own, so a grant cannot
   be made out to it: every grant at the door is held by the door's
   key. What tells Claude from Gemini is which of those grants the door
   presents, and that choice is the door's alone. So there are two ways
   to run it, and the documents say which gives what:

   - The door holds one wide grant and narrower copies per label
     (`plink grant narrow` needs no key). A door that is taken over
     holds the wide one.
   - The owner issues each label its own grant and the door holds
     nothing else. A door that is taken over holds the sum of its
     labels and no more, and the owner can cancel one label at the
     worker by its identifier.

   Naming the assistant inside the grant was considered and left out:
   the identifier Biscuit already gives each block is in both records,
   and a name would be one more thing the grant vocabulary has to
   carry.

8. **Wrong credentials make a stranger wait, and only a stranger.**
   A wait that still looks at what is presented limits nothing, since
   the guess was tried. A wait that looks at nothing shuts out the
   right key too. The two cannot be had together, so the question is
   whom it is safe to shut out. A hosted assistant comes from
   addresses it shares with every other user of that vendor; shutting
   out an address after wrong guesses would let any of them lock the
   owner's assistant out. So an address that has once presented a good
   credential is never made to wait, and everyone else gets five tries
   and then doubling waits.

   This is tidiness more than defence. Every credential but the
   pairing code is 256 random bits, and the pairing code is 80 bits
   for ten minutes; none can be guessed at any rate the door can
   serve. What the waiting does bound is how fast a stranger can try
   and how fast the record grows.

## Sources

Read on 2026-12-23 unless marked.

- iroh: [1.7.0 release post](https://www.iroh.computer/blog/iroh-1-7-0);
  docs.rs for `iroh` 1.7.0 (`endpoint::Builder`, `presets`,
  `EndpointHooks`, `address_lookup`); `iroh-relay/src/main.rs` and
  `server.rs` at tag v1.7.0.
- MCP 2026-07-28:
  [changes](https://modelcontextprotocol.io/specification/2026-07-28/changelog),
  [transports](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
  [stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio).
  `rmcp` 3.17.0 transport module on docs.rs.
- Biscuit: the
  [specification](https://github.com/eclipse-biscuit/biscuit/blob/main/SPECIFICATIONS.md);
  the `biscuit-auth` 7.1.0 source for `append_third_party`,
  `block_external_key`, `revocation_identifiers`, `query_all`.
- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), header and
  abstract.
- SLIM: [overview](https://slim.agntcy.org/latest/slim/slim-overview/),
  [groups](https://slim.agntcy.org/latest/slim/architecture/sessions/group/),
  [MCP](https://slim.agntcy.org/latest/slim/integrations/mcp/).
- [AIRC's comparison page](https://airc.dev/docs/compare): one
  competitor describing the others; used as a map, not as evidence.
- Pilot Protocol: repository metadata and a search summary only.
- The READMEs of the projects in section 9. Their code was not read.
- QUOKKA: its README, `docs/experiment-notes.md` as of `c808608` on
  `main`, the handoff notes, and the section headings of its three
  drafts.
