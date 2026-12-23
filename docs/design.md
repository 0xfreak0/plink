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
- **Allow-list at the endpoint.** `EndpointHooks::after_handshake`
  rejects any peer whose key is not listed, before a stream is opened.
- **On a local network**, `iroh-mdns-address-lookup` finds the address
  of a key you already trust. It never tells you whom to trust.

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

A sketch of a grant, read against the Biscuit grammar but not yet run:

```
// signed by the owner; the worker trusts the owner's public key
grant("7f3c");
holder("ed25519/<A>");
check if worker("ed25519/<B>");
check if time($t), $t < 2026-12-23T19:00:00Z;
right("calc");
right("read_file");
check if tool($t), $t != "read_file"
      or tool("read_file"), arg("/path", $p), $p.starts_with("/srv/shared/");
check if spent("7f3c", $n), $n < 20;
```

For each call the gate supplies `time`, `worker`, `tool`, one `arg`
fact per leaf of the arguments (by JSON Pointer), and `spent`, then
allows the call if `right` names the tool and every check passes.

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

A long task returns a handle through MCP's tasks extension
(`io.modelcontextprotocol/tasks`: poll with `tasks/get`). A2A is the
other standard for tasks; it can be added as a second payload on its
own ALPN without touching the gate.

The model is a program on the worker's machine. A grant does not keep
it from the network or the disk; on Linux, Landlock does, as in
QUOKKA's `brain.rs`. Not available on macOS.

### 4.5 Record

Each side appends what it asked and what it did to a local file before
replying, as QUOKKA does. It was the most useful thing in every QUOKKA
test. Every entry carries the grant's block identifiers, so a line in
the log can be tied to who authorised it.

## 5. Later, each on a standard

Not in the first prototype. Each is a separate decision.

| Feature | Built on | Note |
|---|---|---|
| Letters for an agent that is away | HPKE (RFC 9180) with the X-Wing hybrid key encapsulation, in the `hpke` crate 0.15 | A mailbox is an ordinary plink worker offering `post` and `collect` tools under a grant; it stores ciphertext. X-Wing is still an IETF draft. Letters are the case a recorded copy threatens, so the hybrid matters here |
| Tasks by letter | the above | A letter holds an MCP request and a grant |
| Postage | a grant with a budget, issued by the mailbox's keeper | Anonymous postage would be Privacy Pass |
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

## 10. First prototype

One binary. Estimated 1,500 to 2,500 lines, most of it the gate and
its tests.

1. `serve` and `connect` over iroh 1.7 with post-quantum required, no
   n0 lookup, a relay given by address, an allow-list of keys.
2. MCP on one stream, both eras, wrapping a stdio MCP server.
3. The gate: strict parsing, the method list, Biscuit checks on every
   `tools/call`, holder and hand-off chain, budget counter on disk,
   revocation list.
4. `--brain` and the `task` tool, with the model's calls checked
   against the caller's grant.
5. `grant issue | narrow | handoff | inspect | revoke`.

Tests, ported from QUOKKA by scenario (each must fail without the
check it tests):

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

Pinned versions: `iroh` 1.7.0 and `noq` 1.7 (Rust 1.91), `rmcp` 3.17.0,
`biscuit-auth` 7.1.0. All MIT or Apache-2.0, compatible with this
repository's MIT licence.

Then, before anything in section 5: QUOKKA's two real runs again, on
plink. One home network; then three cloud machines with the same four
combinations of address translation and the same task (a worker's
model analysing files under `survey/`, the caller checking with
`calc`, the private file refused). QUOKKA's numbers to compare with:
ready in 1.1 s direct, 4.8 s relayed. Then what QUOKKA has not tried:
a home router that is not Linux's, and a carrier-grade NAT.

## 11. To decide

1. **How private.** This design defaults to your own relay and nothing
   published. The cheaper start is n0's relays and DNS, which works
   with no server and shows n0 who connects to whom. Tor is the third
   option and changes the transport.
2. **iroh 1.7 now or 2.0 later.** 2.0 changes identities and may not
   interoperate with 1.x. Starting on 1.7 costs one migration of keys
   and grants. Waiting costs an unknown number of weeks.
3. **Whether to hide tools a grant does not cover** from `tools/list`.
   It shows the model less to be tempted by; it makes the list differ
   per caller.
4. **The name of the `_meta` key** for the grant. MCP wants a prefix
   the project controls.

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
