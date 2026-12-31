# The door: hosted assistants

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

`door key new`, `door pair` and `door add` print the key or code on
standard output, where a terminal's scrollback, a recording or a CI log
keeps it. With `--out FILE` they write it to a new file with mode 0600
and print nothing. A file that already exists is refused.

The door speaks plain HTTP and binds to loopback only. Put a
TLS-terminating reverse proxy in front of it, for example
`caddy reverse-proxy --from door.example.com --to 127.0.0.1:8787`. Give
the assistant the address `https://door.example.com/mcp` and the bearer
key. `plink door key remove muse --dir door` blocks that key from the next
request.

## A grant per assistant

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
steps for each assistant: [`docs/deploy.md`](deploy.md).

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

## Records

| File | An entry holds |
|---|---|
| `<door dir>/asked.jsonl` | Per tool call: `key` (the label), `by` (`key` or `oauth`), `client` (the OAuth client, when `by` is `oauth`), `grant` (identifier), the tool and its arguments. Per refusal: `refused`, with `from` and `failures` when the proxy named the source |
| `<worker dir>/audit.jsonl` | Per call: `peer` (the door's ID), `grant` (identifiers), the tool, its arguments and the decision |

The worker sees the door's key, not the assistant. The `grant` identifier
is the same in both files, so a label with its own grant can be followed
from one to the other. Labels that share the door's grant cannot be told
apart in the worker's record.

## Wrong keys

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

## OAuth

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
