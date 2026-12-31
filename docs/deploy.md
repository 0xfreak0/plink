# Running plink for yourself

One owner, a few assistants of your own (Claude, Gemini, Muse), and one or
more machines that do the work. This page sets up the parts that have to
stay on: a door, optionally a mailbox and a relay, behind one reverse
proxy, as systemd services. The files it refers to are in
[`deploy/`](../deploy).

What has been verified is at the [end](#verified).

## Layouts

| Layout | Machines | Needs a relay |
|---|---|---|
| One box | The door and the worker on the same always-on machine, at home or rented | No |
| Door and worker apart | The door on a machine with a public address; the worker on your own computer, behind a router | Yes: your own, or n0's with `--n0` |

In both, the proxy needs a public address, ports 80 and 443, and a domain
name pointing at it. Caddy gets the certificate.

## 1. Install

On each machine that runs a service:

```sh
cargo build --release
sudo install target/release/plink /usr/local/bin/plink
sudo useradd --system --home /var/lib/plink --shell /usr/sbin/nologin plink
sudo install -d -o plink -g plink -m 700 /var/lib/plink
sudo install -d /etc/plink
sudo cp deploy/plink-*.service /etc/systemd/system/
```

Run every `plink` command that touches `/var/lib/plink` as the `plink`
user: `sudo -u plink plink ...`.

## 2. Keys

On your own computer, make the owner's key. It signs every grant. Keep it
off the server if you can; see [step 6](#6-let-an-assistant-in).

```sh
plink grant keygen --out owner.key        # prints the owner's public key
```

On the machines that will run them, make each service's key and note its
ID:

```sh
sudo -u plink plink id --dir /var/lib/plink/worker
sudo -u plink plink id --dir /var/lib/plink/door
```

## 3. The worker

`/etc/plink/worker.env`:

```sh
PLINK_OWNER=<owner's public key>
PLINK_DOOR=<door ID>
PLINK_BIND=127.0.0.1:47474
PLINK_REACH=
PLINK_SERVER=/usr/local/bin/plink toolbox --files /var/lib/plink/files
```

- `PLINK_SERVER` is the MCP server whose tools the worker offers. The
  sample toolbox is a placeholder: put your own here.
- `PLINK_BIND` on loopback suits the one-box layout. With the door on
  another machine, use `0.0.0.0:47474` and set `PLINK_REACH` as in
  [step 5](#5-a-relay-if-door-and-worker-are-apart).
- For a worker with a model of its own, add `--brain` and its flags to
  `ExecStart` in the unit. See
  [guide.md](guide.md#a-worker-with-its-own-model).

```sh
sudo systemctl enable --now plink-worker
journalctl -u plink-worker -n 5           # the ready line holds the ticket
```

With a fixed `PLINK_BIND`, the ticket stays the same across restarts.

## 4. The door and the proxy

`/etc/plink/door.env`:

```sh
PLINK_PUBLIC_URL=https://door.example.com
PLINK_REACH=
```

`/etc/caddy/Caddyfile`: copy [`deploy/Caddyfile`](../deploy/Caddyfile),
put your domain in place of `door.example.com`, and delete the relay
block unless you run one.

```sh
sudo systemctl enable --now plink-door
sudo systemctl reload caddy
curl https://door.example.com/.well-known/oauth-protected-resource
```

The door holds no grant of its own in this setup. Each assistant brings
one, with the worker it is for, so an assistant that was never added is
refused.

## 5. A relay, if door and worker are apart

Skip this for the one-box layout.

A worker behind a router cannot be dialled. Both sides then need a relay
to meet through. Two choices:

| Choice | Setting on door and worker | Who learns which of your keys connect |
|---|---|---|
| n0's public relays | `PLINK_REACH=--n0` | n0 |
| Your own | `PLINK_REACH=--relay https://relay.example.com` | Only you |

For your own, on the machine with the proxy:

```sh
cargo install iroh-relay@1.7.0 --features server --locked
sudo install ~/.cargo/bin/iroh-relay /usr/local/bin/iroh-relay
sudo cp deploy/relay.toml /etc/plink/relay.toml     # then list your IDs in it
sudo cp deploy/iroh-relay.service /etc/systemd/system/
sudo systemctl enable --now iroh-relay
```

`relay.toml` lists the IDs allowed to use the relay. Put in the door's,
every worker's and every caller's. Anyone else is not served. Keep the
relay block in the Caddyfile, with your relay's domain.

The relay carries traffic it cannot read. The two ends try to connect
directly once they have met; add `--relay-only` to `PLINK_REACH` to stop
them trying.

## 6. Let an assistant in

One command signs a grant for one assistant on one worker, stores it at
the door under a label and prints the secret to give the assistant:

```sh
plink door add claude <worker ticket or ID> --dir /var/lib/plink/door \
    --owner-key owner.key --tool task
```

| Flag | Default | Meaning |
|---|---|---|
| `--tool NAME` | none; at least one is required | A tool the assistant may call. Repeatable |
| `--ttl SECONDS` | 30 days | When the grant ends |
| `--calls N` | 1000 | Tool calls allowed in total |
| `--max-bytes N` | 4 MB | Largest arguments for one call, attachments included |
| `--max-handoffs N` | 0 | The door cannot hand the grant on |
| `--oauth` | off | Print a pairing code in place of a bearer key |
| `--out FILE` | off | Write the key or code to a new file with mode 0600 and print nothing |

Other limits are those of `plink grant issue`: `--arg`, `--arg-prefix`,
`--only-args`, `--content`.

`door add` reads the owner's key and writes the door's directory, so both
must be on one machine. Two ways to arrange that:

- **Owner's key on the server.** Simplest. Whoever takes over the server
  can then sign any grant for any worker that trusts that owner.
- **Owner's key on your own computer.** Sign there and send only the
  grant:

  ```sh
  GRANT=$(plink grant issue --key owner.key --to <door ID> --worker <worker ID> \
      --tool task --ttl 2592000 --calls 1000 --max-bytes 4194304 --max-handoffs 0)
  echo "plink:<worker ticket or ID>#$GRANT" | ssh server \
      "sudo -u plink sh -c 'cat | plink door key new claude --dir /var/lib/plink/door --grant /dev/stdin'"
  ```

  The `cat` is needed: the `plink` user cannot open a pipe that belongs
  to the account `ssh` logged in as. `plink door grant claude /dev/stdin`
  in the same form replaces a label's grant and keeps its key.

  For an assistant that uses OAuth, `door pair gemini` in place of
  `door key new claude`. Whoever takes over the server then holds the
  grants already stored there and no more.

### Claude

1. `plink door add claude <worker> ... --tool ...` prints a key starting
   `plink_`.
2. At <https://claude.ai/customize/connectors>, select **Add**, then
   **Add custom connector**, and enter `https://door.example.com/mcp`.
3. Claude detects the door's OAuth and selects it. Change the sign-in
   to **API key**, paste the key alone, and under **Send as** choose
   **Authorization: Bearer**. Where the dialog has no **API key**, choose
   **No sign-in** and add a request header `authorization` with the
   value `Bearer plink_...`.
4. The connector is then available in the web and phone apps.

Claude's servers make the requests. A connector's sign-in settings
cannot be edited; to change the key, remove the connector and add it
again.

### Gemini

Verified up to the approval page: Google's servers read the door's
metadata and registered a client, and the page opened in a browser. A
completed sign-in and a tool call are not verified. Google documents
custom apps for personal accounts in the US, aged 18 or over.

1. `plink door add gemini <worker> ... --tool ... --oauth` prints a
   pairing code. It works once, for ten minutes; `plink door pair gemini`
   prints a new one.
2. In the Gemini app, add a custom app with the address
   `https://door.example.com/mcp` and no key. It registers itself and
   opens the door's page in your browser.
3. Check the address the page says you will be sent back to. It should be
   Google's.
4. Type the pairing code.

### Muse

Not verified. Meta's help page says a custom connector is made
by asking Muse in chat, and takes either an OAuth page or a key.

1. `plink door add muse <worker> ... --tool ...` prints a key.
2. Ask Muse to add a connector at `https://door.example.com/mcp`, with
   the key sent as a Bearer token in the `Authorization` header.
3. If it insists on OAuth, remove the label and add it again with
   `--oauth`. Which kind of registration Muse uses is not documented, so
   this may not work.

## 7. Shut an assistant out

```sh
plink door remove claude --dir /var/lib/plink/door
```

Its key, anything it got by pairing and its grant are gone, and its next
request is refused. The command prints the grant's identifier. If you no
longer trust the door itself, cancel the grant where it is checked:

```sh
plink grant revoke <identifier> --dir /var/lib/plink/worker
```

`plink door list` shows every label, how it gets in, its grant's
identifier and its worker.

## 8. A mailbox, for work left for a machine that is off

Optional. Agents leave sealed letters in it and collect them later. It
must be reachable by every agent that uses it, so give it a public UDP
port or the relay.

`/etc/plink/mailbox.env`:

```sh
PLINK_KEEPER=<public key from: plink grant keygen --out keeper.key>
PLINK_BIND=0.0.0.0:47475
PLINK_REACH=
```

```sh
sudo systemctl enable --now plink-mailbox
```

Each agent then needs a grant on the mailbox, signed with the keeper's
key. See [guide.md](guide.md#mailbox-tasks-for-an-offline-agent). Hosted
assistants cannot use the mailbox:
they reach only the door.

## What to watch

| File | Holds |
|---|---|
| `/var/lib/plink/door/asked.jsonl` | Every call the door passed on, by label, and every refusal |
| `/var/lib/plink/worker/audit.jsonl` | Every call the worker decided, with the grant's identifier |
| `journalctl -u plink-door -u plink-worker` | Starts, stops and errors |

Nothing rotates these files.

## Verified

With plink at `72059f1`, iroh-relay 1.7.0 and Caddy 2.11.9 on Ubuntu
24.04 (Linux 6.8):

- Steps 1 to 7 on a server with a public address: the door and the
  relay behind Caddy with Let's Encrypt certificates, under the unit
  files in `deploy/`.
- A worker on a second server under `plink-worker.service`, and a worker
  behind a home router, both reached only through the relay.
- The owner's key kept off the server, with grants sent by the second
  form of step 6.
- Claude's custom connector with a bearer key, from the web and phone
  apps.
- Revoking a grant at the worker, and replacing it under the same label
  with `plink door grant`.

Not verified:

- A sign-in by OAuth completed by Gemini, Muse or any other assistant.
- Muse by any method.
- The mailbox's unit.
- A model as a worker's brain.
- Any proxy other than Caddy.
