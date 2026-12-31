# Limits

## Verified

- Automated tests cover the gate, grants, letters, the door, OAuth and
  the sandbox, with real iroh connections over loopback.
- One deployment following [`docs/deploy.md`](deploy.md): door,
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

## Not verified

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

## Door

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

## Letters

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

## Grants and gate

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

## Sizes and platform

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
- Linux is the tested platform. The model's sandbox exists on Linux only.
  Windows is not supported.
- macOS: plink builds in CI (`macos-latest`). One unit test fails there:
  the sample toolbox refuses `notes.txt` in its served directory with "no
  such file in the served directory". The integration tests stop at that
  failure and have not run on macOS. The CI job does not block merges.
- `chrono`, a dependency of the OAuth library, is unmaintained
  (RUSTSEC-2026-0543). No vulnerability is known in it.
