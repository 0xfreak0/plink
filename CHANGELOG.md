# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a
minor version may change commands, flags and stored formats.

## [Unreleased]

### Fixed

- `plink connect`, turned away by a worker whose allow-list does not name
  it, always prints its own ID and the `plink allow <ID>` command to run
  on the worker. When the worker closed the connection early, it printed
  only the error.

## [0.1.2] - 2026-12-31

### Added

- `--out FILE` on `door key new`, `door pair` and `door add` writes the
  new key or pairing code to a file with mode 0600 and prints nothing.

### Changed

- The README is shortened. Its reference sections moved to
  `docs/guide.md`, `docs/door.md` and `docs/limits.md`.

### Fixed

- `plink toolbox` refused every file on a system without `/proc`, macOS
  among them.

## [0.1.1] - 2026-12-31

No change to the program since 0.1.0.

### Fixed

- The release workflow skips build attestation while the repository is
  private. The 0.1.0 release was published by hand from the binaries the
  workflow built, and has no attestation.

## [0.1.0] - 2026-12-31

The first release: the gate, grants, the mailbox, the HTTP door with
bearer keys and OAuth, task delegation with files, and the model's
sandbox. "Changed" and "Fixed" are relative to the prototype before it.

### Added

- `plink share`: serve, admit one agent, sign its grant and print an
  invite, in one command.
- `plink connect --print-config [NAME]`: print an entry for an MCP
  client's configuration, with absolute paths.
- `plink allow <ID>`: let an agent connect to a worker, including one that
  is running.
- `plink grant pubkey`: print an owner key's public key again.
- A grant per assistant at the door: `door key new --grant`,
  `door pair --grant`, `door grant`, `door list`, and `door add` and
  `door remove`, which let an assistant in or shut it out in one command.
  One door can serve several workers.
- The door makes a source wait after repeated wrong keys, tokens, pairing
  codes or client secrets.
- `docs/deploy.md` and `deploy/`: a setup that stays on, with systemd
  units and a Caddyfile.
- Times take units: `--ttl 10m`, `--brain-timeout 2h`, `--ttl 7d`.
- `install.sh`, `scripts/demo.sh`, release binaries for Linux x86_64 and
  aarch64, and CI.
- A worker listens on the port it used last, so tickets and invites
  survive a restart.
- A worker stops cleanly on SIGTERM as well as Ctrl-C: sessions, models
  and task directories are cleaned up first.
- Limits: 256 conversations per worker and 16 per caller; ten minutes for
  the server behind the gate to answer; idle conversations are closed;
  mailbox quotas per sender and in total; OAuth client registration is
  rate-limited.

### Changed

- State is kept in `~/.local/state/plink` (or `$XDG_STATE_HOME/plink`) by
  default, in place of `.plink` in the working directory. `--dir` and
  `PLINK_DIR` work as before.
- `plink serve` no longer requires `--trust` when the worker's directory
  holds an `owner.key` made by `plink share`.
- `grant revoke`, `allow`, `door pair`, `door unpair` and `door key
  remove` refuse a directory that holds no agent, in place of creating it.
- `grant revoke` accepts only a whole block identifier, in any letter case.
- The server behind the gate starts when a conversation's first request is
  allowed, not when the conversation opens.
- A worker leaves letters that are not tasks in its mailbox.
- A letter card carries a signed date. Cards published by an earlier build
  are refused and must be published again.
- A budget declared by a later block of a grant is counted under that
  block.
- Records, ledgers and state directories are created readable by their
  owner only.
- The model's standard error goes to the worker's log, bounded, in place
  of the worker's terminal.
- On Linux, `PLINK_MCP_SOCKET` names a directory of named pipes in place
  of a socket. `plink attach "$PLINK_MCP_SOCKET"` works as before. A task
  has at most 16 conversations open at once.
- A confined model can no longer write to the parent of its working
  directory.

### Fixed

Found by a pre-release review. The first three let a caller or a model
read or do what its grant did not allow.

- A model could replace its `out/` directory with a symlink and have the
  worker return files from any directory the worker could read.
- A model inherited the worker's terminal.
- On a kernel older than Linux 7.1, a confined model could connect to any
  Unix socket the user's file permissions allowed, such as the session
  bus, an ssh-agent or Docker's socket, and before Linux 6.12 to abstract
  sockets as well. It is now refused every Unix socket it could give an
  address to.
- A grant holder could charge, more than once per call, a budget declared
  by another holder's block.
- A tool argument named `content` that was not a list of MCP content
  blocks was refused under every grant.
- A peer with no grant could fill the worker's disk through the record,
  hold a server process per stream, and send `notifications/initialized`
  to the server behind the gate.
- A model's child process could leave the process group and outlive the
  task.
- A file in `out/` was read whole before its size was checked.
- The door's approval form was refused in a browser, because the page's
  referrer policy made the browser send `Origin: null`.
- OAuth: a `client_secret_basic` client that also sent `client_id` was
  refused; a replayed refresh token left its successors valid; a code
  issued before `unpair` could still be exchanged; registrations could
  evict a client that was signing in; the issuer was not normalised.
- The door forwarded a client's `notifications/cancelled` with the wrong
  request number.
- Mailbox: a leftover temporary file made every `collect` fail; a worker
  discarded a batch of task letters before running them; cards and posts
  to invented recipients were unbounded.
- Calls with no deadline: a server that never answered, a mailbox that
  never answered, and a pipelined burst of large requests could each hang
  a conversation for good.
- A model answer over the limit was cut short or hung until the timeout.
- Key files are created whole or not at all.

[Unreleased]: https://github.com/0xfreak0/plink/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/0xfreak0/plink/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/0xfreak0/plink/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/0xfreak0/plink/releases/tag/v0.1.0
