# Contributing

## Build and test

Rust 1.91 or later. Linux is the tested platform.

```sh
cargo build
cargo test
```

Before opening a pull request, run what CI runs:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
scripts/demo.sh
shellcheck install.sh scripts/*.sh
cargo deny check        # needs cargo-deny
```

`scripts/demo.sh` runs a worker and a caller on one machine and makes one
allowed and one refused call. It needs no network.

## Layout

| Path | Contents |
|---|---|
| `src/gate.rs` | The gate: checks each MCP call against a grant |
| `src/grant.rs` | Issuing, narrowing, handing off and checking grants |
| `src/net.rs` | iroh endpoints, tickets, allow-list |
| `src/door.rs`, `src/oauth.rs` | The HTTP door and its OAuth server |
| `src/letter.rs`, `src/mailbox.rs`, `src/post.rs` | Sealed letters and the mailbox |
| `src/brain.rs` | Running and confining a worker's model |
| `src/main.rs` | The command line |
| `tests/` | Integration tests: gate, letters, door, network |
| `docs/design.md` | Design, prior art, and what was given up |

## Pull requests

- One change per pull request.
- A change in behaviour needs a test that fails without it. For anything
  that refuses a call, add the test to `tests/gate.rs` or `tests/door.rs`
  from the attacker's side.
- When a command, flag or limit changes, update the page under `docs/`
  that covers it (`guide.md`, `door.md`, `deploy.md`, `limits.md`) and add
  a line to `CHANGELOG.md`. The README is the short version; keep it
  short.
- Documentation prose: state facts, commands and limits. No marketing
  language.

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Contributions are licensed under the [MIT License](LICENSE).
