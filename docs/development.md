# Development

```sh
nix develop            # cargo, clippy, rustfmt, cargo-deny, nixfmt, statix
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo deny check
nix flake check
```

## Layout

| Path | |
| --- | --- |
| `src/main.rs` | The CLI (clap) |
| `src/config.rs` | The configuration file |
| `src/event.rs` | Events, severities, ids |
| `src/store.rs` | The SQLite state database: schema migrations, events, acks, maintenance windows, source state and status |
| `src/watch.rs` | The poll loop |
| `src/rules.rs` | Ignore rules, severity overrides, maintenance windows |
| `src/notify.rs` | ntfy, webhooks, commands |
| `src/sources/openstack/` | Keystone, Nova, Cinder |
| `src/sources/oci/` | OCI config, request signing, Compute, Audit |
| `src/sources/wasabi/` | Wasabi credentials, SigV4 signing, S3 and IAM, XML |
| `src/sources/guest.rs` | Checks inside the VM |
| `src/tui.rs` | The TUI (ratatui) |
| `nix/` | Package, NixOS module, module check |
| `examples/config.toml` | The example configuration (`maoline config example`) |

## Sources

A source implements `Source::poll(state) -> Poll`: it gets the state it
returned last time (`null` the first time) and returns new events, its new
state, a summary and its resources. The comparison is a pure `diff` (or
`evaluate`) function per source, so the tests cover the detection logic
without a cloud. The first poll returns no events.

Event ids are hashes of the source, kind and a key that identifies the
observation (a request id, an audit event id, a boot id), so polling the
same thing twice never logs it twice.

## Tests

The schema lives in `MIGRATIONS` in `src/store.rs`: append a migration, never
edit a released one. Every store call opens a short connection with a busy
timeout, so keep transactions small. SQLite is bundled (`rusqlite` with the
`bundled` feature), which needs a C compiler at build time.

`cargo test` runs without network access or cloud credentials. Testing
against a real cloud is fine; point `--state-dir` at a scratch directory.
