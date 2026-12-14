# Agent instructions

maoline watches what cloud providers do to VMs (OpenStack, OCI, checks
inside the guest). It is a public project: no hostnames, IPs, project or
tenancy ids, user ids or credentials in code, tests, docs or commits. Use
placeholders (`keystone.example.com`, `ocid1.tenancy.oc1..example`).

## Working and validation

- Keep each user-visible change in its own commit and note it in
  `CHANGELOG.md`. Keep behavior changes separate from refactors.
- A new event kind gets a row in `docs/events.md` and a mention in its
  source's doc. A new configuration key goes into `docs/configuration.md`
  and, when common, `examples/config.toml` (a test parses it).
- Detection logic lives in pure `diff`/`evaluate` functions with unit tests;
  network code only fetches. Tests never need network or credentials.
- Never log secrets: credential types implement `Debug` by hand, URLs in
  notifier labels are redacted.
- Validate with `cargo fmt --check`, `cargo clippy --all-targets -- -D
  warnings`, `cargo test`, `cargo deny check` and `nix flake check` (on a
  build host).
- Before changing GitHub Actions, check whether
  [pschmitt/ci-workflows](https://github.com/pschmitt/ci-workflows) has a
  reusable workflow or action, and reference it with `@main`.
- README edits follow the house style: short, links to `docs/`.
