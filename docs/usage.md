# Usage

maoline is one binary. `maoline watch` polls and notifies; every other
command reads or edits what the watcher records in the state directory.

## Paths

| | User | root |
| --- | --- | --- |
| Configuration | `~/.config/maoline/config.toml` | `/etc/maoline/config.toml` |
| State | `~/.local/state/maoline` | `/var/lib/maoline` |

`--config` (or `MAOLINE_CONFIG`) and `--state-dir` (or `MAOLINE_STATE_DIR`,
or `state_dir` in the configuration) override them. Under systemd,
`StateDirectory=` is used. Run the CLI as the same user as the watcher, or
with the same `--state-dir`, to see its events.

The state directory holds one SQLite database, `maoline.db` (WAL mode, mode
`0600`, so `maoline.db-wal` and `maoline.db-shm` appear next to it while a
process has it open). The watcher, `maoline web`, the TUI and the CLI share it
and may run at the same time. Back it up with `sqlite3 maoline.db ".backup
FILE"`, or copy the three files together. State written by earlier versions
(`events.jsonl`, `acks.json`, `state.json`, `status.json`, `expectations.json`,
`guest-shutdown.json`) is imported the first time the database is created, and
the files are renamed to `*.migrated`; they are never deleted and never read
again.

## Commands

| Command | |
| --- | --- |
| `maoline` | The TUI in a terminal, else the status |
| `maoline watch` | Poll every `interval` seconds until stopped |
| `maoline check` | Poll once, print the new events |
| `maoline status` | Sources, what they watch, last poll, open events |
| `maoline events` | List events (`-n`, `--since 24h`, `-s warning`, `-u`, `--source`, `-k 'guest.*'`, `--json`) |
| `maoline show ID` | One event with the raw provider data |
| `maoline ack ID...` | Acknowledge events (`--all` for every one) |
| `maoline maintenance add 2h` | Announce maintenance, see [maintenance windows](maintenance-windows.md) |
| `maoline maintenance list` | List maintenance windows |
| `maoline maintenance rm ID` | Remove a maintenance window |
| `maoline notify-test` | Send a test event through every notifier |
| `maoline config check` | Validate the configuration |
| `maoline config example` | Print an example configuration |
| `maoline completions SHELL` | Shell completion script (bash, zsh, fish, elvish, powershell); it asks maoline as you type, so event ids, maintenance window ids, sources, kinds and resources complete from the state directory |

Event ids are 16 hex digits; any unique prefix works. `maoline events`
marks open (unacknowledged) events with `*`.

## The first poll

Each source records a baseline on its first poll and reports nothing, so
pointing maoline at an old project does not replay years of history. Run
`maoline check` once after configuring a source to record it and to see
that its credentials work.

## The TUI

`maoline` or `maoline tui` opens three tabs:

- **Events**: newest first, coloured by severity, `●` marks open ones.
  `enter` shows the details and the raw provider data, `a` acknowledges,
  `A` acknowledges everything shown, `s` cycles the minimum severity, `u`
  toggles between open only (the default) and all events, `/` searches, `c`
  resets the filters.
- **Resources**: every source with its last poll, and the servers and
  instances it watches with their state and host.
- **Windows**: `n` adds a maintenance window (`2h resource=web-* kind=guest.* reason`),
  `d` deletes the selected one.

`?` shows every key. The TUI reloads the state every two seconds; it does
not poll the clouds itself.

Sources are shown with a [Nerd Font](https://www.nerdfonts.com/) glyph per
provider (OpenStack, OCI, Wasabi, guest) in the TUI and, on a terminal, in
`maoline events` and `maoline status`. Set `MAOLINE_NO_ICONS` (to any value)
to turn them off.

## Running the watcher

On NixOS, use the [module](nix.md). Elsewhere, a systemd unit:

```ini
[Unit]
Description=maoline cloud provider watcher
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/maoline watch
Restart=always
RestartSec=30
StateDirectory=maoline
Environment=MAOLINE_CONFIG=/etc/maoline/config.toml

[Install]
WantedBy=multi-user.target
```

Run it as root on a VM with [guest checks](guest.md): the SMBIOS UUID is
readable by root only. Stopping the watcher (`SIGTERM`) writes the
clean-shutdown marker those checks rely on.

Exit codes: `0` on success, `1` on any error. The watcher logs new events
and failed polls to stderr (the journal under systemd).
