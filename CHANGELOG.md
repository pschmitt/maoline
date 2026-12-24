# Changelog

## Unreleased

- OCI: `console_key_file` verifies the signature that `console` puts in the
  user agent of its console requests. Such events are `signed`, and rules can
  match on it: `signed = true` ignores your own consoles while others with the
  same credentials still raise the alarm.
- Rules can match the operation of an OCI audit event: `events`.

- Dashboard: events load in pages of 200, and older pages load as you
  scroll down. `GET /api/events?before=<cursor>` serves them, and
  `/api/state` names the cursor in `next`. Open critical events are listed
  however old they are.
- Dashboard: event kinds are colored (errors and losses red, recoveries
  green, changes orange, new things blue).
- Dashboard: fits phones. Events become cards instead of a table that was
  twice the screen wide (rule tags and button columns did not wrap), long
  ids wrap, and form fields use 16 px so iOS does not zoom in.
- Dashboard: "Hide" hides events like one (same source, kind, action and
  resource) for the browser tab's session, with a count, "show" and
  "unhide all" next to the filters.
- Dashboard: runs of the same event (e.g. Oracle's `SummarizeMetricsData`
  every few minutes) collapse into one expandable row with a count and an
  "Ack all".
- Dashboard: event summaries highlight the action, the resource (linked
  when it is a watched host), the actor and failures, and shorten long OCIDs
  (full id on hover).
- Dashboard: open critical events are listed at the top of the overview
  (only when there are any), with their own "Acknowledge all".
- Dashboard: the count tiles are clickable (and keyboard accessible): a
  severity tile filters the events to it and scrolls there, "sources ok"
  jumps to the sources.
- Dashboard: the maintenance windows come before the events on the
  overview, so the long events list ends the page.
- Rules: new `trust` action that counts an event's actor as trusted, so
  later rules with `trusted_actor = false` (a LUKS hold, a page) skip it;
  with `actors` it allowlists people or automation across sources.
- Dashboard: an event's JSON is syntax colored and has a Copy button, and
  host and source pages get the severity and "open only" filters of the
  overview, with a new "warning and up" choice; the filter is shared by all
  pages and kept in the browser.
- OCI: audit events about a console connection or console history are
  reported on its instance (id and name), not on the console resource, so a
  rule's `{resource_name}` is the host. Before, a LUKS hold for a console
  connection got the connection's OCID and failed.
- A rule action that fails (a command exits non-zero or times out) raises a
  critical `rule.failed` event, so it is notified instead of only marked ✗
  on the event that triggered it.
- Rules: new conditions `actors` (globs on who did it) and `hours` (daily
  time windows such as `"22:45-01:00"`, with an optional `timezone`), e.g.
  to drop the volume backups OCI's backup policy makes every night, but only
  at that time.
- Wasabi: a request that fails without an answer (connection or read
  timeout) is tried twice more before the poll fails, and a bucket size
  listing that breaks off keeps the last known size instead of failing the
  whole poll. Flaky connections no longer raise `source.error` every few
  hours.
- OCI: new `info_events` option (audit event name globs) that keeps routine
  provider calls at info instead of warning. It covers providers that act
  under rotating resource principals — Oracle's cost optimizer, for instance,
  which appears as a fresh `ocid1.optimizervrp.*` principal with each call and
  so cannot be listed in `trusted_principal_ids`.
- Dashboard: the hosts table has a Source column (provider icon and source
  name) and the sources table a Type column (provider icon and name),
  instead of provider tags squeezed under the names.
- Dashboard: "New maintenance window" is a dialog, also on host and source
  pages (prefilled with the host and its source), and its source, resource
  and kind fields autocomplete from the sources, resources and events.
- Dashboard: a page per source (`#source=<name>`) with its status, resources
  and events; source names and provider tags link to it, and whole rows in
  the hosts and sources tables are clickable and keyboard accessible.
- State moves from plain files to one SQLite database, `maoline.db`, in the
  state directory (WAL, schema migrations, indexed events). The old files are
  imported once and renamed to `*.migrated`. Requires Rust 1.89.
- "Expectations" are now "maintenance windows": `maoline maintenance
  add|list|rm` (the old `expect`, `expectations` and `unexpect` stay as hidden
  aliases for one release), a Windows tab in the TUI, `/api/maintenance` in
  the dashboard (`/api/expectations` still works), and the event field
  `expected` is now `in_maintenance` (old logs still load).
- First version: OpenStack (Nova instance actions, host moves, Cinder
  snapshots and attachments), OCI (Audit, instances, maintenance events) and
  guest checks (unclean reboots, clones, hardware changes, clock jumps).
- Trusted identities, maintenance windows, severity overrides and ignore rules.
- Notifications through ntfy, webhooks and commands.
- CLI and TUI; NixOS and Home Manager modules.
- Provider glyphs (Nerd Fonts: OpenStack, OCI, Wasabi, guest) in the TUI and
  in `maoline events` and `status` on a terminal; `MAOLINE_NO_ICONS` turns
  them off.
- Severities show upper-case (`CRITICAL`, `WARNING`, `INFO`) in the TUI and
  `maoline events`, as in the dashboard; JSON and config are unchanged.
- TUI: a new look (rounded frames, accent colour, header badge, key-hint
  footer, highlighted selection), and it starts with "open only" on.
- Push: `POST /push/<source>/<token>` on the dashboard polls that source
  at once (`[push]`); OCI Notifications subscriptions are confirmed
  automatically. Polling continues as before.
- Rules and actions: `[[rule]]` blocks match events by kind, source,
  resource, severity, maintenance window and trusted actor, and change the
  severity, ignore, silence, send to named notifiers or run a command.
  What they did is recorded on the event. Notifiers take a `name`.
- Skip ephemeral resources by name or tag (`exclude_names`,
  `exclude_tags`) in OpenStack, OCI and Wasabi sources; skipped resources
  are never reported, not even when they go away.
- The sensitive OpenStack actions and OCI audit events, the Wasabi
  endpoints and its critical shrink threshold are configuration now.
- Wasabi source: buckets that appear, vanish, go public, lose versioning or
  object lock, change policy or ACL, or shrink, and IAM users, access keys,
  groups and policies.
- Web dashboard with OpenID Connect sign-in (`maoline web`, or `[web]` in
  `maoline watch`).
