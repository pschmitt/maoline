//! maoline: watch what your cloud provider does to your VMs.

mod complete;
mod config;
mod event;
mod glyph;
mod maintenance;
mod notify;
mod push;
mod rules;
mod sources;
mod store;
mod tui;
mod watch;
mod web;

use std::io::IsTerminal;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{ArgValueCandidates, CompleteEnv};
use jiff::{SignedDuration, Timestamp};

use config::Config;
use event::{Event, Severity};
use maintenance::MaintenanceWindow;
use store::Store;

/// Help in maoline's colours: red headings, yellow flags, cyan values.
const STYLES: clap::builder::Styles = {
    use clap::builder::styling::{AnsiColor, Effects, Styles};
    Styles::styled()
        .header(AnsiColor::Red.on_default().effects(Effects::BOLD))
        .usage(AnsiColor::Red.on_default().effects(Effects::BOLD))
        .literal(AnsiColor::Yellow.on_default().effects(Effects::BOLD))
        .placeholder(AnsiColor::Cyan.on_default())
        .valid(AnsiColor::Green.on_default())
        .invalid(AnsiColor::Red.on_default().effects(Effects::BOLD))
        .error(AnsiColor::Red.on_default().effects(Effects::BOLD))
};

#[derive(Parser)]
#[command(
    name = "maoline",
    version,
    styles = STYLES,
    about = "Watch what your cloud provider does to your VMs",
    long_about = "Watch what your cloud provider does to your VMs: OpenStack instance \
actions and host moves, OCI audit events and maintenance, and from inside the VM \
unclean reboots, clones and clock jumps. Without a command, opens the TUI in a \
terminal and prints the status otherwise."
)]
struct Cli {
    /// Configuration file [default: $MAOLINE_CONFIG, else
    /// ~/.config/maoline/config.toml, or /etc/maoline/config.toml for root]
    #[arg(short, long, global = true, env = "MAOLINE_CONFIG")]
    config: Option<PathBuf>,
    /// State directory (overrides `state_dir` in the configuration)
    #[arg(long, global = true, env = "MAOLINE_STATE_DIR")]
    state_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Cmd>,
}

/// What a new maintenance window covers.
#[derive(clap::Args, Debug)]
struct AddWindow {
    /// How long from now, e.g. 30m, 2h, 1d
    duration: String,
    /// Only this resource (id or name, glob allowed)
    #[arg(short, long, add = ArgValueCandidates::new(complete::resources))]
    resource: Option<String>,
    /// Only this source
    #[arg(long, add = ArgValueCandidates::new(complete::sources))]
    source: Option<String>,
    /// Only these kinds (glob, repeatable)
    #[arg(short, long, add = ArgValueCandidates::new(complete::kinds))]
    kind: Vec<String>,
    /// Why (shown in the TUI and the event)
    #[arg(short = 'm', long, default_value = "")]
    reason: String,
}

#[derive(Subcommand, Debug)]
enum MaintenanceCmd {
    /// Announce maintenance: matching events are marked and lowered to info
    #[command(visible_alias = "new")]
    Add(AddWindow),
    /// List maintenance windows
    #[command(visible_alias = "ls")]
    List {
        #[arg(long)]
        json: bool,
    },
    /// Remove a maintenance window
    #[command(visible_aliases = ["remove", "delete"])]
    Rm {
        #[arg(add = ArgValueCandidates::new(complete::window_ids))]
        id: String,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// Poll every source in a loop, log and notify new events
    Watch {
        /// Poll once and exit
        #[arg(long)]
        once: bool,
    },
    /// Serve the web dashboard (also served by `watch` when [web] is set)
    Web {
        /// Address to listen on (default: web.listen, else 127.0.0.1:8080)
        #[arg(short, long)]
        listen: Option<String>,
    },
    /// Poll every source once and print the new events
    Check,
    /// List logged events
    Events {
        /// Show at most this many (the newest)
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// Only events newer than this, e.g. 90m, 24h, 7d
        #[arg(long)]
        since: Option<String>,
        /// Minimum severity: info, warning or critical
        #[arg(short = 's', long)]
        severity: Option<Severity>,
        /// Hide acknowledged events
        #[arg(short = 'u', long)]
        unacked: bool,
        /// Only this source
        #[arg(long, add = ArgValueCandidates::new(complete::sources))]
        source: Option<String>,
        /// Only kinds matching this glob, e.g. 'guest.*'
        #[arg(short, long, add = ArgValueCandidates::new(complete::kinds))]
        kind: Option<String>,
        /// Print JSON lines
        #[arg(long)]
        json: bool,
    },
    /// Show one event in full
    Show {
        /// Event id (a unique prefix is enough)
        #[arg(add = ArgValueCandidates::new(complete::event_ids))]
        id: String,
    },
    /// Acknowledge events, so they no longer count as open
    Ack {
        /// Event ids (unique prefixes are enough)
        #[arg(add = ArgValueCandidates::new(complete::open_event_ids))]
        ids: Vec<String>,
        /// Acknowledge every open event
        #[arg(long, conflicts_with = "ids")]
        all: bool,
    },
    /// Maintenance windows: announced maintenance whose events count as info
    #[command(subcommand)]
    Maintenance(MaintenanceCmd),
    /// Deprecated: use `maintenance add`
    #[command(hide = true)]
    Expect(AddWindow),
    /// Deprecated: use `maintenance list`
    #[command(hide = true)]
    Expectations {
        #[arg(long)]
        json: bool,
    },
    /// Deprecated: use `maintenance rm`
    #[command(hide = true)]
    Unexpect {
        #[arg(add = ArgValueCandidates::new(complete::window_ids))]
        id: String,
    },
    /// Show the sources, what they watch and how their last poll went
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Open the terminal UI
    Tui,
    /// Send a test event through every notifier
    NotifyTest {
        #[arg(short, long, default_value = "critical")]
        severity: Severity,
    },
    /// Configuration helpers
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Print the shell completion script: it asks maoline for candidates
    /// (event ids, sources, ...) as you type. Install it like
    /// `maoline completions zsh > ~/.zfunc/_maoline`
    Completions {
        #[arg(value_parser = ["bash", "elvish", "fish", "powershell", "zsh"])]
        shell: String,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Validate the configuration file
    Check,
    /// Print an example configuration
    Example,
    /// Print the configuration path in use
    Path,
}

fn main() {
    // Answers the shell's completion requests (COMPLETE=zsh maoline -- ...)
    // and exits; otherwise it does nothing.
    CompleteEnv::with_factory(Cli::command).complete();
    if let Err(e) = run() {
        eprintln!("maoline: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(config::default_config_path);
    let load = || -> Result<Config> { Config::load(&config_path) };
    let open_store = |cfg: Option<&Config>| -> Result<Store> {
        let dir = cli
            .state_dir
            .clone()
            .or_else(|| cfg.map(Config::state_dir))
            .unwrap_or_else(config::default_state_dir);
        Store::open(&dir)
    };
    // Read-only commands work without a configuration file.
    let load_optional = || -> Result<Option<Config>> {
        if config_path.exists() {
            load().map(Some)
        } else {
            Ok(None)
        }
    };

    match cli.command {
        None => {
            if std::io::stdout().is_terminal() {
                let cfg = load_optional()?;
                tui::run(open_store(cfg.as_ref())?)
            } else {
                let cfg = load_optional()?;
                print_status(&open_store(cfg.as_ref())?, false)
            }
        }
        Some(Cmd::Watch { once }) => {
            let cfg = load()?;
            let store = open_store(Some(&cfg))?;
            let wake = std::sync::Arc::new(push::Wake::default());
            if !once && let Some(web_cfg) = cfg.web.clone() {
                let (mut web, addr) = web::Web::from_config(store.clone(), &web_cfg)?;
                if let Some(p) = &cfg.push {
                    let sources = cfg.source_names().map(str::to_string).collect();
                    web = web.with_push(p, sources, std::sync::Arc::clone(&wake))?;
                }
                std::thread::spawn(move || {
                    if let Err(e) = web.serve(addr) {
                        eprintln!("maoline: dashboard: {e:#}");
                    }
                });
            }
            let mut w = watch::Watcher::new(cfg, store)?.with_wake(wake);
            if once {
                let ev = w.poll_once()?;
                print_events(&ev, &Default::default(), &Default::default(), false);
                Ok(())
            } else {
                w.run()
            }
        }
        Some(Cmd::Check) => {
            let cfg = load()?;
            let store = open_store(Some(&cfg))?;
            let ev = watch::Watcher::new(cfg, store)?.poll_once()?;
            if ev.is_empty() {
                println!("no new events");
            }
            print_events(&ev, &Default::default(), &Default::default(), false);
            Ok(())
        }
        Some(Cmd::Events {
            limit,
            since,
            severity,
            unacked,
            source,
            kind,
            json,
        }) => {
            let cfg = load_optional()?;
            let store = open_store(cfg.as_ref())?;
            let acks = store.load_acks()?;
            let cutoff = since
                .map(|s| parse_duration(&s).map(|d| Timestamp::now() - d))
                .transpose()?;
            let mut ev: Vec<Event> = store
                .load_events()?
                .into_iter()
                .filter(|e| cutoff.is_none_or(|c| e.observed_at >= c))
                .filter(|e| severity.is_none_or(|s| e.severity >= s))
                .filter(|e| !unacked || !acks.contains(&e.id))
                .filter(|e| source.as_ref().is_none_or(|s| &e.source == s))
                .filter(|e| {
                    kind.as_ref()
                        .is_none_or(|k| glob_match::glob_match(k, &e.kind))
                })
                .collect();
            let skip = ev.len().saturating_sub(limit);
            ev.drain(..skip);
            let kinds = source_kinds(&store);
            if json {
                for e in &ev {
                    println!("{}", serde_json::to_string(e)?);
                }
            } else {
                print_events(&ev, &acks, &kinds, true);
            }
            Ok(())
        }
        Some(Cmd::Show { id }) => {
            let cfg = load_optional()?;
            let store = open_store(cfg.as_ref())?;
            let ev = find_event(&store, &id)?;
            println!("{}", serde_json::to_string_pretty(&ev)?);
            Ok(())
        }
        Some(Cmd::Ack { ids, all }) => {
            let cfg = load_optional()?;
            let store = open_store(cfg.as_ref())?;
            let ids: Vec<String> = if all {
                store.load_events()?.into_iter().map(|e| e.id).collect()
            } else {
                if ids.is_empty() {
                    bail!("give event ids or --all");
                }
                ids.iter()
                    .map(|i| find_event(&store, i).map(|e| e.id))
                    .collect::<Result<_>>()?
            };
            let n = store.ack(&ids)?;
            println!("acknowledged {n} events");
            Ok(())
        }
        Some(Cmd::Maintenance(MaintenanceCmd::Add(args))) | Some(Cmd::Expect(args)) => {
            let cfg = load_optional()?;
            add_window(&open_store(cfg.as_ref())?, args)
        }
        Some(Cmd::Maintenance(MaintenanceCmd::List { json }))
        | Some(Cmd::Expectations { json }) => {
            let cfg = load_optional()?;
            list_windows(&open_store(cfg.as_ref())?, json)
        }
        Some(Cmd::Maintenance(MaintenanceCmd::Rm { id })) | Some(Cmd::Unexpect { id }) => {
            let cfg = load_optional()?;
            let store = open_store(cfg.as_ref())?;
            if !store.remove_window(&id)? {
                bail!("no maintenance window {id}");
            }
            Ok(())
        }
        Some(Cmd::Status { json }) => {
            let cfg = load_optional()?;
            print_status(&open_store(cfg.as_ref())?, json)
        }
        Some(Cmd::Web { listen }) => {
            let cfg = load_optional()?;
            let store = open_store(cfg.as_ref())?;
            let mut web_cfg = cfg
                .and_then(|c| c.web)
                .unwrap_or_else(|| config::WebConfig {
                    listen: "127.0.0.1:8080".into(),
                    token_file: None,
                    oidc: None,
                });
            if let Some(l) = listen {
                web_cfg.listen = l;
            }
            let (web, addr) = web::Web::from_config(store, &web_cfg)?;
            web.serve(addr)
        }
        Some(Cmd::Tui) => {
            let cfg = load_optional()?;
            tui::run(open_store(cfg.as_ref())?)
        }
        Some(Cmd::NotifyTest { severity }) => {
            let cfg = load()?;
            if cfg.notify.is_empty() {
                bail!("no [[notify]] configured");
            }
            let ev = Event::new(
                "maoline",
                "test",
                severity,
                &Timestamp::now().to_string(),
                "test notification from maoline notify-test".into(),
            );
            let mut failed = 0;
            for n in &cfg.notify {
                match notify::send(n, &ev) {
                    Ok(()) => println!("ok      {}", n.label()),
                    Err(e) => {
                        failed += 1;
                        println!("failed  {}: {e:#}", n.label());
                    }
                }
            }
            if failed > 0 {
                bail!("{failed} notifiers failed");
            }
            Ok(())
        }
        Some(Cmd::Config { action }) => match action {
            ConfigCmd::Check => {
                let cfg = load()?;
                println!(
                    "{}: ok ({} OpenStack, {} OCI, {} Wasabi, guest {}, {} notifiers)",
                    config_path.display(),
                    cfg.openstack.len(),
                    cfg.oci.len(),
                    cfg.wasabi.len(),
                    if cfg.guest_enabled() { "on" } else { "off" },
                    cfg.notify.len()
                );
                Ok(())
            }
            ConfigCmd::Example => {
                print!("{}", config::EXAMPLE);
                Ok(())
            }
            ConfigCmd::Path => {
                println!("{}", config_path.display());
                Ok(())
            }
        },
        Some(Cmd::Completions { shell }) => {
            let shells = clap_complete::env::Shells::builtins();
            let completer = shells
                .completer(&shell)
                .ok_or_else(|| anyhow::anyhow!("unknown shell {shell}"))?;
            let mut script = Vec::new();
            completer.write_registration(
                "COMPLETE",
                "maoline",
                "maoline",
                "maoline",
                &mut script,
            )?;
            let mut script = String::from_utf8(script)?;
            if shell == "zsh" {
                // Autoloaded from $fpath as _maoline, the file's body runs on
                // the first Tab: complete right away instead of only
                // registering for the next one.
                script = script.replace(
                    "compdef _clap_dynamic_completer_maoline maoline",
                    "if [[ \"${funcstack[1]}\" == _maoline ]]; then\n    \
                     _clap_dynamic_completer_maoline \"$@\"\nelse\n    \
                     compdef _clap_dynamic_completer_maoline maoline\nfi",
                );
            }
            print!("{script}");
            Ok(())
        }
    }
}

fn add_window(store: &Store, args: AddWindow) -> Result<()> {
    let now = Timestamp::now();
    let win = MaintenanceWindow {
        id: event::event_id("window", &now.to_string(), &args.reason)[..8].to_string(),
        from: now,
        until: now + parse_duration(&args.duration)?,
        resource: args.resource,
        source: args.source,
        kinds: args.kind,
        reason: args.reason,
    };
    println!(
        "maintenance for {} until {} (id {})",
        describe_window(&win),
        win.until.strftime("%Y-%m-%d %H:%M:%S %Z"),
        win.id
    );
    store.add_window(win)
}

fn list_windows(store: &Store, json: bool) -> Result<()> {
    let all = store.load_windows()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(());
    }
    let now = Timestamp::now();
    for e in all {
        println!(
            "{}  {:8}  until {}  {}  {}",
            e.id,
            if e.is_active(now) {
                "active"
            } else if e.until < now {
                "ended"
            } else {
                "pending"
            },
            e.until.strftime("%Y-%m-%d %H:%M"),
            describe_window(&e),
            e.reason
        );
    }
    Ok(())
}

fn describe_window(e: &MaintenanceWindow) -> String {
    let mut parts = Vec::new();
    if !e.kinds.is_empty() {
        parts.push(e.kinds.join(","));
    } else {
        parts.push("all events".into());
    }
    if let Some(s) = &e.source {
        parts.push(format!("from {s}"));
    }
    if let Some(r) = &e.resource {
        parts.push(format!("on {r}"));
    }
    parts.join(" ")
}

fn find_event(store: &Store, prefix: &str) -> Result<Event> {
    let mut hits: Vec<Event> = store
        .load_events()?
        .into_iter()
        .filter(|e| e.id.starts_with(prefix))
        .collect();
    // The same id is logged once, but be lenient with old logs.
    hits.dedup_by(|a, b| a.id == b.id);
    match hits.len() {
        0 => bail!("no event {prefix}"),
        1 => Ok(hits.remove(0)),
        n => bail!("{prefix} matches {n} events, give more of the id"),
    }
}

/// `90s`, `30m`, `2h`, `7d`, or combinations like `1h30m`.
pub fn parse_duration(s: &str) -> Result<SignedDuration> {
    let s = s.trim();
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut any = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let n: i64 = num
            .parse()
            .with_context(|| format!("invalid duration {s:?}"))?;
        num.clear();
        let mult = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 7 * 86400,
            _ => bail!("invalid duration {s:?} (use s, m, h, d, w)"),
        };
        total += n * mult;
        any = true;
    }
    if !num.is_empty() {
        bail!("invalid duration {s:?}: missing unit after {num}");
    }
    if !any || total <= 0 {
        bail!("invalid duration {s:?}");
    }
    Ok(SignedDuration::from_secs(total))
}

fn paint(sev: Severity, text: &str, color: bool) -> String {
    if !color {
        return text.to_string();
    }
    let code = match sev {
        Severity::Critical => "1;31",
        Severity::Warning => "33",
        Severity::Info => "2",
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// Source name -> provider kind, from the recorded status.
fn source_kinds(store: &Store) -> std::collections::BTreeMap<String, String> {
    store
        .load_status()
        .map(|st| st.into_iter().map(|(n, s)| (n, s.kind)).collect())
        .unwrap_or_default()
}

/// A provider glyph (coloured on a terminal) plus a space, or two spaces
/// when the source has none, so the columns stay aligned. Empty when icons
/// are off or stdout is not a terminal.
fn icon_prefix(name: &str, kind: Option<&str>, color: bool) -> String {
    if !color || !glyph::enabled() {
        return String::new();
    }
    match glyph::for_source(name, kind) {
        Some(i) => {
            let (r, g, b) = i.rgb;
            format!("\x1b[38;2;{r};{g};{b}m{}\x1b[0m ", i.glyph)
        }
        None => "  ".into(),
    }
}

fn print_events(
    events: &[Event],
    acks: &std::collections::BTreeSet<String>,
    kinds: &std::collections::BTreeMap<String, String>,
    show_ack: bool,
) {
    let tty = std::io::stdout().is_terminal();
    let color = tty && std::env::var_os("NO_COLOR").is_none();
    for e in events {
        let mark = if show_ack && acks.contains(&e.id) {
            " "
        } else if show_ack {
            "*"
        } else {
            ""
        };
        let icon = icon_prefix(&e.source, kinds.get(&e.source).map(String::as_str), tty);
        println!(
            "{mark}{}  {}  {}  {icon}{:<24} {:<26} {}{}{}",
            &e.id[..8],
            e.time().strftime("%Y-%m-%d %H:%M"),
            paint(
                e.severity,
                &format!("{:<8}", glyph::severity_label(e.severity)),
                color
            ),
            truncate(&format!("{}/{}", e.source, e.resource_label()), 24),
            e.kind,
            e.summary,
            if e.in_maintenance {
                " (maintenance)"
            } else {
                ""
            },
            match e.actions.iter().filter(|a| !a.ok).count() {
                _ if e.actions.is_empty() => String::new(),
                0 => format!(" [{} action(s)]", e.actions.len()),
                n => format!(" [{} action(s), {n} failed]", e.actions.len()),
            }
        );
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

fn print_status(store: &Store, json: bool) -> Result<()> {
    let status = store.load_status()?;
    let events = store.load_events()?;
    let acks = store.load_acks()?;
    let open: Vec<&Event> = events
        .iter()
        .filter(|e| !acks.contains(&e.id) && e.severity >= Severity::Warning)
        .collect();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "sources": status,
                "open_warnings": open.iter().filter(|e| e.severity == Severity::Warning).count(),
                "open_critical": open.iter().filter(|e| e.severity == Severity::Critical).count(),
            }))?
        );
        return Ok(());
    }
    if status.is_empty() {
        println!("no polls yet (run `maoline check` or start `maoline watch`)");
    }
    for (name, s) in &status {
        let state = match (&s.last_error, s.last_ok) {
            (Some(e), _) => format!("FAILING ({}x): {e}", s.consecutive_failures),
            (None, Some(t)) => format!("ok at {}", t.strftime("%Y-%m-%d %H:%M:%S")),
            (None, None) => "never polled".into(),
        };
        let icon = icon_prefix(name, Some(&s.kind), std::io::stdout().is_terminal());
        println!(
            "{icon}{name:<16} {:<32} {state}",
            s.summary.as_deref().unwrap_or("-")
        );
    }
    let crit = open
        .iter()
        .filter(|e| e.severity == Severity::Critical)
        .count();
    println!(
        "\n{} open events ({crit} critical); `maoline events -u` lists them",
        open.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(
            parse_duration("90s").unwrap(),
            SignedDuration::from_secs(90)
        );
        assert_eq!(
            parse_duration("1h30m").unwrap(),
            SignedDuration::from_secs(5400)
        );
        assert_eq!(
            parse_duration("2d").unwrap(),
            SignedDuration::from_hours(48)
        );
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("5x").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }
}
