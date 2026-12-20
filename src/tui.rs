//! The terminal UI: events, resources and maintenance windows. It reads the state
//! directory (refreshing it every two seconds) and writes acknowledgements
//! and maintenance windows; the watcher does the polling.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use anyhow::Result;
use jiff::Timestamp;
use ratatui::crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event as CEvent, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, Paragraph, Row, Table, TableState, Tabs, Wrap,
};
use ratatui::{DefaultTerminal, Frame};

use crate::event::{Event, Severity};
use crate::glyph;
use crate::maintenance::MaintenanceWindow;
use crate::store::{SourceStatus, Store};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Events,
    Resources,
    Windows,
}

const TABS: [Tab; 3] = [Tab::Events, Tab::Resources, Tab::Windows];

enum Mode {
    Normal,
    Detail { scroll: u16 },
    Search(String),
    NewWindow(String),
    Help,
}

struct App {
    store: Store,
    tab: Tab,
    mode: Mode,
    events: Vec<Event>,
    acks: BTreeSet<String>,
    status: BTreeMap<String, SourceStatus>,
    windows: Vec<MaintenanceWindow>,
    min_severity: Severity,
    show_acked: bool,
    filter: String,
    table: TableState,
    message: Option<(String, Instant)>,
    loaded: Instant,
    /// Where the last frame drew the table and the tab titles, for clicks.
    table_area: Rect,
    tab_spans: Vec<(u16, u16, u16, Tab)>,
}

impl App {
    fn new(store: Store) -> Self {
        let mut app = App {
            store,
            tab: Tab::Events,
            mode: Mode::Normal,
            events: Vec::new(),
            acks: BTreeSet::new(),
            status: BTreeMap::new(),
            windows: Vec::new(),
            min_severity: Severity::Info,
            show_acked: false,
            filter: String::new(),
            table: TableState::default(),
            message: None,
            table_area: Rect::default(),
            tab_spans: Vec::new(),
            loaded: Instant::now(),
        };
        app.reload();
        app.table.select(Some(0));
        app
    }

    fn reload(&mut self) {
        let res = (|| -> Result<()> {
            let mut ev = self.store.load_events()?;
            ev.reverse(); // newest first
            self.events = ev;
            self.acks = self.store.load_acks()?;
            self.status = self.store.load_status()?;
            self.windows = self.store.load_windows()?;
            Ok(())
        })();
        if let Err(e) = res {
            self.flash(format!("reading the state failed: {e:#}"));
        }
        self.loaded = Instant::now();
    }

    fn flash(&mut self, m: String) {
        self.message = Some((m, Instant::now()));
    }

    fn visible_events(&self) -> Vec<&Event> {
        let f = self.filter.to_lowercase();
        self.events
            .iter()
            .filter(|e| e.severity >= self.min_severity)
            .filter(|e| self.show_acked || !self.acks.contains(&e.id))
            .filter(|e| {
                f.is_empty()
                    || [
                        e.summary.as_str(),
                        e.kind.as_str(),
                        e.source.as_str(),
                        e.resource_label(),
                        e.actor.as_deref().unwrap_or(""),
                    ]
                    .iter()
                    .any(|s| s.to_lowercase().contains(&f))
            })
            .collect()
    }

    fn resource_rows(&self) -> Vec<(String, crate::store::ResourceRow)> {
        self.status
            .iter()
            .flat_map(|(src, st)| st.resources.iter().map(move |r| (src.clone(), r.clone())))
            .collect()
    }

    fn row_count(&self) -> usize {
        match self.tab {
            Tab::Events => self.visible_events().len(),
            Tab::Resources => self.resource_rows().len(),
            Tab::Windows => self.windows.len(),
        }
    }

    fn selected_event(&self) -> Option<Event> {
        let i = self.table.selected()?;
        self.visible_events().get(i).map(|e| (*e).clone())
    }

    fn move_by(&mut self, delta: isize) {
        let n = self.row_count();
        if n == 0 {
            self.table.select(None);
            return;
        }
        let cur = self.table.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, n as isize - 1);
        self.table.select(Some(next as usize));
    }

    fn clamp_selection(&mut self) {
        let n = self.row_count();
        match self.table.selected() {
            _ if n == 0 => self.table.select(None),
            None => self.table.select(Some(0)),
            Some(i) if i >= n => self.table.select(Some(n - 1)),
            _ => {}
        }
    }

    /// Returns true to quit.
    /// Handle a mouse event: the wheel scrolls, a click picks a tab or a
    /// row, a click on the selected event opens it, and a click anywhere
    /// closes the detail and help popups.
    fn mouse(&mut self, m: MouseEvent) {
        match (&mut self.mode, m.kind) {
            (Mode::Detail { scroll }, MouseEventKind::ScrollDown) => *scroll += 3,
            (Mode::Detail { scroll }, MouseEventKind::ScrollUp) => {
                *scroll = scroll.saturating_sub(3);
            }
            (Mode::Detail { .. } | Mode::Help, MouseEventKind::Down(MouseButton::Left)) => {
                self.mode = Mode::Normal;
            }
            (Mode::Normal, MouseEventKind::ScrollDown) => self.move_by(3),
            (Mode::Normal, MouseEventKind::ScrollUp) => self.move_by(-3),
            (Mode::Normal, MouseEventKind::Down(MouseButton::Left)) => {
                self.click(m.column, m.row);
            }
            _ => {}
        }
    }

    fn click(&mut self, x: u16, y: u16) {
        if let Some(&(_, _, _, tab)) = self
            .tab_spans
            .iter()
            .find(|(ty, x0, x1, _)| y == *ty && (*x0..*x1).contains(&x))
        {
            self.set_tab(tab);
            return;
        }
        // The tables have a top border and a header row above the data and a
        // bottom border below it.
        let a = self.table_area;
        let first = a.y + 2;
        if x < a.x || x >= a.x + a.width || y < first || y + 1 >= a.y + a.height {
            return;
        }
        let i = usize::from(y - first) + self.table.offset();
        if i >= self.row_count() {
            return;
        }
        if self.table.selected() == Some(i) && self.tab == Tab::Events {
            self.key(KeyEvent::from(KeyCode::Enter));
        } else {
            self.table.select(Some(i));
        }
    }

    fn key(&mut self, k: KeyEvent) -> bool {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return true;
        }
        match &mut self.mode {
            Mode::Help => {
                self.mode = Mode::Normal;
                return false;
            }
            Mode::Detail { scroll } => {
                match k.code {
                    KeyCode::Down | KeyCode::Char('j') => *scroll = scroll.saturating_add(1),
                    KeyCode::Up | KeyCode::Char('k') => *scroll = scroll.saturating_sub(1),
                    KeyCode::PageDown => *scroll = scroll.saturating_add(10),
                    KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                    KeyCode::Char('a') => {
                        self.toggle_ack();
                    }
                    _ => self.mode = Mode::Normal,
                }
                return false;
            }
            Mode::Search(buf) => {
                match k.code {
                    KeyCode::Enter => {
                        self.filter = buf.clone();
                        self.mode = Mode::Normal;
                    }
                    KeyCode::Esc => self.mode = Mode::Normal,
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(c) => buf.push(c),
                    _ => {}
                }
                self.clamp_selection();
                return false;
            }
            Mode::NewWindow(buf) => {
                match k.code {
                    KeyCode::Enter => {
                        let input = buf.clone();
                        self.mode = Mode::Normal;
                        self.create_window(&input);
                    }
                    KeyCode::Esc => self.mode = Mode::Normal,
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(c) => buf.push(c),
                    _ => {}
                }
                return false;
            }
            Mode::Normal => {}
        }
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => self.switch_tab(1),
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => self.switch_tab(-1),
            KeyCode::Char('1') => self.set_tab(Tab::Events),
            KeyCode::Char('2') => self.set_tab(Tab::Resources),
            KeyCode::Char('3') => self.set_tab(Tab::Windows),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::PageDown => self.move_by(20),
            KeyCode::PageUp => self.move_by(-20),
            KeyCode::Home | KeyCode::Char('g') => self.table.select(Some(0)),
            KeyCode::End | KeyCode::Char('G') => {
                let n = self.row_count();
                self.table.select(n.checked_sub(1));
            }
            KeyCode::Char('r') => {
                self.reload();
                self.flash("reloaded".into());
            }
            KeyCode::Char('n') => self.mode = Mode::NewWindow(String::new()),
            _ if self.tab == Tab::Events => self.events_key(k),
            KeyCode::Char('d') | KeyCode::Delete if self.tab == Tab::Windows => {
                if let Some(e) = self
                    .table
                    .selected()
                    .and_then(|i| self.windows.get(i))
                    .cloned()
                {
                    match self.store.remove_window(&e.id) {
                        Ok(_) => self.flash(format!("removed maintenance window {}", e.id)),
                        Err(err) => self.flash(format!("{err:#}")),
                    }
                    self.reload();
                    self.clamp_selection();
                }
            }
            _ => {}
        }
        false
    }

    fn events_key(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Enter => {
                if self.selected_event().is_some() {
                    self.mode = Mode::Detail { scroll: 0 };
                }
            }
            KeyCode::Char('a') => self.toggle_ack(),
            KeyCode::Char('A') => {
                let ids: Vec<String> = self.visible_events().iter().map(|e| e.id.clone()).collect();
                match self.store.ack(&ids) {
                    Ok(n) => self.flash(format!("acknowledged {n} events")),
                    Err(e) => self.flash(format!("{e:#}")),
                }
                self.reload();
                self.clamp_selection();
            }
            KeyCode::Char('s') => {
                self.min_severity = match self.min_severity {
                    Severity::Info => Severity::Warning,
                    Severity::Warning => Severity::Critical,
                    Severity::Critical => Severity::Info,
                };
                self.clamp_selection();
            }
            KeyCode::Char('u') => {
                self.show_acked = !self.show_acked;
                self.clamp_selection();
            }
            KeyCode::Char('/') => self.mode = Mode::Search(self.filter.clone()),
            KeyCode::Char('c') => {
                self.filter.clear();
                self.min_severity = Severity::Info;
                self.show_acked = false;
                self.clamp_selection();
            }
            _ => {}
        }
    }

    fn toggle_ack(&mut self) {
        let Some(ev) = self.selected_event() else {
            return;
        };
        let res = if self.acks.contains(&ev.id) {
            self.store.unack(std::slice::from_ref(&ev.id))
        } else {
            self.store.ack(std::slice::from_ref(&ev.id)).map(|_| ())
        };
        if let Err(e) = res {
            self.flash(format!("{e:#}"));
        }
        self.reload();
        self.clamp_selection();
    }

    /// Input: `DURATION [resource=GLOB] [kind=GLOB] [reason...]`.
    fn create_window(&mut self, input: &str) {
        let mut words = input.split_whitespace();
        let Some(dur) = words.next() else { return };
        let d = match crate::parse_duration(dur) {
            Ok(d) => d,
            Err(e) => return self.flash(format!("{e:#}")),
        };
        let mut resource = None;
        let mut kinds = Vec::new();
        let mut reason = Vec::new();
        for w in words {
            if let Some(r) = w.strip_prefix("resource=") {
                resource = Some(r.to_string());
            } else if let Some(k) = w.strip_prefix("kind=") {
                kinds.push(k.to_string());
            } else {
                reason.push(w);
            }
        }
        let now = Timestamp::now();
        let reason = reason.join(" ");
        let exp = MaintenanceWindow {
            id: crate::event::event_id("window", &now.to_string(), &reason)[..8].to_string(),
            from: now,
            until: now + d,
            resource,
            source: None,
            kinds,
            reason,
        };
        match self.store.add_window(exp) {
            Ok(()) => self.flash(format!("maintenance window for {dur}")),
            Err(e) => self.flash(format!("{e:#}")),
        }
        self.reload();
    }

    fn switch_tab(&mut self, delta: isize) {
        let i = TABS.iter().position(|t| *t == self.tab).unwrap_or(0) as isize;
        let n = TABS.len() as isize;
        self.set_tab(TABS[((i + delta).rem_euclid(n)) as usize]);
    }

    fn set_tab(&mut self, t: Tab) {
        self.tab = t;
        self.table.select(Some(0));
        self.clamp_selection();
    }
}

pub fn run(store: Store) -> Result<()> {
    let mut terminal = ratatui::init();
    ratatui::crossterm::execute!(std::io::stdout(), EnableMouseCapture)?;
    let res = main_loop(&mut terminal, App::new(store));
    let _ = ratatui::crossterm::execute!(std::io::stdout(), DisableMouseCapture);
    ratatui::restore();
    res
}

fn main_loop(terminal: &mut DefaultTerminal, mut app: App) -> Result<()> {
    loop {
        terminal.draw(|f| draw(f, &mut app))?;
        if event::poll(Duration::from_millis(500))? {
            match event::read()? {
                CEvent::Key(k) if k.kind == KeyEventKind::Press && app.key(k) => return Ok(()),
                CEvent::Mouse(m) => app.mouse(m),
                _ => {}
            }
        }
        if app.loaded.elapsed() > Duration::from_secs(2) {
            app.reload();
            app.clamp_selection();
        }
    }
}

/// A time in the local zone, as short as it can be: `HH:MM` today,
/// `MM-DD HH:MM` this year, `YYYY-MM-DD HH:MM` otherwise.
fn short_time(t: Timestamp, now: Timestamp) -> String {
    let tz = jiff::tz::TimeZone::system();
    let (t, now) = (t.to_zoned_datetime(tz.clone()), now.to_zoned_datetime(tz));
    let fmt = if t.date() == now.date() {
        "%H:%M"
    } else if t.year() == now.year() {
        "%m-%d %H:%M"
    } else {
        "%Y-%m-%d %H:%M"
    };
    t.strftime(fmt).to_string()
}

/// How long ago (or until) T is, kubectl style: "45s ago", "15m ago",
/// "3h ago", "2d ago", "in 2h". Past a month it is the date.
fn relative_time(t: Timestamp, now: Timestamp) -> String {
    let secs = now.as_second() - t.as_second();
    let n = secs.unsigned_abs();
    let span = match n {
        0..60 => format!("{n}s"),
        60..3600 => format!("{}m", n / 60),
        3600..86_400 => format!("{}h", n / 3600),
        86_400..2_592_000 => format!("{}d", n / 86_400),
        _ => return short_time(t, now),
    };
    if secs >= 0 {
        format!("{span} ago")
    } else {
        format!("in {span}")
    }
}

const ACCENT: Color = Color::Cyan;
const SELECT_BG: Color = Color::Indexed(236);

fn dim() -> Style {
    Style::new().fg(Color::DarkGray)
}

fn sev_style(s: Severity) -> Style {
    match s {
        Severity::Critical => Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        Severity::Warning => Style::new().fg(Color::Yellow),
        Severity::Info => dim(),
    }
}

fn sev_label(s: Severity) -> &'static str {
    glyph::severity_label(s)
}

fn header_style() -> Style {
    Style::new().add_modifier(Modifier::BOLD | Modifier::DIM)
}

fn select_style() -> Style {
    Style::new().bg(SELECT_BG).add_modifier(Modifier::BOLD)
}

/// A rounded, dimmed frame with a bold title.
fn frame(title: String) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(dim())
        .title(Span::styled(title, Style::new().fg(ACCENT).bold()))
}

/// A source name with its provider glyph in the brand colour. `kind` is
/// looked up in the status map; without a glyph the name stays aligned.
fn source_line(name: &str, status: &BTreeMap<String, SourceStatus>) -> Line<'static> {
    let kind = status.get(name).map(|s| s.kind.as_str());
    match glyph::for_source(name, kind) {
        Some(i) => Line::from(vec![
            Span::styled(
                i.glyph,
                Style::new().fg(Color::Rgb(i.rgb.0, i.rgb.1, i.rgb.2)),
            ),
            Span::raw(format!(" {name}")),
        ]),
        None if glyph::enabled() => Line::raw(format!("  {name}")),
        None => Line::raw(name.to_string()),
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let [header, tabs, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(f.area());

    draw_header(f, app, header);
    let titles: Vec<Line> = ["1 Events", "2 Resources", "3 Windows"]
        .iter()
        .map(|t| Line::from(*t))
        .collect();
    // Tabs pads each title with a space on both sides and puts a one-column
    // divider between them.
    let mut x = tabs.x;
    app.tab_spans = titles
        .iter()
        .zip(TABS)
        .map(|(t, tab)| {
            let end = x + t.width() as u16 + 2;
            let span = (tabs.y, x, end, tab);
            x = end + 1;
            span
        })
        .collect();
    let idx = TABS.iter().position(|t| *t == app.tab).unwrap_or(0);
    f.render_widget(
        Tabs::new(titles)
            .select(idx)
            .style(dim())
            .divider(Span::styled("│", dim()))
            .highlight_style(Style::new().fg(Color::Black).bg(ACCENT).bold()),
        tabs,
    );
    match app.tab {
        Tab::Events => draw_events(f, app, body),
        Tab::Resources => draw_resources(f, app, body),
        Tab::Windows => draw_windows(f, app, body),
    }
    draw_footer(f, app, footer);

    match &app.mode {
        Mode::Detail { scroll } => {
            if let Some(ev) = app.selected_event() {
                draw_detail(f, &ev, app.acks.contains(&ev.id), *scroll, &app.status);
            }
        }
        Mode::Help => draw_help(f),
        _ => {}
    }
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let open: Vec<&Event> = app
        .events
        .iter()
        .filter(|e| !app.acks.contains(&e.id))
        .collect();
    let crit = open
        .iter()
        .filter(|e| e.severity == Severity::Critical)
        .count();
    let warn = open
        .iter()
        .filter(|e| e.severity == Severity::Warning)
        .count();
    let failing = app
        .status
        .values()
        .filter(|s| s.last_error.is_some())
        .count();
    let last = app.status.values().filter_map(|s| s.last_poll).max();
    let mut spans = vec![
        Span::styled(" maoline ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
        Span::raw("  "),
        Span::styled(format!("{crit} critical"), sev_style(Severity::Critical)),
        Span::styled("  ·  ", dim()),
        Span::styled(format!("{warn} warning"), sev_style(Severity::Warning)),
        Span::styled(" open", dim()),
        Span::styled("  ·  ", dim()),
        Span::raw(format!("{} sources", app.status.len())),
    ];
    if failing > 0 {
        spans.push(Span::styled(
            format!(" ({failing} failing)"),
            Style::new().fg(Color::Red),
        ));
    }
    spans.push(Span::styled("  ·  ", dim()));
    if let Some(t) = last {
        spans.push(Span::styled(format!("last poll {}", ago(t)), dim()));
    } else {
        spans.push(Span::styled(
            "no polls yet: start `maoline watch`",
            Style::new().fg(Color::Yellow),
        ));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn ago(t: Timestamp) -> String {
    let s = Timestamp::now().duration_since(t).as_secs();
    match s {
        ..60 => format!("{s}s ago"),
        60..3600 => format!("{}m ago", s / 60),
        3600..86400 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86400),
    }
}

fn draw_events(f: &mut Frame, app: &mut App, area: Rect) {
    let visible = app.visible_events();
    let now = Timestamp::now();
    let rows: Vec<Row> = visible
        .iter()
        .map(|e| {
            let acked = app.acks.contains(&e.id);
            let mut style = Style::new();
            if acked {
                style = style.add_modifier(Modifier::DIM);
            }
            Row::new(vec![
                if acked {
                    Cell::from("✓").style(Style::new().fg(Color::Green))
                } else {
                    Cell::from("●").style(sev_style(e.severity))
                },
                Cell::from(relative_time(e.time(), now)).style(dim()),
                Cell::from(sev_label(e.severity)).style(sev_style(e.severity)),
                Cell::from(source_line(&e.source, &app.status)),
                Cell::from(e.resource_label().to_string()).style(Style::new().fg(ACCENT)),
                Cell::from(e.kind.clone()).style(dim()),
                Cell::from(Line::from(vec![
                    Span::raw(e.summary.clone()),
                    Span::styled(
                        if e.in_maintenance {
                            "  [maintenance]"
                        } else {
                            ""
                        },
                        Style::new().fg(Color::Yellow),
                    ),
                    if acked {
                        Span::styled("  ✓ acked", Style::new().fg(Color::Green))
                    } else {
                        Span::raw("")
                    },
                ])),
            ])
            .style(style)
        })
        .collect();
    let mut title = format!(" events ≥ {}", sev_label(app.min_severity));
    if !app.show_acked {
        title.push_str(", open only");
    }
    if !app.filter.is_empty() {
        title.push_str(&format!(", matching {:?}", app.filter));
    }
    let open = visible.iter().filter(|e| !app.acks.contains(&e.id)).count();
    title.push_str(&format!(" ({open} open, {} acked) ", visible.len() - open));
    let table = Table::new(
        rows,
        [
            Constraint::Length(1),
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(24),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new([
            "", "time", "severity", "source", "resource", "kind", "summary",
        ])
        .style(header_style()),
    )
    .block(frame(title))
    .row_highlight_style(select_style());
    app.table_area = area;
    f.render_stateful_widget(table, area, &mut app.table);
}

fn draw_resources(f: &mut Frame, app: &mut App, area: Rect) {
    // Top border, header and bottom border around one row per source.
    let [sources, resources] = Layout::vertical([
        Constraint::Length(app.status.len() as u16 + 3),
        Constraint::Min(3),
    ])
    .areas(area);
    let rows: Vec<Row> = app
        .status
        .iter()
        .map(|(name, s)| {
            let (state, style) = match (&s.last_error, s.last_ok) {
                (Some(e), _) => (
                    format!("failing ({}x): {e}", s.consecutive_failures),
                    Style::new().fg(Color::Red),
                ),
                (None, Some(t)) => (format!("ok {}", ago(t)), Style::new().fg(Color::Green)),
                (None, None) => ("never polled".into(), dim()),
            };
            Row::new(vec![
                Cell::from(source_line(name, &app.status)),
                Cell::from(s.summary.clone().unwrap_or_default()),
                Cell::from(state).style(style),
            ])
        })
        .collect();
    f.render_widget(
        Table::new(
            rows,
            [
                Constraint::Length(18),
                Constraint::Length(32),
                Constraint::Min(20),
            ],
        )
        .header(Row::new(["source", "watching", "state"]).style(header_style()))
        .block(frame(" sources ".into())),
        sources,
    );
    let rows: Vec<Row> = app
        .resource_rows()
        .into_iter()
        .map(|(src, r)| {
            Row::new(vec![
                Cell::from(source_line(&src, &app.status)),
                Cell::from(r.name).style(Style::new().fg(ACCENT)),
                Cell::from(r.state),
                Cell::from(r.location).style(dim()),
                Cell::from(r.id).style(dim()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(24),
            Constraint::Length(22),
            Constraint::Length(24),
            Constraint::Min(20),
        ],
    )
    .header(Row::new(["source", "name", "state", "location", "id"]).style(header_style()))
    .block(frame(" watched resources ".into()))
    .row_highlight_style(select_style());
    app.table_area = resources;
    f.render_stateful_widget(table, resources, &mut app.table);
}

fn draw_windows(f: &mut Frame, app: &mut App, area: Rect) {
    let now = Timestamp::now();
    let rows: Vec<Row> = app
        .windows
        .iter()
        .map(|e| {
            let (state, style) = if e.is_active(now) {
                ("active", Style::new().fg(Color::Green))
            } else if e.until < now {
                ("ended", dim())
            } else {
                ("pending", Style::new().fg(Color::Yellow))
            };
            Row::new(vec![
                Cell::from(e.id.clone()).style(dim()),
                Cell::from(state).style(style),
                Cell::from(relative_time(e.until, now)),
                Cell::from(e.resource.clone().unwrap_or_else(|| "*".into()))
                    .style(Style::new().fg(ACCENT)),
                Cell::from(if e.kinds.is_empty() {
                    "*".into()
                } else {
                    e.kinds.join(",")
                }),
                Cell::from(e.reason.clone()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(17),
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Min(10),
        ],
    )
    .header(Row::new(["id", "state", "until", "resource", "kinds", "reason"]).style(header_style()))
    .block(frame(" maintenance windows (n: new, d: delete) ".into()))
    .row_highlight_style(select_style());
    app.table_area = area;
    f.render_stateful_widget(table, area, &mut app.table);
}

/// Key hints: the key in the accent colour, its action dimmed.
fn hints(pairs: &[(&'static str, &'static str)]) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    for (i, (key, what)) in pairs.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled("  ·  ", dim()));
        }
        spans.push(Span::styled(*key, Style::new().fg(ACCENT).bold()));
        spans.push(Span::styled(format!(" {what}"), dim()));
    }
    Line::from(spans)
}

fn draw_footer(f: &mut Frame, app: &App, area: Rect) {
    let line = match &app.mode {
        Mode::Search(buf) => Line::from(vec![
            Span::styled(" / ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
            Span::raw(format!(" {buf}")),
            Span::styled("▏", Style::new().fg(ACCENT)),
        ]),
        Mode::NewWindow(buf) => Line::from(vec![
            Span::styled(
                " maintenance for ",
                Style::new().fg(Color::Black).bg(ACCENT).bold(),
            ),
            Span::raw(format!(" {buf}")),
            Span::styled("▏", Style::new().fg(ACCENT)),
            Span::styled(
                "  e.g. 2h resource=web-* kind=instance.* kernel update",
                dim(),
            ),
        ]),
        _ => match &app.message {
            Some((m, t)) if t.elapsed() < Duration::from_secs(4) => {
                Line::styled(format!(" {m}"), Style::new().fg(Color::Yellow))
            }
            _ => hints(&[
                ("q", "quit"),
                ("?", "help"),
                ("tab", "switch"),
                ("enter", "details"),
                ("a", "ack"),
                ("A", "ack all"),
                ("s", "severity"),
                ("u", "open only"),
                ("/", "search"),
                ("n", "new window"),
            ]),
        },
    };
    f.render_widget(Paragraph::new(line), area);
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2));
    let h = h.min(area.height.saturating_sub(2));
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

fn draw_detail(
    f: &mut Frame,
    ev: &Event,
    acked: bool,
    scroll: u16,
    status: &BTreeMap<String, SourceStatus>,
) {
    let area = centered(f.area(), 110, 40);
    let field = |name: &str, value: Vec<Span<'static>>| {
        let mut spans = vec![Span::styled(format!("{name:<9} "), dim())];
        spans.extend(value);
        Line::from(spans)
    };
    let plain = |s: String| vec![Span::raw(s)];
    let mut source = source_line(&ev.source, status).spans;
    if source.len() == 1 {
        // No glyph: drop the alignment padding.
        source = vec![Span::raw(ev.source.clone())];
    }
    let mut lines = vec![
        Line::from(Span::styled(ev.summary.clone(), sev_style(ev.severity))),
        Line::raw(""),
        field("id", plain(ev.id.clone())),
        field("kind", plain(ev.kind.clone())),
        field(
            "severity",
            vec![
                Span::styled(sev_label(ev.severity), sev_style(ev.severity)),
                Span::styled(
                    if ev.in_maintenance {
                        " (maintenance)"
                    } else {
                        ""
                    },
                    dim(),
                ),
            ],
        ),
        field("source", source),
        field(
            "resource",
            plain(format!(
                "{} {}",
                ev.resource_name.as_deref().unwrap_or(""),
                ev.resource_id.as_deref().unwrap_or("")
            )),
        ),
        field(
            "actor",
            plain(format!(
                "{}{}",
                ev.actor.as_deref().unwrap_or("-"),
                if ev.trusted_actor { " (trusted)" } else { "" }
            )),
        ),
        field(
            "occurred",
            plain(ev.occurred_at.map_or("-".into(), |t| t.to_string())),
        ),
        field("observed", plain(ev.observed_at.to_string())),
        field(
            "status",
            vec![if acked {
                Span::styled("acknowledged", Style::new().fg(Color::Green))
            } else {
                Span::styled("open", Style::new().fg(Color::Yellow))
            }],
        ),
        Line::raw(""),
    ];
    for a in &ev.actions {
        let (mark, style) = if a.ok {
            ("✓", Style::new().fg(Color::Green))
        } else {
            ("✗", Style::new().fg(Color::Red))
        };
        let mut spans = vec![
            Span::styled(format!("{mark} "), style),
            Span::styled(format!("{} ", a.rule), Style::new().bold()),
            Span::styled(format!("{} ", a.action), Style::new().fg(ACCENT)),
            Span::raw(a.detail.clone()),
        ];
        if let Some(e) = &a.error {
            spans.push(Span::styled(format!(" ({e})"), Style::new().fg(Color::Red)));
        }
        lines.push(Line::from(spans));
    }
    if !ev.actions.is_empty() {
        lines.push(Line::raw(""));
    }
    if !ev.details.is_null() {
        let pretty = serde_json::to_string_pretty(&ev.details).unwrap_or_default();
        lines.extend(pretty.lines().map(|l| Line::raw(l.to_string())));
    }
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0))
            .block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(ACCENT))
                    .title(Span::styled(" event ", Style::new().bold()))
                    .title_bottom(Line::styled(
                        " a ack · j/k scroll · any other key closes ",
                        dim(),
                    )),
            ),
        area,
    );
}

fn draw_help(f: &mut Frame) {
    let area = centered(f.area(), 70, 27);
    let keys: [(&str, &str); 14] = [
        ("tab, h/l, 1-3", "switch between Events, Resources, Windows"),
        ("j/k, ↑/↓", "move; g/G first/last; PgUp/PgDn"),
        ("enter", "event details (raw provider data)"),
        ("a", "acknowledge / reopen the event"),
        ("A", "acknowledge every event shown"),
        ("s", "cycle the minimum severity"),
        ("u", "toggle open only (the default) / all events"),
        ("/", "search; c clears every filter"),
        ("n", "new maintenance window: DURATION [resource=GLOB]"),
        ("", "[kind=GLOB] [reason], e.g. 2h kind=guest.* reboot"),
        ("d", "delete the selected maintenance window"),
        ("r", "reload now (it reloads every 2 seconds)"),
        ("mouse", "click a tab or a row, click the selected event to"),
        ("", "open it; the wheel scrolls; a click closes popups"),
    ];
    let key_style = Style::new().fg(ACCENT).bold();
    let mut lines: Vec<Line> = keys
        .iter()
        .map(|(k, d)| {
            Line::from(vec![
                Span::styled(format!(" {k:<15}"), key_style),
                Span::raw(*d),
            ])
        })
        .collect();
    lines.push(Line::from(vec![
        Span::styled(format!(" {:<15}", "q, esc"), key_style),
        Span::raw("quit"),
    ]));
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        " The TUI only reads what `maoline watch` records; it does not",
        dim(),
    ));
    lines.push(Line::styled(" poll the clouds itself.", dim()));
    f.render_widget(Clear, area);
    f.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(ACCENT))
                .title(Span::styled(" maoline · keys ", Style::new().bold()))
                .title_bottom(Line::styled(" any key closes ", dim())),
        ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn buffer_text(t: &Terminal<TestBackend>) -> String {
        t.backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    #[test]
    fn renders_every_tab_and_popup() {
        let dir = std::env::temp_dir().join(format!("maoline-tui-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        store
            .append_events(&[
                Event::new(
                    "prod",
                    "instance.action",
                    Severity::Critical,
                    "1",
                    "live-migration on web-01".into(),
                )
                .resource("id-1", Some("web-01"))
                .details(serde_json::json!({"action": "live-migration"})),
                Event::new(
                    "guest",
                    "guest.reboot",
                    Severity::Info,
                    "2",
                    "rebooted".into(),
                ),
            ])
            .unwrap();
        let mut app = App::new(store);
        let mut term = Terminal::new(TestBackend::new(140, 30)).unwrap();
        term.draw(|f| draw(f, &mut app)).unwrap();
        let text = buffer_text(&term);
        assert!(text.contains("live-migration on web-01"));
        assert!(text.contains("1 critical"));

        // Newest first: the critical event is the second row.
        app.key(KeyEvent::from(KeyCode::Char('j')));
        app.key(KeyEvent::from(KeyCode::Enter));
        term.draw(|f| draw(f, &mut app)).unwrap();
        assert!(buffer_text(&term).contains("\"action\": \"live-migration\""));
        app.key(KeyEvent::from(KeyCode::Char('a')));
        app.key(KeyEvent::from(KeyCode::Esc));
        assert_eq!(app.acks.len(), 1);

        for c in ['2', '3', '?'] {
            app.key(KeyEvent::from(KeyCode::Char(c)));
            term.draw(|f| draw(f, &mut app)).unwrap();
        }
        app.key(KeyEvent::from(KeyCode::Esc));
        app.key(KeyEvent::from(KeyCode::Char('n')));
        for c in "1h kind=guest.* test run".chars() {
            app.key(KeyEvent::from(KeyCode::Char(c)));
        }
        term.draw(|f| draw(f, &mut app)).unwrap();
        app.key(KeyEvent::from(KeyCode::Enter));
        assert_eq!(app.windows.len(), 1);
        assert_eq!(app.windows[0].kinds, vec!["guest.*".to_string()]);
        // A tiny terminal must not panic.
        let mut small = Terminal::new(TestBackend::new(20, 5)).unwrap();
        small.draw(|f| draw(f, &mut app)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn mouse_at(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        }
    }

    #[test]
    fn short_times() {
        let now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
        let today = short_time("2026-06-15T11:00:00Z".parse().unwrap(), now);
        let earlier = short_time("2026-03-01T11:00:00Z".parse().unwrap(), now);
        let old = short_time("2024-03-01T11:00:00Z".parse().unwrap(), now);
        assert_eq!(today.len(), 5, "{today}");
        assert_eq!(earlier.len(), 11, "{earlier}");
        assert_eq!(old.len(), 16, "{old}");
        let ago = |s: &str| relative_time(s.parse().unwrap(), now);
        assert_eq!(ago("2026-06-15T11:59:15Z"), "45s ago");
        assert_eq!(ago("2026-06-15T11:45:00Z"), "15m ago");
        assert_eq!(ago("2026-06-15T09:00:00Z"), "3h ago");
        assert_eq!(ago("2026-06-13T12:00:00Z"), "2d ago");
        assert_eq!(ago("2026-06-15T14:00:00Z"), "in 2h");
        assert_eq!(ago("2026-03-01T11:00:00Z").len(), 11);
    }

    #[test]
    fn mouse_and_acked_marker() {
        let dir = std::env::temp_dir().join(format!("maoline-tui-mouse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        store
            .append_events(&[
                Event::new("prod", "a.one", Severity::Warning, "1", "first".into()),
                Event::new("prod", "a.two", Severity::Warning, "2", "second".into()),
            ])
            .unwrap();
        let mut app = App::new(store);
        let mut term = Terminal::new(TestBackend::new(140, 30)).unwrap();
        term.draw(|f| draw(f, &mut app)).unwrap();
        let click = MouseEventKind::Down(MouseButton::Left);

        // Body starts at row 2: border, header, then the rows.
        app.mouse(mouse_at(click, 10, 5));
        assert_eq!(app.table.selected(), Some(1));
        app.mouse(mouse_at(click, 10, 5));
        assert!(matches!(app.mode, Mode::Detail { .. }));
        app.mouse(mouse_at(MouseEventKind::ScrollDown, 10, 5));
        assert!(matches!(app.mode, Mode::Detail { scroll: 3 }));
        app.mouse(mouse_at(click, 0, 0));
        assert!(matches!(app.mode, Mode::Normal));
        app.mouse(mouse_at(MouseEventKind::ScrollUp, 10, 5));
        assert_eq!(app.table.selected(), Some(0));

        app.key(KeyEvent::from(KeyCode::Char('a')));
        // Open only is the default: `u` brings the acknowledged one back.
        term.draw(|f| draw(f, &mut app)).unwrap();
        assert!(!buffer_text(&term).contains("✓ acked"));
        app.key(KeyEvent::from(KeyCode::Char('u')));
        term.draw(|f| draw(f, &mut app)).unwrap();
        let text = buffer_text(&term);
        assert!(text.contains("✓ acked"), "{text}");
        assert!(text.contains("1 open, 1 acked"));

        // "1 Events" spans columns 0..10, "2 Resources" starts after the divider.
        app.mouse(mouse_at(click, 13, 1));
        assert!(app.tab == Tab::Resources);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
