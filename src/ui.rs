use std::{
    cmp::Reverse,
    io::{self, Stdout},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use chrono::{Local, TimeZone};
use crossbeam_channel::{Receiver, bounded};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use netwatch_rs::{
    capture::{
        BufferLimits, CaptureWorker, CapturedPacket, DEFAULT_FLOW_BUFFER_MIB,
        DEFAULT_TOTAL_BUFFER_MIB, DeviceInfo, MIB, PacketBuffer, RowCapture, list_devices,
    },
    enrichment::{ProcessResolver, local_mac_addresses},
    flow::{FlowTable, FlowView},
    model::{FlowKey, display_port},
    packet::LocalIdentity,
    persistence::Database,
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction as LayoutDirection, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap},
};

const HISTORY_SECONDS: i64 = 24 * 60 * 60;
const RECENTLY_ACTIVE_MS: i64 = 15_000;
const CAPTURE_CHANNEL_PACKETS: usize = 4_096;

type Tui = Terminal<CrosstermBackend<Stdout>>;

pub fn run(data_dir: &Path) -> Result<(), String> {
    let Some(buffer_limits) = parse_cli(std::env::args().skip(1))? else {
        println!("{}", usage());
        return Ok(());
    };
    let devices = list_devices()?;
    if devices.is_empty() {
        return Err("no packet-capture interfaces were found".to_owned());
    }
    let mut terminal = TerminalSession::new()?;
    let mut app = App::new(devices, data_dir, buffer_limits)?;
    let result = app.run(terminal.terminal_mut());
    app.shutdown();
    result
}

struct TerminalSession {
    terminal: Tui,
}

impl TerminalSession {
    fn new() -> Result<Self, String> {
        enable_raw_mode()
            .map_err(|error| format!("could not enable terminal raw mode: {error}"))?;
        let mut stdout = io::stdout();
        if let Err(error) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(format!("could not enter alternate screen: {error}"));
        }
        let backend = CrosstermBackend::new(stdout);
        let terminal = match Terminal::new(backend) {
            Ok(terminal) => terminal,
            Err(error) => {
                let _ = disable_raw_mode();
                let _ = execute!(io::stdout(), LeaveAlternateScreen);
                return Err(format!("could not initialize terminal: {error}"));
            }
        };
        Ok(Self { terminal })
    }

    fn terminal_mut(&mut self) -> &mut Tui {
        &mut self.terminal
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Screen {
    Interfaces,
    Dashboard,
}

#[derive(Clone, Copy, Debug)]
enum SortMode {
    Newest,
    LastSeen,
    Minute,
    Hour,
    Day,
    Remote,
}

impl SortMode {
    fn next(self) -> Self {
        match self {
            Self::Newest => Self::LastSeen,
            Self::LastSeen => Self::Minute,
            Self::Minute => Self::Hour,
            Self::Hour => Self::Day,
            Self::Day => Self::Remote,
            Self::Remote => Self::Newest,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Newest => "newest first",
            Self::LastSeen => "last seen",
            Self::Minute => "1 minute",
            Self::Hour => "1 hour",
            Self::Day => "24 hours",
            Self::Remote => "remote",
        }
    }
}

struct App {
    screen: Screen,
    devices: Vec<DeviceInfo>,
    checked: Vec<bool>,
    interface_cursor: usize,
    receiver: Option<Receiver<CapturedPacket>>,
    workers: Vec<CaptureWorker>,
    packet_buffer: PacketBuffer,
    row_capture: Option<RowCapture>,
    flow_table: FlowTable,
    database: Database,
    process_resolver: ProcessResolver,
    views: Vec<FlowView>,
    table_state: TableState,
    filter: String,
    editing_filter: bool,
    sort_mode: SortMode,
    data_dir: PathBuf,
    status: String,
    last_enrichment: Instant,
    last_flush: Instant,
}

impl App {
    fn new(
        devices: Vec<DeviceInfo>,
        data_dir: &Path,
        buffer_limits: BufferLimits,
    ) -> Result<Self, String> {
        let checked = devices.iter().map(|device| device.is_default).collect();
        let database = Database::open(&data_dir.join("netwatch.db"))?;
        let now_ms = Local::now().timestamp_millis();
        let mut flow_table = FlowTable::default();
        flow_table.restore(
            database.load(now_ms.div_euclid(1_000) - HISTORY_SECONDS)?,
            now_ms,
        );
        let app = Self {
            screen: Screen::Interfaces,
            devices,
            checked,
            interface_cursor: 0,
            receiver: None,
            workers: Vec::new(),
            packet_buffer: PacketBuffer::new(buffer_limits),
            row_capture: None,
            flow_table,
            database,
            process_resolver: ProcessResolver::default(),
            views: Vec::new(),
            table_state: TableState::default().with_selected(Some(0)),
            filter: String::new(),
            editing_filter: false,
            sort_mode: SortMode::Newest,
            data_dir: data_dir.to_owned(),
            status: "Choose one or more interfaces, then press Enter".to_owned(),
            last_enrichment: Instant::now(),
            last_flush: Instant::now(),
        };
        Ok(app)
    }

    fn run(&mut self, terminal: &mut Tui) -> Result<(), String> {
        loop {
            if self.screen == Screen::Dashboard {
                self.update();
            }
            terminal
                .draw(|frame| self.render(frame))
                .map_err(|error| format!("could not draw terminal UI: {error}"))?;
            if event::poll(Duration::from_millis(75))
                .map_err(|error| format!("could not poll terminal: {error}"))?
            {
                let event = event::read()
                    .map_err(|error| format!("could not read terminal event: {error}"))?;
                if let Event::Key(key) = event
                    && self.handle_key(key)?
                {
                    return Ok(());
                }
            }
        }
    }

    fn start_monitoring(&mut self) -> Result<(), String> {
        let selected: Vec<DeviceInfo> = self
            .devices
            .iter()
            .zip(&self.checked)
            .filter(|(_, checked)| **checked)
            .map(|(device, _)| device.clone())
            .collect();
        if selected.is_empty() {
            self.status = "Select at least one interface".to_owned();
            return Ok(());
        }
        let ips = selected
            .iter()
            .flat_map(|device| device.addresses.iter().copied())
            .collect::<Vec<_>>();
        let identity = LocalIdentity::new(ips, local_mac_addresses());
        let (sender, receiver) = bounded(CAPTURE_CHANNEL_PACKETS);
        self.workers = selected
            .into_iter()
            .map(|device| CaptureWorker::start(device, identity.clone(), sender.clone()))
            .collect();
        drop(sender);
        self.receiver = Some(receiver);
        self.screen = Screen::Dashboard;
        self.status = "Monitoring started".to_owned();
        Ok(())
    }

    fn update(&mut self) {
        let selected_key = self.selected_view().map(|view| view.key.clone());
        let packets = self
            .receiver
            .as_ref()
            .map(|receiver| receiver.try_iter().take(20_000).collect::<Vec<_>>())
            .unwrap_or_default();
        for packet in packets {
            self.record_packet(packet);
        }
        if self.last_enrichment.elapsed() >= Duration::from_secs(2) {
            match self.process_resolver.snapshot() {
                Ok(snapshot) => self.flow_table.apply_processes(&snapshot),
                Err(error) => self.status = error,
            }
            self.last_enrichment = Instant::now();
        }
        if self.last_flush.elapsed() >= Duration::from_secs(15) {
            if let Err(error) = self.flush_history(false) {
                self.status = error;
            }
            self.last_flush = Instant::now();
        }
        let now_ms = Local::now().timestamp_millis();
        self.views = self.flow_table.views(now_ms);
        self.views.retain(|view| view.matches_filter(&self.filter));
        match self.sort_mode {
            SortMode::Newest => self.views.sort_by_key(|view| Reverse(view.order)),
            SortMode::LastSeen => self.views.sort_by_key(|view| Reverse(view.last_seen_ms)),
            SortMode::Minute => self
                .views
                .sort_by_key(|view| Reverse(view.minute.total_bytes())),
            SortMode::Hour => self
                .views
                .sort_by_key(|view| Reverse(view.hour.total_bytes())),
            SortMode::Day => self
                .views
                .sort_by_key(|view| Reverse(view.day.total_bytes())),
            SortMode::Remote => self
                .views
                .sort_by_key(|view| view.key.remote_address.to_string()),
        }
        let selected = selection_after_refresh(
            &self.views,
            selected_key.as_ref(),
            self.table_state.selected(),
        );
        self.table_state.select(selected);
    }

    fn record_packet(&mut self, packet: CapturedPacket) {
        if let Some(capture) = &mut self.row_capture
            && let Err(error) = capture.record(&packet)
        {
            self.status = format!("Row capture failed: {error}");
        }
        self.flow_table.record(packet.event.clone());
        self.packet_buffer.record(packet);
    }

    fn handle_key(&mut self, key: KeyEvent) -> Result<bool, String> {
        if key.kind == KeyEventKind::Release {
            return Ok(false);
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Ok(true);
        }
        if self.screen == Screen::Interfaces {
            return self.handle_interface_key(key);
        }
        if self.editing_filter {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.editing_filter = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(character) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.filter.push(character)
                }
                _ => {}
            }
            return Ok(false);
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Ok(true),
            KeyCode::Up | KeyCode::Char('k') => {
                self.select_previous();
                Ok(false)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.select_next();
                Ok(false)
            }
            KeyCode::Char('f') | KeyCode::Char('/') => {
                self.editing_filter = true;
                Ok(false)
            }
            KeyCode::Char('s') => {
                self.sort_mode = self.sort_mode.next();
                self.status = format!("Sorted by {}", self.sort_mode.label());
                Ok(false)
            }
            KeyCode::Char('c') => {
                self.start_row_capture();
                Ok(false)
            }
            KeyCode::Char('x') => {
                self.stop_row_capture();
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn handle_interface_key(&mut self, key: KeyEvent) -> Result<bool, String> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Ok(true),
            KeyCode::Up | KeyCode::Char('k') => {
                self.interface_cursor = self.interface_cursor.saturating_sub(1);
                Ok(false)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.interface_cursor =
                    (self.interface_cursor + 1).min(self.devices.len().saturating_sub(1));
                Ok(false)
            }
            KeyCode::Char(' ') => {
                if let Some(checked) = self.checked.get_mut(self.interface_cursor) {
                    *checked = !*checked;
                }
                Ok(false)
            }
            KeyCode::Enter => {
                self.start_monitoring()?;
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    fn select_previous(&mut self) {
        let current = self.table_state.selected().unwrap_or_default();
        self.table_state.select(Some(current.saturating_sub(1)));
    }

    fn select_next(&mut self) {
        if self.views.is_empty() {
            return;
        }
        let current = self.table_state.selected().unwrap_or_default();
        self.table_state
            .select(Some((current + 1).min(self.views.len() - 1)));
    }

    fn start_row_capture(&mut self) {
        if self.row_capture.is_some() {
            self.status = "A row capture is already active; press x to stop it".to_owned();
            return;
        }
        let Some(view) = self.selected_view() else {
            self.status = "Select a flow before starting a capture".to_owned();
            return;
        };
        let key = view.key.clone();
        let buffered = self.packet_buffer.snapshot(&key);
        match RowCapture::start(key, &self.data_dir.join("captures"), &buffered) {
            Ok(capture) => {
                let stats = capture.stats();
                self.status = format!(
                    "Capture started with {} buffered packets ({}); appending live packets to {}",
                    stats.packets,
                    human_bytes(stats.bytes),
                    capture.path.display()
                );
                self.row_capture = Some(capture);
            }
            Err(error) => self.status = error,
        }
    }

    fn stop_row_capture(&mut self) {
        let Some(mut capture) = self.row_capture.take() else {
            self.status = "No per-row capture is active".to_owned();
            return;
        };
        capture.stop();
        let stats = capture.stats();
        self.status = stats.error.map_or_else(
            || {
                format!(
                    "Saved {} packets ({}) to {}",
                    stats.packets,
                    human_bytes(stats.bytes),
                    capture.path.display()
                )
            },
            |error| format!("Row capture failed: {error}"),
        );
    }

    fn selected_view(&self) -> Option<&FlowView> {
        self.table_state
            .selected()
            .and_then(|index| self.views.get(index))
    }

    fn flush_history(&mut self, all: bool) -> Result<(), String> {
        if all {
            self.flow_table.mark_current_buckets_dirty();
        }
        let buckets = self.flow_table.take_dirty();
        let cutoff = Local::now().timestamp() - HISTORY_SECONDS;
        if let Err(error) = self.database.flush(&buckets, cutoff) {
            self.flow_table.requeue(&buckets);
            return Err(error);
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        self.stop_row_capture_if_active();
        for worker in &mut self.workers {
            worker.stop();
        }
        let packets = self
            .receiver
            .as_ref()
            .map(|receiver| receiver.try_iter().collect::<Vec<_>>())
            .unwrap_or_default();
        for packet in packets {
            self.record_packet(packet);
        }
        let _ = self.flush_history(true);
    }

    fn stop_row_capture_if_active(&mut self) {
        if let Some(mut capture) = self.row_capture.take() {
            capture.stop();
        }
    }

    fn render(&mut self, frame: &mut Frame) {
        match self.screen {
            Screen::Interfaces => self.render_interfaces(frame),
            Screen::Dashboard => self.render_dashboard(frame),
        }
    }

    fn render_interfaces(&self, frame: &mut Frame) {
        let area = centered_rect(80, 80, frame.area());
        let rows = self.devices.iter().enumerate().map(|(index, device)| {
            let marker = if self.checked[index] { "[x]" } else { "[ ]" };
            let default = if device.is_default { " (default)" } else { "" };
            let addresses = device
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let style = if index == self.interface_cursor {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(marker),
                Cell::from(format!("{}{default}", device.name)),
                Cell::from(device.description.clone().unwrap_or_default()),
                Cell::from(addresses),
            ])
            .style(style)
        });
        let table = Table::new(
            rows,
            [
                Constraint::Length(4),
                Constraint::Percentage(25),
                Constraint::Percentage(30),
                Constraint::Percentage(45),
            ],
        )
        .header(
            Row::new(["", "INTERFACE", "DESCRIPTION", "ADDRESSES"]).style(
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            ),
        )
        .block(
            Block::default()
                .title(" netwatch-rs · choose capture interfaces ")
                .borders(Borders::ALL),
        );
        frame.render_widget(table, area);
        let help = Rect::new(area.x, area.bottom().saturating_add(1), area.width, 1);
        frame.render_widget(
            Paragraph::new("↑/↓ move · Space toggle · Enter start · q quit")
                .style(Style::default().fg(Color::DarkGray)),
            help,
        );
    }

    fn render_dashboard(&mut self, frame: &mut Frame) {
        let chunks = Layout::default()
            .direction(LayoutDirection::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(8),
                Constraint::Length(7),
                Constraint::Length(2),
            ])
            .split(frame.area());
        self.render_status(frame, chunks[0]);
        self.render_flow_table(frame, chunks[1]);
        self.render_details(frame, chunks[2]);
        self.render_footer(frame, chunks[3]);
    }

    fn render_status(&self, frame: &mut Frame, area: Rect) {
        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut dropped = 0u64;
        let mut interfaces = Vec::new();
        let mut errors = Vec::new();
        for worker in &self.workers {
            let stats = worker.stats();
            packets += stats.packets;
            bytes += stats.bytes;
            dropped += stats.user_dropped + stats.kernel_dropped + stats.interface_dropped;
            interfaces.push(worker.interface());
            if let Some(error) = stats.error {
                errors.push(error);
            }
        }
        let eviction_note = if self.packet_buffer.evicted_flows() == 0 {
            String::new()
        } else {
            format!(" · {} buffers evicted", self.packet_buffer.evicted_flows())
        };
        let title = format!(
            " netwatch-rs · {} · {} packets · {} · buffer {}/{}{} · {} dropped ",
            interfaces.join(", "),
            packets,
            human_bytes(bytes),
            human_bytes(self.packet_buffer.total_stats().bytes as u64),
            human_bytes(self.packet_buffer.limits().total_bytes as u64),
            eviction_note,
            dropped
        );
        let message = if errors.is_empty() {
            self.status.clone()
        } else {
            errors.join(" | ")
        };
        frame.render_widget(
            Paragraph::new(message)
                .block(Block::default().title(title).borders(Borders::ALL))
                .style(if dropped > 0 || !errors.is_empty() {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default().fg(Color::Green)
                }),
            area,
        );
    }

    fn render_flow_table(&mut self, frame: &mut Frame, area: Rect) {
        let wide = area.width >= 150;
        let medium = area.width >= 100;
        let header_style = Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD);
        let (headers, widths): (Vec<&str>, Vec<Constraint>) = if wide {
            (
                vec![
                    "DIR",
                    "PROTO",
                    "PROCESS",
                    "HOSTNAME",
                    "REMOTE IP",
                    "LPORT",
                    "RPORT",
                    "FIRST",
                    "LAST",
                    "1m TX",
                    "1m RX",
                    "1h TX",
                    "1h RX",
                    "24h TX",
                    "24h RX",
                ],
                vec![6, 7, 14, 20, 23, 6, 6, 9, 9, 9, 9, 9, 9, 9, 9]
                    .into_iter()
                    .map(Constraint::Length)
                    .collect(),
            )
        } else if medium {
            (
                vec![
                    "DIR",
                    "PROTO",
                    "PROCESS",
                    "HOST / REMOTE",
                    "LPORT",
                    "RPORT",
                    "LAST",
                    "1m TX",
                    "1m RX",
                    "1h TX",
                    "1h RX",
                ],
                vec![6, 7, 14, 30, 6, 6, 9, 9, 9, 9, 9]
                    .into_iter()
                    .map(Constraint::Length)
                    .collect(),
            )
        } else {
            (
                vec![
                    "DIR",
                    "PROTO",
                    "HOST / REMOTE",
                    "RPORT",
                    "LAST",
                    "1m TX",
                    "1m RX",
                ],
                vec![6, 7, 28, 6, 9, 9, 9]
                    .into_iter()
                    .map(Constraint::Length)
                    .collect(),
            )
        };
        let now_ms = Local::now().timestamp_millis();
        let rows = self.views.iter().map(|view| {
            let host = view
                .hostname
                .clone()
                .unwrap_or_else(|| view.key.remote_address.to_string());
            let process = view.process.as_deref().unwrap_or("-");
            let process = view
                .pid
                .map_or_else(|| process.to_owned(), |pid| format!("{process} ({pid})"));
            let values = if wide {
                vec![
                    view.direction.glyph().to_owned(),
                    view.key.protocol.to_string(),
                    process,
                    view.hostname.clone().unwrap_or_else(|| "-".to_owned()),
                    view.key.remote_address.to_string(),
                    display_port(view.key.local_port),
                    display_port(view.key.remote_port),
                    format_time(view.first_seen_ms),
                    format_time(view.last_seen_ms),
                    human_bytes(view.minute.tx_bytes),
                    human_bytes(view.minute.rx_bytes),
                    human_bytes(view.hour.tx_bytes),
                    human_bytes(view.hour.rx_bytes),
                    human_bytes(view.day.tx_bytes),
                    human_bytes(view.day.rx_bytes),
                ]
            } else if medium {
                vec![
                    view.direction.glyph().to_owned(),
                    view.key.protocol.to_string(),
                    process,
                    host,
                    display_port(view.key.local_port),
                    display_port(view.key.remote_port),
                    format_time(view.last_seen_ms),
                    human_bytes(view.minute.tx_bytes),
                    human_bytes(view.minute.rx_bytes),
                    human_bytes(view.hour.tx_bytes),
                    human_bytes(view.hour.rx_bytes),
                ]
            } else {
                vec![
                    view.direction.glyph().to_owned(),
                    view.key.protocol.to_string(),
                    host,
                    display_port(view.key.remote_port),
                    format_time(view.last_seen_ms),
                    human_bytes(view.minute.tx_bytes),
                    human_bytes(view.minute.rx_bytes),
                ]
            };
            let recently_active = now_ms.saturating_sub(view.last_seen_ms) <= RECENTLY_ACTIVE_MS;
            let style = if recently_active {
                match view.direction {
                    netwatch_rs::model::Direction::Outbound => Style::default().fg(Color::Cyan),
                    netwatch_rs::model::Direction::Inbound => Style::default().fg(Color::Green),
                    netwatch_rs::model::Direction::Bidirectional => {
                        Style::default().fg(Color::White)
                    }
                    netwatch_rs::model::Direction::Local => Style::default().fg(Color::Magenta),
                    netwatch_rs::model::Direction::Unknown => Style::default().fg(Color::DarkGray),
                }
            } else {
                Style::default().fg(Color::DarkGray)
            };
            Row::new(values).style(style)
        });
        let title = format!(
            " flows: {} · sort: {} · filter: {} ",
            self.views.len(),
            self.sort_mode.label(),
            if self.filter.is_empty() {
                "none"
            } else {
                &self.filter
            }
        );
        let table = Table::new(rows, widths)
            .header(Row::new(headers).style(header_style))
            .block(Block::default().title(title).borders(Borders::ALL))
            .row_highlight_style(
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("› ");
        frame.render_stateful_widget(table, area, &mut self.table_state);
    }

    fn render_details(&self, frame: &mut Frame, area: Rect) {
        let lines = if let Some(view) = self.selected_view() {
            let buffered = self.packet_buffer.flow_stats(&view.key);
            let capture = self.row_capture.as_ref().map_or_else(
                || "inactive".to_owned(),
                |capture| {
                    let stats = capture.stats();
                    let buffered = capture.buffered_stats();
                    if let Some(error) = stats.error {
                        format!("ERROR · {error} · {}", capture.path.display())
                    } else {
                        format!(
                            "{} · {} packets · {} · history {} / {} · {}",
                            if capture.is_running() {
                                "ACTIVE"
                            } else {
                                "FINISHED"
                            },
                            stats.packets,
                            human_bytes(stats.bytes),
                            buffered.0,
                            human_bytes(buffered.1),
                            capture.path.display()
                        )
                    }
                },
            );
            vec![
                Line::from(vec![
                    Span::styled("Flow  ", Style::default().fg(Color::Yellow)),
                    Span::raw(format!(
                        "{}:{}  ⇄  {}:{}  [{} on {}]",
                        view.key.local_address,
                        display_port(view.key.local_port),
                        view.key.remote_address,
                        display_port(view.key.remote_port),
                        view.key.protocol,
                        view.key.interface
                    )),
                ]),
                Line::from(format!(
                    "Name  {}    Process  {}    PID  {}",
                    view.hostname.as_deref().unwrap_or("unknown"),
                    view.process.as_deref().unwrap_or("unknown"),
                    view.pid
                        .map_or_else(|| "-".to_owned(), |pid| pid.to_string())
                )),
                Line::from(format!(
                    "1m    TX {} / RX {}    1h TX {} / RX {}    24h TX {} / RX {}",
                    human_bytes(view.minute.tx_bytes),
                    human_bytes(view.minute.rx_bytes),
                    human_bytes(view.hour.tx_bytes),
                    human_bytes(view.hour.rx_bytes),
                    human_bytes(view.day.tx_bytes),
                    human_bytes(view.day.rx_bytes)
                )),
                Line::from(format!(
                    "Buffer  {} packets · {} / {} per-flow limit",
                    buffered.packets,
                    human_bytes(buffered.bytes as u64),
                    human_bytes(self.packet_buffer.limits().per_flow_bytes as u64)
                )),
                Line::from(format!("Row capture  {capture}")),
            ]
        } else {
            vec![Line::from(
                "No matching flows yet. Generate some traffic or change the filter.",
            )]
        };
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: true }).block(
                Block::default()
                    .title(" selected flow ")
                    .borders(Borders::ALL),
            ),
            area,
        );
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let text = if self.editing_filter {
            format!("Filter: {}▌  (Enter/Esc finishes)", self.filter)
        } else {
            "↑/↓ select · f filter · s sort · c capture selected row · x stop capture · q quit"
                .to_owned()
        };
        frame.render_widget(
            Paragraph::new(text).style(Style::default().fg(Color::DarkGray)),
            area,
        );
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(LayoutDirection::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(LayoutDirection::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn selection_after_refresh(
    views: &[FlowView],
    selected_key: Option<&FlowKey>,
    previous_index: Option<usize>,
) -> Option<usize> {
    selected_key
        .and_then(|key| views.iter().position(|view| &view.key == key))
        .or_else(|| {
            (!views.is_empty()).then(|| previous_index.unwrap_or_default().min(views.len() - 1))
        })
}

fn parse_cli<I, S>(arguments: I) -> Result<Option<BufferLimits>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut flow_mib = DEFAULT_FLOW_BUFFER_MIB;
    let mut total_mib = DEFAULT_TOTAL_BUFFER_MIB;
    let mut arguments = arguments.into_iter().map(Into::into).peekable();

    while let Some(argument) = arguments.next() {
        if matches!(argument.as_str(), "-h" | "--help") {
            return Ok(None);
        }
        let (name, inline_value) = argument
            .split_once('=')
            .map_or((argument.as_str(), None), |(name, value)| {
                (name, Some(value.to_owned()))
            });
        let value = match name {
            "--flow-buffer-mib" | "--total-buffer-mib" => inline_value
                .or_else(|| arguments.next())
                .ok_or_else(|| format!("{name} requires a positive whole-number value"))?,
            _ => {
                return Err(format!("unknown option `{argument}`\n\n{}", usage()));
            }
        };
        let parsed = value.parse::<usize>().map_err(|_| {
            format!("invalid value `{value}` for {name}; use a positive whole number")
        })?;
        if parsed == 0 || parsed.checked_mul(MIB).is_none() {
            return Err(format!(
                "invalid value `{value}` for {name}; use a positive whole number"
            ));
        }
        match name {
            "--flow-buffer-mib" => flow_mib = parsed,
            "--total-buffer-mib" => total_mib = parsed,
            _ => unreachable!(),
        }
    }

    if total_mib < flow_mib {
        return Err(format!(
            "--total-buffer-mib ({total_mib}) must be at least --flow-buffer-mib ({flow_mib})"
        ));
    }
    Ok(Some(BufferLimits {
        per_flow_bytes: flow_mib * MIB,
        total_bytes: total_mib * MIB,
    }))
}

fn usage() -> &'static str {
    "netwatch-rs\n\nUsage:\n  netwatch-rs [--flow-buffer-mib N] [--total-buffer-mib N]\n\nOptions:\n  --flow-buffer-mib N   Retrospective packet memory per flow (default: 1)\n  --total-buffer-mib N  Maximum retrospective packet memory (default: 256)\n  -h, --help            Show this help"
}

fn format_time(timestamp_ms: i64) -> String {
    Local
        .timestamp_millis_opt(timestamp_ms)
        .single()
        .map(|value| value.format("%H:%M:%S").to_string())
        .unwrap_or_else(|| "-".to_owned())
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else if value >= 100.0 {
        format!("{value:.0}{}", UNITS[unit])
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_counts_compactly() {
        assert_eq!(human_bytes(999), "999B");
        assert_eq!(human_bytes(1_536), "1.5KiB");
    }

    #[test]
    fn parses_buffer_limits_and_rejects_an_impossible_total() {
        let limits = parse_cli(["--flow-buffer-mib", "2", "--total-buffer-mib=64"])
            .unwrap()
            .unwrap();
        assert_eq!(limits.per_flow_bytes, 2 * MIB);
        assert_eq!(limits.total_bytes, 64 * MIB);

        let error = parse_cli(["--flow-buffer-mib", "4", "--total-buffer-mib", "2"]).unwrap_err();
        assert!(error.contains("must be at least"));
    }

    #[test]
    fn selection_follows_the_same_flow_after_a_new_row_is_inserted() {
        let mut table = FlowTable::default();
        let first = test_event("198.51.100.1", 1_000);
        let selected_key = first.event.key.clone();
        table.record(first.event);
        let second = test_event("203.0.113.2", 2_000);
        table.record(second.event);
        let mut views = table.views(2_000);
        views.sort_by_key(|view| Reverse(view.order));

        assert_eq!(
            selection_after_refresh(&views, Some(&selected_key), Some(0)),
            Some(1)
        );
    }

    fn test_event(remote: &str, timestamp_ms: i64) -> CapturedPacket {
        use netwatch_rs::model::{Address, Direction, PacketEvent, Protocol, TransferDirection};

        CapturedPacket {
            event: PacketEvent {
                key: FlowKey {
                    interface: "test0".to_owned(),
                    protocol: Protocol::Tcp,
                    local_address: Address::Ip("192.0.2.1".parse().unwrap()),
                    local_port: Some(50_000),
                    remote_address: Address::Ip(remote.parse().unwrap()),
                    remote_port: Some(443),
                },
                direction: Direction::Outbound,
                transfer: TransferDirection::Tx,
                timestamp_ms,
                wire_len: 64,
                dns_names: Vec::new(),
            },
            datalink: 1,
            timestamp: Duration::from_millis(timestamp_ms as u64),
            original_len: 64,
            data: vec![0; 64],
        }
    }
}
