// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Interactive TUI for real-time multi-node monitoring
//!
//! This module provides an interactive terminal user interface built with ratatui
//! for monitoring parallel command execution across multiple nodes. It supports
//! multiple view modes including summary, detail, split, and diff views.

pub mod app;
pub mod event;
#[cfg(unix)]
mod keyboard;
pub mod log_buffer;
pub mod log_layer;
pub mod progress;
pub mod terminal_guard;
pub mod views;

use crate::executor::MultiNodeStreamManager;
use crate::ssh::tokio_client::login_prompt::{prompt_is_due, try_lock_terminal};
use crate::utils::diagnostics::HeldFromTerminal;
use crate::utils::get_log_buffer;
#[cfg(unix)]
use crate::utils::tty::{ENDING, SignalWatch, is_gone};
use anyhow::Result;
use app::{TuiApp, ViewMode};
use log_buffer::LogBuffer;
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io;
use std::mem::ManuallyDrop;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use terminal_guard::TerminalGuard;

/// Result of TUI execution
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiExitReason {
    /// User explicitly quit (pressed 'q' or Ctrl+C)
    UserQuit,
    /// All tasks completed naturally
    AllTasksCompleted,
}

/// Run the TUI event loop
///
/// This function sets up the terminal, runs the event loop, and cleans up
/// on exit. It handles keyboard input and updates the display based on the
/// current view mode. Terminal cleanup is guaranteed via RAII guards.
///
/// Returns `TuiExitReason` to indicate whether the user quit or all tasks completed.
pub async fn run_tui(
    manager: &mut MultiNodeStreamManager,
    cluster_name: &str,
    command: &str,
    _batch_mode: bool, // Reserved for future use; TUI has its own quit handling
) -> Result<TuiExitReason> {
    // Use the global log buffer from logging initialization
    // If not available (non-TUI logging was used), create a new one (fallback)
    let log_buffer = get_log_buffer().unwrap_or_else(|| Arc::new(Mutex::new(LogBuffer::default())));

    run_tui_with_log_buffer(manager, cluster_name, command, _batch_mode, log_buffer).await
}

/// Run the TUI event loop with a pre-configured log buffer
///
/// This variant allows passing a shared log buffer that can be connected
/// to a TuiLogLayer for capturing tracing events.
pub async fn run_tui_with_log_buffer(
    manager: &mut MultiNodeStreamManager,
    cluster_name: &str,
    command: &str,
    _batch_mode: bool,
    log_buffer: Arc<Mutex<LogBuffer>>,
) -> Result<TuiExitReason> {
    let mut app = TuiApp::with_log_buffer(log_buffer);

    // The event loop owns the terminal and restores it when it returns.
    run_event_loop(&mut app, manager, cluster_name, command).await
}

/// The terminal while the TUI uses it. Dropping it restores the terminal and
/// then, because fields are dropped in order, prints the messages that came
/// meanwhile, lets signals take effect and passes the turn on.
struct Screen {
    terminal: ManuallyDrop<Terminal<CrosstermBackend<io::Stdout>>>,
    _guard: TerminalGuard,
    _messages: HeldFromTerminal,
    signals: EndingSignals,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

impl Screen {
    fn enter(turn: tokio::sync::MutexGuard<'static, ()>) -> Result<Self> {
        let signals = EndingSignals::hold();
        let messages = HeldFromTerminal::hold();
        let guard = TerminalGuard::new()?;
        let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
        terminal.hide_cursor()?;
        Ok(Self {
            terminal: ManuallyDrop::new(terminal),
            _guard: guard,
            _messages: messages,
            signals,
            _turn: turn,
        })
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // ratatui would report a failure with `eprintln!`, which panics if the
        // messages go to the same closed terminal.
        if self.terminal.show_cursor().is_ok() {
            // SAFETY: nothing uses it after this.
            unsafe { ManuallyDrop::drop(&mut self.terminal) };
        }
    }
}

/// Holds back the signals that end the process, which would otherwise leave the
/// user's shell in raw mode and on the alternate screen.
#[cfg(unix)]
struct EndingSignals {
    watch: Option<SignalWatch>,
    is_over: Arc<AtomicBool>,
}

#[cfg(unix)]
impl EndingSignals {
    fn hold() -> Self {
        /// Far more than one round of the event loop takes. It may hang, as macOS
        /// waits without end when `/dev/tty` of a closed terminal is opened, which
        /// crossterm does to look at the size.
        const LIMIT: Duration = Duration::from_secs(3);

        let watch = SignalWatch::install(&ENDING);
        let is_over = Arc::<AtomicBool>::default();
        let is_released = Arc::clone(&is_over);
        std::thread::spawn(move || SignalWatch::enforce_ending(&is_released, LIMIT));
        Self {
            watch: Some(watch),
            is_over,
        }
    }

    fn have_arrived(&self) -> bool {
        self.watch.as_ref().is_some_and(SignalWatch::has_caught)
    }
}

#[cfg(unix)]
impl Drop for EndingSignals {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::SeqCst);
        if let Some(watch) = self.watch.take() {
            let _ = watch.release_and_raise();
        }
    }
}

#[cfg(not(unix))]
struct EndingSignals;

#[cfg(not(unix))]
impl EndingSignals {
    fn hold() -> Self {
        Self
    }

    fn have_arrived(&self) -> bool {
        false
    }
}

/// Minimum terminal dimensions for TUI
const MIN_TERMINAL_WIDTH: u16 = 40;
const MIN_TERMINAL_HEIGHT: u16 = 10;

/// Main event loop
async fn run_event_loop(
    app: &mut TuiApp,
    manager: &mut MultiNodeStreamManager,
    cluster_name: &str,
    command: &str,
) -> Result<TuiExitReason> {
    // Force initial render
    app.mark_needs_redraw();
    let mut screen: Option<Screen> = None;
    let mut is_changed = false;
    let mut has_key = false;
    let mut next_draw = Instant::now();
    let mut last_size = None;

    loop {
        // Also while a question has the terminal, and nothing is drawn or read here.
        #[cfg(unix)]
        anyhow::ensure!(!is_gone(io::stdout()), "The terminal has been closed");

        // Poll all node streams for new output
        manager.poll_all();

        // Check if data has changed
        let streams = manager.streams();
        let data_changed = app.check_data_changes(streams);

        // Check if there are new log entries
        let log_changed = app.check_log_updates();

        // Such a signal usually ends the process here.
        if screen
            .as_ref()
            .is_some_and(|screen| screen.signals.have_arrived())
        {
            screen = None;
        }

        // Connections may still have to ask for a password or a code. The TUI
        // would take the keys typed in reply, so it leaves the screen until
        // every prompt is answered.
        if prompt_is_due() {
            screen = None;
        } else if screen.is_none()
            && let Some(turn) = try_lock_terminal()
        {
            screen = Some(Screen::enter(turn)?);
            app.mark_needs_redraw();
        }
        let Some(Screen { terminal, .. }) = &mut screen else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };

        // Check terminal size before rendering
        let size = terminal.size()?;
        let size_ok = size.width >= MIN_TERMINAL_WIDTH && size.height >= MIN_TERMINAL_HEIGHT;

        // Only render if needed (data changed, log changed, user input, or terminal resized)
        let is_resized = last_size.replace(size) != Some(size);
        is_changed |= app.should_redraw() || data_changed || log_changed || is_resized;
        let is_due = has_key || app.all_tasks_completed || Instant::now() >= next_draw;
        if is_changed && is_due {
            is_changed = false;
            has_key = false;
            let start = Instant::now();
            if !size_ok {
                // Render minimal error message for small terminal
                terminal.draw(render_size_error)?;
            } else {
                // Render normal UI
                terminal.draw(|f| render_ui(f, app, manager, cluster_name, command))?;
            }
            // Drawing looks at up to 10 MB of a host, which must not take most of
            // the time while the hosts wait for somebody to take their output.
            next_draw = Instant::now() + 4 * start.elapsed();
        }

        // Handle keyboard input (with timeout)
        if let Some(key) = event::poll_event(Duration::from_millis(100))? {
            event::handle_key_event(app, key, manager.total_count());
            // Key events usually require redraw
            has_key = true;
            app.mark_needs_redraw();
        }

        // Check if all tasks are complete and mark it
        if manager.all_complete() {
            app.mark_all_tasks_completed();
        }

        // Check exit condition (only quit when user explicitly requests)
        if app.should_quit {
            // Determine exit reason: user quit vs all tasks completed
            let exit_reason = if app.all_tasks_completed {
                TuiExitReason::AllTasksCompleted
            } else {
                TuiExitReason::UserQuit
            };
            return Ok(exit_reason);
        }

        if event::has_keys() {
            // A key that is held down would otherwise go on after its release.
            tokio::task::yield_now().await;
        } else {
            // Small delay to prevent CPU spinning
            // This is our main loop interval
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Render the UI based on current view mode, and set the scroll position to what
/// the screen shows, as only drawing tells where the output ends.
fn render_ui(
    f: &mut ratatui::Frame,
    app: &mut TuiApp,
    manager: &MultiNodeStreamManager,
    cluster_name: &str,
    command: &str,
) {
    // Calculate layout with optional log panel
    let (main_area, log_area) =
        views::log_panel::calculate_layout(f.area(), app.log_panel_height, app.log_panel_visible);

    // Calculate layout with log panel
    // main_area is used for rendering the main content
    // log_area (if present) is used for rendering the log panel

    // Render based on view mode in the main area
    match app.view_mode.clone() {
        ViewMode::Summary => {
            views::summary::render_in_area(
                f,
                main_area,
                manager,
                cluster_name,
                command,
                app.all_tasks_completed,
            );
        }
        ViewMode::Detail(idx) => {
            if let Some(stream) = manager.streams().get(idx) {
                let scroll = app.get_scroll(idx);
                let shown = views::detail::render_in_area(
                    f,
                    main_area,
                    stream,
                    idx,
                    scroll,
                    app.follow_mode,
                    app.all_tasks_completed,
                );
                app.set_scroll(idx, shown);
            }
        }
        ViewMode::Split(indices) => {
            views::split::render_in_area(f, main_area, manager, &indices);
        }
        ViewMode::Diff(a, b) => {
            let streams = manager.streams();
            if let (Some(stream_a), Some(stream_b)) = (streams.get(a), streams.get(b)) {
                let position = app.diff_scroll;
                app.diff_scroll =
                    views::diff::render_in_area(f, main_area, stream_a, stream_b, a, b, position);
            }
        }
    }

    // Render log panel if visible
    if let Some(log_area) = log_area {
        views::log_panel::render(
            f,
            log_area,
            &app.log_buffer,
            app.log_scroll_offset,
            app.log_show_timestamps,
        );
    }

    // Render help overlay if enabled (on top of everything)
    if app.show_help {
        render_help_overlay(f, app);
    }
}

/// Render help overlay
fn render_help_overlay(f: &mut ratatui::Frame, app: &TuiApp) {
    use ratatui::{
        layout::Alignment,
        style::{Color, Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Clear, Paragraph},
    };

    // Create a centered popup
    let area = centered_rect(60, 60, f.area());

    // Clear the background
    f.render_widget(Clear, area);

    let help_items = app.get_help_text();
    let mut lines = vec![
        Line::from(Span::styled(
            "Keyboard Shortcuts",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
    ];

    for (key, description) in help_items {
        lines.push(Line::from(vec![
            Span::styled(format!(" {key:<12} "), Style::default().fg(Color::Yellow)),
            Span::raw(description),
        ]));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Press ? or Esc to close",
        Style::default().fg(Color::Gray),
    )));

    let help = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" Help ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .alignment(Alignment::Left);

    f.render_widget(help, area);
}

/// Render error message for terminal too small
fn render_size_error(f: &mut ratatui::Frame) {
    use ratatui::{
        layout::Alignment,
        style::{Color, Modifier, Style},
        text::{Line, Span},
        widgets::{Block, Borders, Paragraph},
    };

    let message = vec![
        Line::from(""),
        Line::from(Span::styled(
            "Terminal too small!",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!(
            "Minimum size: {MIN_TERMINAL_WIDTH}x{MIN_TERMINAL_HEIGHT}"
        )),
        Line::from(format!(
            "Current size: {}x{}",
            f.area().width,
            f.area().height
        )),
        Line::from(""),
        Line::from("Please resize your terminal"),
        Line::from("or press 'q' to quit"),
    ];

    let paragraph = Paragraph::new(message)
        .block(
            Block::default()
                .title(" Error ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        )
        .alignment(Alignment::Center);

    // Try to center the message if there's enough space
    let area = if f.area().width >= 30 && f.area().height >= 8 {
        centered_rect(80, 60, f.area())
    } else {
        f.area()
    };

    f.render_widget(paragraph, area);
}

/// Helper function to create a centered rectangle
fn centered_rect(
    percent_x: u16,
    percent_y: u16,
    r: ratatui::layout::Rect,
) -> ratatui::layout::Rect {
    use ratatui::layout::{Constraint, Direction, Layout};

    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::Node;
    use crate::ssh::tokio_client::CommandOutput;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;

    /// The TUI on a small screen, and what its hosts have printed.
    struct Session {
        app: TuiApp,
        manager: MultiNodeStreamManager,
        terminal: Terminal<TestBackend>,
    }

    impl Session {
        fn new(outputs: &[String]) -> Self {
            let mut manager = MultiNodeStreamManager::new();
            for (index, output) in outputs.iter().enumerate() {
                let (sender, receiver) = tokio::sync::mpsc::channel(1);
                let data = output.clone().into_bytes().into();
                sender.try_send(CommandOutput::StdOut(data)).unwrap();
                let node = Node::new(format!("host{index}"), 22, "user".to_string());
                manager.add_stream(node, receiver);
            }
            manager.poll_all();
            Self {
                app: TuiApp::new(),
                manager,
                terminal: Terminal::new(TestBackend::new(60, 18)).unwrap(),
            }
        }

        /// Press `keys` as the event loop does, and return the first and the
        /// last line that each of two columns shows.
        fn press(&mut self, keys: &[KeyCode]) -> [(String, String); 2] {
            for key in keys {
                let key = KeyEvent::new(*key, KeyModifiers::NONE);
                event::handle_key_event(&mut self.app, key, self.manager.total_count());
                self.draw();
            }
            let screen = self.draw();
            [0..30, 30..60].map(|columns| {
                let shown: Vec<_> = screen
                    .iter()
                    .map(|row| row[columns.clone()].concat())
                    .map(|text| text.trim_matches(['│', ' ']).to_string())
                    .filter(|text| text.starts_with("line "))
                    .collect();
                let end = |line: Option<&String>| line.cloned().unwrap_or_default();
                (end(shown.first()), end(shown.last()))
            })
        }

        fn draw(&mut self) -> Vec<Vec<String>> {
            let (app, manager) = (&mut self.app, &self.manager);
            let drawn = self
                .terminal
                .draw(|f| render_ui(f, app, manager, "cluster", "command"))
                .unwrap();
            let width = drawn.area.width.into();
            let symbols = drawn.buffer.content().iter().map(|cell| cell.symbol());
            let symbols: Vec<_> = symbols.map(str::to_string).collect();
            symbols.chunks(width).map(<[_]>::to_vec).collect()
        }
    }

    fn lines(count: usize) -> String {
        (0..count).map(|index| format!("line {index}\n")).collect()
    }

    /// The first and the last of the ten lines that a column shows.
    fn from(first: usize) -> (String, String) {
        (format!("line {first}"), format!("line {}", first + 9))
    }

    use KeyCode::{Char, Down, End, Esc, Home, PageDown, PageUp, Up};

    #[test]
    fn both_columns_of_the_diff_view_scroll_together() {
        let mut session = Session::new(&[lines(100), lines(25)]);
        assert_eq!(session.press(&[Char('d')]), [from(0), from(0)]);
        assert_eq!(session.press(&[Down, Down, Down]), [from(3), from(3)]);
        assert_eq!(session.press(&[Up]), [from(2), from(2)]);
        assert_eq!(session.press(&[PageDown]), [from(12), from(12)]);
        // The shorter one stops at its end.
        assert_eq!(session.press(&[PageDown]), [from(22), from(15)]);
        assert_eq!(session.press(&[PageUp]), [from(12), from(12)]);
        assert_eq!(session.press(&[End]), [from(90), from(15)]);
        // Keys at an end leave nothing that has to be undone.
        assert_eq!(
            session.press(&[Down, PageDown, End, Down]),
            [from(90), from(15)]
        );
        assert_eq!(session.press(&[Up]), [from(89), from(15)]);
        assert_eq!(session.press(&[Home, Up, PageUp]), [from(0), from(0)]);
        assert_eq!(session.press(&[Down]), [from(1), from(1)]);
        assert_eq!(session.press(&[Esc, Char('d')]), [from(0), from(0)]);
    }

    #[test]
    fn more_lines_than_a_u16_counts_can_be_scrolled() {
        let count = 70_000;
        let mut session = Session::new(&[lines(count), lines(1)]);
        let [long, short] = session.press(&[Char('d'), End]);
        assert_eq!(long, from(count - 10));
        assert_eq!(short, ("line 0".to_string(), "line 0".to_string()));
    }

    /// A line that is wrapped takes several rows, and the last line must still
    /// be reachable.
    #[test]
    fn the_end_of_wrapped_lines_can_be_reached() {
        let mut output = String::new();
        for index in 0..50 {
            output += &format!("line {index} {}\n", "word ".repeat(12));
        }
        output += "line end";
        let mut session = Session::new(&[output.clone(), lines(1)]);
        let [(_, last), _] = session.press(&[Char('d'), End]);
        assert_eq!(last, "line end");
    }

    /// The position used to run away from what the screen shows.
    #[test]
    fn the_detail_view_scrolls_from_where_it_is() {
        let shown = |session: &mut Session, keys: &[KeyCode]| {
            let [(first, last), _] = session.press(keys);
            let number = |line: String| line["line ".len()..].parse::<usize>().unwrap();
            (number(first), number(last))
        };
        let mut session = Session::new(&[lines(70_000)]);
        let (first, last) = shown(&mut session, &[Char('1')]);
        assert_eq!(last, 69_999, "follows the output");
        assert_eq!(shown(&mut session, &[Up]), (first - 1, last - 1));
        assert_eq!(shown(&mut session, &[End, Down]), (first, last));
        assert_eq!(
            shown(&mut session, &[Down, Down, Up]),
            (first - 1, last - 1)
        );
        assert_eq!(shown(&mut session, &[Home]).0, 0);
    }
}
