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

//! Event handling for TUI keyboard input

use super::app::{TuiApp, ViewMode};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use std::io;
use std::time::Duration;

/// Poll for keyboard events with a timeout
///
/// Returns Some(KeyEvent) if a key was pressed, None if timeout occurred. It is an
/// error if the terminal is gone.
pub fn poll_event(timeout: Duration) -> anyhow::Result<Option<KeyEvent>> {
    if has_event(timeout, wait_for_input, event::poll)?
        && let Event::Key(key) = event::read()?
    {
        return Ok(Some(key));
    }
    Ok(None)
}

/// Whether an event comes within `timeout`. `wait` waits for the terminal, and
/// `look` also knows what was read before.
///
/// crossterm would read the end of a closed terminal again and again without
/// returning, so it only looks at what is there already. It reads several keys
/// at once, such as those of a paste, for which the terminal then has no more
/// input.
fn has_event(
    timeout: Duration,
    wait: impl Fn(Duration) -> anyhow::Result<()>,
    look: impl Fn(Duration) -> io::Result<bool>,
) -> anyhow::Result<bool> {
    wait(Duration::ZERO)?;
    if look(Duration::ZERO)? {
        return Ok(true);
    }
    wait(timeout)?;
    Ok(look(Duration::ZERO)?)
}

/// Wait for a key, or for a signal such as that of another window size.
///
/// # Errors
/// The terminal has been closed.
#[cfg(unix)]
fn wait_for_input(timeout: Duration) -> anyhow::Result<()> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::io::IsTerminal as _;
    use std::os::fd::AsFd as _;

    let (stdin, stdout) = (io::stdin(), io::stdout());
    // Without a terminal as standard input, crossterm reads `/dev/tty`. That
    // is the one of standard output, and opening it again may block.
    let terminal = match stdin.is_terminal() {
        true => stdin.as_fd(),
        false => stdout.as_fd(),
    };
    let mut terminal = [PollFd::new(terminal, PollFlags::POLLIN)];
    let timeout = PollTimeout::try_from(timeout).unwrap_or(PollTimeout::ZERO);
    // The event loop pauses anyway if this fails.
    let has_event = poll(&mut terminal, timeout).is_ok_and(|count| count > 0);
    let is_closed = has_event
        && terminal[0]
            .revents()
            .is_some_and(|events| events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR));
    anyhow::ensure!(!is_closed, "The terminal has been closed");
    Ok(())
}

/// Other systems report the end of a terminal.
#[cfg(not(unix))]
fn wait_for_input(timeout: Duration) -> anyhow::Result<()> {
    event::poll(timeout)?;
    Ok(())
}

/// Handle a keyboard event and update app state
pub fn handle_key_event(app: &mut TuiApp, key: KeyEvent, num_nodes: usize) {
    // Global keys that work in any mode
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            app.quit();
            return;
        }
        KeyCode::Char('q') => {
            app.quit();
            return;
        }
        KeyCode::Char('?') => {
            app.toggle_help();
            return;
        }
        KeyCode::Esc => {
            if app.show_help {
                app.show_help = false;
                app.mark_needs_redraw();
            } else {
                app.show_summary();
            }
            return;
        }
        // Log panel toggle (global)
        KeyCode::Char('l') => {
            app.toggle_log_panel();
            return;
        }
        _ => {}
    }

    // Log panel keys (when visible)
    if app.log_panel_visible {
        match key.code {
            // Scroll log panel with j/k (vim-style)
            KeyCode::Char('j') => {
                app.scroll_log_down(1);
                return;
            }
            KeyCode::Char('k') => {
                app.scroll_log_up(1);
                return;
            }
            // Resize log panel with +/-
            KeyCode::Char('+') | KeyCode::Char('=') => {
                app.increase_log_panel_height();
                return;
            }
            KeyCode::Char('-') | KeyCode::Char('_') => {
                app.decrease_log_panel_height();
                return;
            }
            // Toggle timestamps
            KeyCode::Char('t') => {
                app.toggle_log_timestamps();
                return;
            }
            _ => {}
        }
    }

    // Mode-specific keys
    match &app.view_mode {
        ViewMode::Summary => handle_summary_keys(app, key, num_nodes),
        ViewMode::Detail(_) => handle_detail_keys(app, key, num_nodes),
        ViewMode::Split(_) => handle_split_keys(app, key, num_nodes),
        ViewMode::Diff(_, _) => handle_diff_keys(app, key),
    }
}

/// Handle keys in summary view
fn handle_summary_keys(app: &mut TuiApp, key: KeyEvent, num_nodes: usize) {
    match key.code {
        // Number keys 1-9 for detail view
        KeyCode::Char(c @ '1'..='9') => {
            let idx = (c as u8 - b'1') as usize;
            if idx < num_nodes {
                app.show_detail(idx, num_nodes);
            }
        }
        // 's' for split view
        KeyCode::Char('s') if num_nodes >= 2 => {
            // Default to first 4 nodes
            let indices: Vec<usize> = (0..num_nodes.min(4)).collect();
            app.show_split(indices, num_nodes);
        }
        // 'd' for diff view
        KeyCode::Char('d') if num_nodes >= 2 => {
            // Default to first 2 nodes
            app.show_diff(0, 1, num_nodes);
        }
        _ => {}
    }
}

/// Handle keys in detail view
fn handle_detail_keys(app: &mut TuiApp, key: KeyEvent, num_nodes: usize) {
    match key.code {
        // Arrow keys for scrolling
        KeyCode::Up => {
            app.scroll_up(1);
        }
        KeyCode::Down => {
            app.scroll_down(1, usize::MAX); // Drawing the view limits it
        }
        // Page up/down for faster scrolling
        KeyCode::PageUp => {
            app.scroll_up(10);
        }
        KeyCode::PageDown => {
            app.scroll_down(10, usize::MAX);
        }
        // Home/End for jumping to top/bottom
        KeyCode::Home => {
            if let ViewMode::Detail(idx) = app.view_mode {
                app.set_scroll(idx, 0);
                app.follow_mode = false;
            }
        }
        KeyCode::End => {
            if let ViewMode::Detail(idx) = app.view_mode {
                app.set_scroll(idx, usize::MAX);
                app.follow_mode = true; // Re-enable follow mode
            }
        }
        // Left/Right arrows for node switching
        KeyCode::Left => {
            app.prev_node(num_nodes);
        }
        KeyCode::Right => {
            app.next_node(num_nodes);
        }
        // 'f' to toggle follow mode
        KeyCode::Char('f') => {
            app.toggle_follow();
        }
        // Number keys for jumping to specific nodes
        KeyCode::Char(c @ '1'..='9') => {
            let idx = (c as u8 - b'1') as usize;
            if idx < num_nodes {
                app.show_detail(idx, num_nodes);
            }
        }
        _ => {}
    }
}

/// Handle keys in split view
fn handle_split_keys(app: &mut TuiApp, key: KeyEvent, num_nodes: usize) {
    // Number keys to focus on specific nodes
    if let KeyCode::Char(c @ '1'..='9') = key.code {
        let idx = (c as u8 - b'1') as usize;
        if idx < num_nodes {
            app.show_detail(idx, num_nodes);
        }
    }
}

/// Handle keys in diff view. They move both columns.
fn handle_diff_keys(app: &mut TuiApp, key: KeyEvent) {
    match key.code {
        KeyCode::Up => app.scroll_diff_up(1),
        KeyCode::Down => app.scroll_diff_down(1),
        KeyCode::PageUp => app.scroll_diff_up(10),
        KeyCode::PageDown => app.scroll_diff_down(10),
        KeyCode::Home => app.scroll_diff_up(usize::MAX),
        KeyCode::End => app.scroll_diff_down(usize::MAX),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn keys_that_were_read_together_need_no_wait() {
        let waits = RefCell::new(Vec::new());
        let wait = |timeout| {
            waits.borrow_mut().push(timeout);
            Ok(())
        };
        let timeout = Duration::from_millis(100);

        assert!(has_event(timeout, wait, |_| Ok(true)).unwrap());
        assert!(!waits.borrow().contains(&timeout), "{waits:?}");

        assert!(!has_event(timeout, wait, |_| Ok(false)).unwrap());
        assert!(waits.borrow().contains(&timeout), "{waits:?}");
    }

    #[test]
    fn a_closed_terminal_is_never_read() {
        let is_read = |_| -> io::Result<bool> { panic!("the terminal is closed") };
        let closed = |_| anyhow::bail!("The terminal has been closed");
        assert!(has_event(Duration::from_millis(100), closed, is_read).is_err());
    }

    #[test]
    fn test_quit_keys() {
        let mut app = TuiApp::new();

        // 'q' should quit
        let key = KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert!(app.should_quit);

        // Reset
        app.should_quit = false;

        // Ctrl+C should quit
        let key = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        handle_key_event(&mut app, key, 5);
        assert!(app.should_quit);
    }

    #[test]
    fn test_summary_navigation() {
        let mut app = TuiApp::new();

        // Press '2' to view node 1 (0-indexed)
        let key = KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.view_mode, ViewMode::Detail(1));

        // Press 's' for split view
        app.show_summary();
        let key = KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert!(matches!(app.view_mode, ViewMode::Split(_)));
    }

    #[test]
    fn test_detail_scrolling() {
        let mut app = TuiApp::new();
        app.show_detail(0, 5);
        app.set_scroll(0, 10);

        // Up arrow should scroll up
        let key = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.get_scroll(0), 9);

        // Down arrow should scroll down
        let key = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.get_scroll(0), 10);
    }

    #[test]
    fn test_detail_node_switching() {
        let mut app = TuiApp::new();
        app.show_detail(1, 5);

        // Right arrow should go to next node
        let key = KeyEvent::new(KeyCode::Right, KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.view_mode, ViewMode::Detail(2));

        // Left arrow should go to previous node
        let key = KeyEvent::new(KeyCode::Left, KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.view_mode, ViewMode::Detail(1));
    }

    #[test]
    fn test_esc_to_summary() {
        let mut app = TuiApp::new();
        app.show_detail(0, 5);

        // Esc should return to summary
        let key = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        handle_key_event(&mut app, key, 5);
        assert_eq!(app.view_mode, ViewMode::Summary);
    }
}
