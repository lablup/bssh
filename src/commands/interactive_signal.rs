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

//! Signal handling for interactive mode

use anyhow::Result;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Duration;
use tokio::signal;
use tracing::{debug, info};

use crate::diagnosticln as eprintln;

/// Global flag for interrupt signal
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// The number of the signal that has ended the session, or 0 for SIGINT
static ENDED_BY: AtomicI32 = AtomicI32::new(0);

/// The exit code after an interrupt signal
pub fn interrupt_status() -> i32 {
    match ENDED_BY.load(Ordering::Relaxed) {
        0 => crate::utils::interruption::INTERRUPTED,
        signal => 128 + signal,
    }
}

/// Check if an interrupt signal has been received
pub fn is_interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

/// Wait until an interrupt signal has been received
pub async fn interrupted() {
    /// Short enough that nobody notices it after Ctrl+C.
    const INTERVAL: Duration = Duration::from_millis(50);
    while !is_interrupted() {
        tokio::time::sleep(INTERVAL).await;
    }
}

/// Reset the interrupt flag
pub fn reset_interrupt() {
    INTERRUPTED.store(false, Ordering::Relaxed);
    ENDED_BY.store(0, Ordering::Relaxed);
}

/// Set up signal handlers for interactive mode.
///
/// Spawns a tokio task that waits for a Ctrl+C signal and flips both the
/// global interrupt flag and the returned shutdown flag. Callers must invoke
/// this from within a tokio runtime; without one the spawn is skipped and the
/// shutdown flag is returned unarmed (matching the prior best-effort semantics).
pub fn setup_signal_handlers() -> Result<Arc<AtomicBool>> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);

    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async move {
            match signal::ctrl_c().await {
                Ok(()) => {
                    info!("Received Ctrl+C signal");
                    INTERRUPTED.store(true, Ordering::Relaxed);
                    shutdown_clone.store(true, Ordering::Relaxed);
                }
                Err(e) => debug!("Failed to install Ctrl-C handler: {}", e),
            }
        });
    } else {
        debug!("No tokio runtime active; Ctrl-C handler not installed");
    }

    Ok(shutdown)
}

/// Let the other signals that would end the process end the session, so that the
/// terminal gets its mode back
pub async fn setup_async_signal_handlers(shutdown: Arc<AtomicBool>) {
    #[cfg(unix)]
    for kind in [
        signal::unix::SignalKind::terminate(),
        signal::unix::SignalKind::hangup(),
        signal::unix::SignalKind::quit(),
    ] {
        let number = kind.as_raw_value();
        // As with `nohup`.
        if crate::utils::interruption::is_ignored(number) {
            continue;
        }
        let mut arrivals = match signal::unix::signal(kind) {
            Ok(arrivals) => arrivals,
            Err(error) => {
                debug!("Cannot handle signal {number}: {error}");
                continue;
            }
        };
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            arrivals.recv().await;
            info!("Received signal {number}");
            ENDED_BY.store(number, Ordering::Relaxed);
            INTERRUPTED.store(true, Ordering::Relaxed);
            shutdown.store(true, Ordering::Relaxed);
        });
    }
    #[cfg(not(unix))]
    drop(shutdown);
}

/// Handle terminal resize signal (Unix only)
#[cfg(unix)]
pub async fn handle_terminal_resize() -> Result<tokio::sync::mpsc::Receiver<(u16, u16)>> {
    // Use bounded channel with small buffer for resize events
    // Terminal resize signal channel sizing:
    // - 16 capacity handles rapid resize events without blocking
    // - Resize events are infrequent but can burst during window dragging
    // - Small buffer prevents memory accumulation of outdated resize events
    // - Bounded to ensure latest resize information is processed promptly
    const RESIZE_SIGNAL_CHANNEL_SIZE: usize = 16;
    let (tx, rx) = tokio::sync::mpsc::channel(RESIZE_SIGNAL_CHANNEL_SIZE);

    tokio::spawn(async move {
        let mut sigwinch = signal::unix::signal(signal::unix::SignalKind::window_change())
            .expect("Failed to set up SIGWINCH handler");

        loop {
            sigwinch.recv().await;

            if let Ok((width, height)) = crossterm::terminal::size() {
                debug!("Terminal resized to {}x{}", width, height);
                // Use try_send for bounded channel; drop event if buffer is full
                let _ = tx.try_send((width, height));
            }
        }
    });

    Ok(rx)
}

/// Terminal state guard for automatic restoration
pub struct TerminalGuard {
    _original_hook: Option<Box<dyn Fn() + Send + Sync>>,
}

impl Default for TerminalGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalGuard {
    /// Create a new terminal guard that will restore terminal state on drop
    pub fn new() -> Self {
        // Save the current panic hook
        let _original_hook = std::panic::take_hook();

        // Set a custom panic hook that restores terminal before panicking
        std::panic::set_hook(Box::new(move |panic_info| {
            // Try to restore terminal
            let _ = Self::restore_terminal();

            // Call the original panic hook
            eprintln!("\n{panic_info}");
        }));

        Self {
            _original_hook: None, // We can't store the original hook due to lifetime issues
        }
    }

    /// Restore terminal to normal mode.
    ///
    /// Delegates to `force_terminal_cleanup()` from `pty::terminal` so that the
    /// panic-hook path shares exactly the same cleanup logic (mouse tracking reset,
    /// alternate-screen restore, cursor show, raw-mode off) as every other cleanup
    /// path. No bespoke logic is duplicated here.
    pub fn restore_terminal() -> Result<()> {
        crate::pty::terminal::force_terminal_cleanup();
        Ok(())
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        // Restore terminal state
        let _ = Self::restore_terminal();

        // Note: We can't restore the original panic hook here due to lifetime issues
        // This is a limitation, but acceptable for our use case
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_interrupt_flag() {
        // Reset flag
        reset_interrupt();
        assert!(!is_interrupted());

        // Set flag
        INTERRUPTED.store(true, Ordering::Relaxed);
        assert!(is_interrupted());

        // Reset again
        reset_interrupt();
        assert!(!is_interrupted());
    }

    #[test]
    fn test_terminal_guard_creation() {
        let _guard = TerminalGuard::new();
        // Guard should be created without panic
    }
}
