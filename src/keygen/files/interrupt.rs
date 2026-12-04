// Copyright 2026 Lablup Inc. and Jeongkyu Shin
// SPDX-License-Identifier: Apache-2.0

//! Removing staged key files when the process is interrupted.

use anyhow::Result;

/// Remove staged key files on SIGINT, SIGTERM, SIGHUP, and SIGQUIT, then terminate.
///
/// A background thread waits for the signals. On delivery it removes every
/// registered `.bssh-keygen-<hex>` file and terminates the process with the
/// signal's default action, so the exit status is the conventional one. It
/// keeps the staging registry locked until then, so nothing new is staged
/// and no move into place is interrupted half way. Signals that the process
/// inherited as ignored (for example SIGHUP under `nohup`) stay ignored.
///
/// Call it once at startup of a program that writes key files. Later calls
/// do nothing. On non-Unix platforms it does nothing; there, and on every
/// platform for `SIGKILL`, a named staged file can be left behind.
/// A new key staged unnamed on Linux has no file to remove.
///
/// # Errors
///
/// Returns an error if the signal handlers or the thread cannot be set up.
pub fn install_interrupt_cleanup() -> Result<()> {
    #[cfg(unix)]
    {
        use std::sync::Mutex;
        static INSTALLED: Mutex<bool> = Mutex::new(false);
        let mut installed = INSTALLED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !*installed {
            unix::install()?;
            *installed = true;
        }
    }
    Ok(())
}

#[cfg(unix)]
mod unix {
    use super::super::staged::{registry, remove_all};
    use anyhow::{Context, Result};
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    use signal_hook::iterator::Signals;

    pub(super) fn install() -> Result<()> {
        let watched: Vec<i32> = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]
            .into_iter()
            .filter(|&signal| !is_ignored(signal))
            .collect();
        let mut signals =
            Signals::new(&watched).context("Cannot install key file cleanup handlers")?;
        std::thread::Builder::new()
            .name("keygen-cleanup".into())
            .spawn(move || {
                if let Some(signal) = signals.forever().next() {
                    let mut staged = registry();
                    remove_all(&mut staged);
                    let _ = signal_hook::low_level::emulate_default_handler(signal);
                    std::process::exit(128 + signal);
                }
            })
            .context("Cannot start key file cleanup thread")?;
        Ok(())
    }

    /// Whether `signal` is currently set to be ignored.
    fn is_ignored(signal: i32) -> bool {
        let mut current = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
        // SAFETY: a null new action only queries the current disposition,
        // which is written into `current`, a valid and writable sigaction.
        let result = unsafe { libc::sigaction(signal, std::ptr::null(), current.as_mut_ptr()) };
        // SAFETY: on success sigaction initialized `current`; on failure it
        // stays zeroed, which is a valid sigaction value.
        result == 0 && unsafe { current.assume_init() }.sa_sigaction == libc::SIG_IGN
    }
}
