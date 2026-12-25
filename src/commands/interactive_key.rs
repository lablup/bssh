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

//! Ctrl+C at the terminal of a session that reads whole lines.
//!
//! The key ends what the remote shells run, while SIGINT from another program ends
//! the session. `rustyline` reads the key while it waits for a line. At other times
//! the terminal sends a signal for it, also to the programs that wait for bssh:
//!
//! - Linux tells where SIGINT comes from.
//! - Other systems do not. There the key sends SIGINFO, which has no effect on
//!   programs that do not expect it.

use anyhow::{Context, Result};
use nix::sys::termios::Termios;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// Hears the key for as long as it exists.
pub struct CtrlCKey(Signal);

#[cfg(any(target_os = "linux", target_os = "android"))]
mod system {
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{Context, CtrlCKey, Result, SignalKind, Termios, signal};

    /// Whether the last SIGINT came from the terminal.
    static IS_FROM_TERMINAL: AtomicBool = AtomicBool::new(false);
    /// Whether a [`CtrlCKey`] exists.
    static IS_HEARD: AtomicBool = AtomicBool::new(false);

    /// Has to be called before others listen for SIGINT, because the handlers run in
    /// this order.
    pub fn prepare() {
        static REGISTER: Once = Once::new();
        REGISTER.call_once(|| {
            let note = |info: &libc::siginfo_t| {
                IS_FROM_TERMINAL.store(info.si_code == libc::SI_KERNEL, Ordering::SeqCst);
            };
            // SAFETY: the action only stores a number.
            let registered =
                unsafe { signal_hook_registry::register_sigaction(libc::SIGINT, note) };
            if let Err(error) = registered {
                tracing::debug!("Cannot tell where SIGINT comes from: {error}");
            }
        });
    }

    /// Whether the SIGINT that has just arrived is a matter of [`CtrlCKey`].
    pub fn is_key() -> bool {
        IS_HEARD.load(Ordering::SeqCst) && IS_FROM_TERMINAL.load(Ordering::SeqCst)
    }

    impl CtrlCKey {
        /// `_mode` is the one of the terminal, which can stay as it is.
        pub fn listen(_mode: &mut Termios) -> Result<Self> {
            prepare();
            let key = signal(SignalKind::interrupt()).context("Cannot listen for Ctrl+C")?;
            IS_HEARD.store(true, Ordering::SeqCst);
            Ok(Self(key))
        }

        /// The key sends SIGINT in every mode.
        #[allow(clippy::unused_self)]
        pub fn keep_mode(&self) {}

        pub async fn pressed(&mut self) {
            while self.0.recv().await.is_some() {
                if is_key() {
                    return;
                }
            }
            std::future::pending().await
        }
    }

    impl Drop for CtrlCKey {
        fn drop(&mut self) {
            IS_HEARD.store(false, Ordering::SeqCst);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod system {
    use nix::sys::termios::{LocalFlags, SpecialCharacterIndices as Characters, tcgetattr};

    use super::{Context, CtrlCKey, Result, SignalKind, Termios, signal};
    use crate::utils::tty::session::{is_in_foreground, set_mode};

    pub fn prepare() {}

    /// The key sends another signal.
    pub fn is_key() -> bool {
        false
    }

    impl CtrlCKey {
        /// The caller has to give `mode` to the terminal.
        pub fn listen(mode: &mut Termios) -> Result<Self> {
            let key = signal(SignalKind::info()).context("Cannot listen for Ctrl+C")?;
            let_key_send_siginfo(mode);
            Ok(Self(key))
        }

        /// Set the mode for [`Self::listen`] again. The key would end the session in
        /// the one that a shell sets when this process was stopped or in the
        /// background. Must not be called while `rustyline` has its own mode.
        pub fn keep_mode(&self) {
            if is_in_foreground()
                && let Ok(mut mode) = tcgetattr(std::io::stdin())
                && mode.control_chars[Characters::VINTR as usize] != libc::_POSIX_VDISABLE
            {
                let_key_send_siginfo(&mut mode);
                let _ = set_mode(&mode);
            }
        }

        pub async fn pressed(&mut self) {
            if self.0.recv().await.is_none() {
                std::future::pending().await
            }
        }
    }

    fn let_key_send_siginfo(mode: &mut Termios) {
        let [interrupt, status] = [Characters::VINTR, Characters::VSTATUS];
        let characters = &mut mode.control_chars;
        characters[status as usize] = characters[interrupt as usize];
        characters[interrupt as usize] = libc::_POSIX_VDISABLE;
        // Else the system prints a line of its own.
        mode.local_flags.insert(LocalFlags::NOKERNINFO);
    }
}

pub use system::{is_key, prepare};
