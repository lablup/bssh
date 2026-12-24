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

//! Progress bars that make way for questions on the terminal.

use std::sync::{Mutex, PoisonError};

use indicatif::{MultiProgress, ProgressDrawTarget};

/// The progress display in use, if any.
static SHOWN: Mutex<Option<MultiProgress>> = Mutex::new(None);

fn shown() -> std::sync::MutexGuard<'static, Option<MultiProgress>> {
    SHOWN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Create the progress display of one parallel operation. It is redrawn all the
/// time, so [`hide_progress`] has to be able to find it.
pub(crate) fn new_multi_progress() -> MultiProgress {
    let progress = MultiProgress::new();
    *shown() = Some(progress.clone());
    progress
}

/// Let `print` write to the terminal above the progress display.
pub(crate) fn print_above_progress(print: impl FnOnce()) {
    match shown().clone().filter(|progress| !progress.is_hidden()) {
        Some(progress) => progress.suspend(print),
        None => print(),
    }
}

/// Shows the progress display again when dropped.
pub(crate) struct HiddenProgress(Option<MultiProgress>);

/// Remove the progress display, which would overwrite a question. Operations
/// go on and may update it meanwhile.
pub(crate) fn hide_progress() -> HiddenProgress {
    let progress = shown().clone().filter(|progress| !progress.is_hidden());
    if let Some(progress) = &progress {
        let _ = progress.clear();
        progress.set_draw_target(ProgressDrawTarget::hidden());
    }
    HiddenProgress(progress)
}

impl Drop for HiddenProgress {
    fn drop(&mut self) {
        if let Some(progress) = &self.0 {
            progress.set_draw_target(ProgressDrawTarget::stderr());
            // Draws the current state, also of bars that finished meanwhile.
            progress.suspend(|| ());
        }
    }
}
