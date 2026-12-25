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

//! Writes diagnostics on a thread of its own.
//!
//! Whoever writes a line still waits until it is written. So the lines of a task
//! keep their order, nothing that bssh prints or asks afterwards overtakes them,
//! and no more lines are queued than there are writers. Tracing events are
//! written by ordinary function calls, which cannot wait without their thread.
//! What the thread here adds is that such a wait can be ended: Ctrl+C lets all
//! writers go on, and their lines stay queued.
//!
//! Until writers wait again, nothing slows them down. The queue then takes up to
//! [`MAX_RELEASED_BYTES`], drops what comes afterwards and says so in the log.

use std::collections::VecDeque;
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::time::Duration;

/// How long an exit waits for lines whose writers it cuts off.
const EXIT_LIMIT: Duration = Duration::from_millis(200);

/// How much of the lines whose writers have gone on may be queued. Far more than
/// is logged between a press of Ctrl+C and its handling.
const MAX_RELEASED_BYTES: usize = 16 * 1024 * 1024;

/// Where a line goes. `None` is standard error.
pub(super) type Destination = Option<Arc<File>>;

/// Whether a line may appear while the user answers a question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// For the user, and maybe urgent.
    Message,
    /// What a server or another program says to the user, in any amount.
    Foreign,
    Log,
}

/// How long the writer of a line waits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Wait {
    /// Until the line is written or [`release_writers`] is called.
    UntilReleased,
    /// Until the line is written. For a thread that nothing else needs.
    UntilWritten,
}

/// Answered when the line is written, and dropped when its writer may go on.
type Answer = mpsc::SyncSender<io::Result<()>>;

struct Line {
    destination: Destination,
    kind: Kind,
    bytes: Vec<u8>,
    answer: Option<(Wait, Answer)>,
}

struct State {
    lines: VecDeque<Line>,
    is_writing: bool,
    /// The size of the line that is being written.
    writing: usize,
    /// Of the line that is being written.
    answer: Option<(Wait, Answer)>,
    is_released: bool,
    /// How many unwritten lines have a writer that has gone on.
    released: usize,
    /// The size of these lines.
    released_bytes: usize,
    /// Lines for which there was no room, and where they would have gone.
    dropped: Option<(usize, Destination)>,
}

struct Queue {
    state: Mutex<State>,
    added: Condvar,
    written: Condvar,
}

static QUEUE: Queue = Queue::new();

/// Set when the process ends without the lines that are left.
static ABANDONED: AtomicBool = AtomicBool::new(false);

impl Queue {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                lines: VecDeque::new(),
                is_writing: false,
                writing: 0,
                answer: None,
                is_released: false,
                released: 0,
                released_bytes: 0,
                dropped: None,
            }),
            added: Condvar::new(),
            written: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queue a line. The answer comes when it is written, or fails when nobody
    /// has to wait for that.
    fn add(
        &self,
        destination: Destination,
        kind: Kind,
        bytes: &[u8],
        wait: Wait,
    ) -> mpsc::Receiver<io::Result<()>> {
        let (answer, is_written) = mpsc::sync_channel(1);
        let mut state = self.state();
        if wait == Wait::UntilReleased && state.is_released {
            if state.released_bytes + bytes.len() > MAX_RELEASED_BYTES {
                state.dropped.get_or_insert((0, destination)).0 += 1;
                return is_written;
            }
            state.note_dropped();
            state.push_released(destination, kind, bytes.to_vec());
        } else {
            state.note_dropped();
            state.lines.push_back(Line {
                destination,
                kind,
                bytes: bytes.to_vec(),
                answer: Some((wait, answer)),
            });
        }
        self.added.notify_one();
        is_written
    }

    fn release(&self) {
        let mut state = self.state();
        let State {
            lines,
            writing,
            answer,
            released,
            released_bytes,
            ..
        } = &mut *state;
        for (size, answer) in lines
            .iter_mut()
            .map(|line| (line.bytes.len(), &mut line.answer))
            .chain([(*writing, answer)])
        {
            let has_gone_on = answer.take_if(|(wait, _)| *wait == Wait::UntilReleased);
            if has_gone_on.is_some() {
                *released += 1;
                *released_bytes += size;
            }
        }
        state.is_released = true;
    }

    fn hold(&self) {
        self.state().is_released = false;
    }

    fn run(&self, mut write: impl FnMut(&Destination, Kind, &[u8]) -> io::Result<()>) -> ! {
        loop {
            let line = {
                let mut state = self
                    .added
                    .wait_while(self.state(), |state| state.lines.is_empty())
                    .unwrap_or_else(PoisonError::into_inner);
                let mut line = state.lines.pop_front().expect("a line was added");
                state.answer = line.answer.take();
                state.is_writing = true;
                state.writing = line.bytes.len();
                line
            };
            let result = write(&line.destination, line.kind, &line.bytes);
            let mut state = self.state();
            state.is_writing = false;
            if let Some((_, answer)) = state.answer.take() {
                let _ = answer.send(result);
            } else {
                state.released -= 1;
                state.released_bytes -= line.bytes.len();
            }
            if state.lines.is_empty() {
                state.note_dropped();
            }
            self.written.notify_all();
        }
    }

    fn is_empty(&self) -> bool {
        self.state().is_empty()
    }

    /// Wait until all lines are written, but not longer than `limit`.
    fn wait_until_empty(&self, limit: Duration) {
        drop(
            self.written
                .wait_timeout_while(self.state(), limit, |state| !state.is_empty()),
        );
    }

    /// Wait for the lines whose writers have gone on, however long that takes.
    fn wait_for_released(&self) {
        drop(
            self.written
                .wait_while(self.state(), |state| state.released > 0),
        );
    }
}

impl State {
    fn is_empty(&self) -> bool {
        self.lines.is_empty() && !self.is_writing
    }

    fn push_released(&mut self, destination: Destination, kind: Kind, bytes: Vec<u8>) {
        self.released += 1;
        self.released_bytes += bytes.len();
        self.lines.push_back(Line {
            destination,
            kind,
            bytes,
            answer: None,
        });
    }

    /// Say in the log where lines are missing.
    fn note_dropped(&mut self) {
        if let Some((count, destination)) = self.dropped.take() {
            let note = format!(
                "bssh: {count} log messages are missing here, because nobody read the log\n"
            );
            self.push_released(destination, Kind::Log, note.into_bytes());
        }
    }
}

/// Queue `bytes`. The answer comes when they are written, or fails when nobody
/// has to wait for that. Returns `None` if there is no thread to write them.
pub(super) fn add(
    destination: Destination,
    kind: Kind,
    bytes: &[u8],
    wait: Wait,
) -> Option<mpsc::Receiver<io::Result<()>>> {
    static IS_RUNNING: OnceLock<bool> = OnceLock::new();
    let is_running = *IS_RUNNING.get_or_init(|| {
        std::thread::Builder::new()
            .name("bssh-log".to_string())
            .spawn(|| QUEUE.run(|file, kind, bytes| super::write_to(file.as_deref(), kind, bytes)))
            .is_ok()
    });
    is_running.then(|| QUEUE.add(destination, kind, bytes, wait))
}

/// Let everybody who waits [`Wait::UntilReleased`] go on, also those who come
/// until [`hold_writers`] is called. The lines are still written.
pub(crate) fn release_writers() {
    QUEUE.release();
}

/// Let writers wait for their lines again.
pub(crate) fn hold_writers() {
    QUEUE.hold();
}

/// Do not write what is left when the process exits.
pub(crate) fn abandon_rest() {
    ABANDONED.store(true, Ordering::Relaxed);
}

/// Write what is in the queue before the process exits, whichever way it does.
pub(super) fn finish_at_exit() {
    static REGISTERED: std::sync::Once = std::sync::Once::new();
    // SAFETY: the handler is a plain function without arguments. It takes locks
    // that no thread holds while it waits for anything else.
    REGISTERED.call_once(|| unsafe {
        libc::atexit(finish);
    });
}

/// A line that Ctrl+C let its writer leave behind counts as written, so the exit
/// waits for it. The other lines belong to tasks that the exit cuts off. They
/// must not keep the process alive when nobody reads them.
extern "C" fn finish() {
    if ABANDONED.load(Ordering::Relaxed) {
        return;
    }
    if !QUEUE.is_empty() {
        // Nobody may read the lines, and nothing else reacts to Ctrl+C anymore.
        #[cfg(unix)]
        super::restore_ctrl_c();
        QUEUE.wait_until_empty(EXIT_LIMIT);
        QUEUE.wait_for_released();
    }
    super::print_held_log();
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(10);

    /// A queue whose sink takes one line for each message that is sent.
    fn blocked_queue() -> (&'static Queue, mpsc::Sender<()>, mpsc::Receiver<String>) {
        let queue: &Queue = Box::leak(Box::new(Queue::new()));
        let (reader, may_write) = mpsc::channel();
        let (sink, written) = mpsc::channel();
        std::thread::spawn(move || {
            queue.run(|_, _, bytes| {
                let _ = may_write.recv();
                let _ = sink.send(String::from_utf8(bytes.to_vec()).unwrap());
                Ok(())
            })
        });
        (queue, reader, written)
    }

    #[test]
    fn a_writer_waits_until_its_line_is_written() {
        let (queue, reader, written) = blocked_queue();
        let is_written = queue.add(None, Kind::Log, b"line", Wait::UntilReleased);
        assert_eq!(
            is_written.try_recv().unwrap_err(),
            mpsc::TryRecvError::Empty
        );
        reader.send(()).unwrap();
        is_written.recv_timeout(LIMIT).unwrap().unwrap();
        assert_eq!(written.recv_timeout(LIMIT).unwrap(), "line");
        assert!(queue.is_empty());
    }

    #[test]
    fn released_lines_are_written_in_order_and_before_the_end() {
        let (queue, reader, written) = blocked_queue();
        let gone_on = |answer: mpsc::Receiver<_>| {
            answer.recv_timeout(LIMIT).unwrap_err() == mpsc::RecvTimeoutError::Disconnected
        };
        let waiting =
            [b"0", b"1"].map(|line| queue.add(None, Kind::Log, line, Wait::UntilReleased));
        queue.release();
        assert!(waiting.into_iter().all(gone_on));
        assert!(gone_on(queue.add(
            None,
            Kind::Log,
            b"2",
            Wait::UntilReleased
        )));
        queue.hold();
        let held = queue.add(None, Kind::Log, b"3", Wait::UntilReleased);
        assert_eq!(held.try_recv().unwrap_err(), mpsc::TryRecvError::Empty);
        assert!(!queue.is_empty());
        // An exit waits without a limit for "0", "1" and "2", but not for "3".
        queue.wait_until_empty(Duration::from_millis(1));
        assert!(!queue.is_empty());
        for _ in 0..3 {
            reader.send(()).unwrap();
        }
        queue.wait_for_released();
        assert_eq!(written.try_iter().collect::<String>(), "012");
        assert!(!queue.is_empty());
        reader.send(()).unwrap();
        queue.wait_until_empty(LIMIT);
        assert!(queue.is_empty());
        assert_eq!(written.try_iter().collect::<String>(), "3");
    }

    /// Nobody reads the log, and nothing slows its writers down.
    #[test]
    fn released_lines_need_limited_memory_and_the_log_says_what_is_missing() {
        const SIZE: usize = 1024 * 1024;

        let (queue, reader, written) = blocked_queue();
        let is_waiting = queue.add(None, Kind::Log, b"first", Wait::UntilReleased);
        queue.release();
        assert!(is_waiting.recv_timeout(LIMIT).is_err());
        let line = "x".repeat(SIZE);
        for _ in 0..100 {
            // Nobody waits, whether there is room or not.
            let answer = queue.add(None, Kind::Log, line.as_bytes(), Wait::UntilReleased);
            assert!(answer.recv_timeout(LIMIT).is_err());
        }
        let fitting = (MAX_RELEASED_BYTES - "first".len()) / SIZE;
        {
            let state = queue.state();
            assert_eq!(state.released, 1 + fitting);
            assert!(state.released_bytes <= MAX_RELEASED_BYTES);
        }
        // A message of Ctrl+C is never dropped.
        let message = queue.add(None, Kind::Log, b"message", Wait::UntilWritten);
        let next = || {
            reader.send(()).unwrap();
            written.recv_timeout(LIMIT).unwrap()
        };
        assert_eq!(next(), "first");
        for _ in 0..fitting {
            assert_eq!(next().len(), SIZE);
        }
        let note = |count| {
            format!("bssh: {count} log messages are missing here, because nobody read the log\n")
        };
        assert_eq!(next(), note(100 - fitting));
        assert_eq!(next(), "message");
        message.recv_timeout(LIMIT).unwrap().unwrap();
        assert_eq!(queue.state().released_bytes, 0);

        // Also if no line follows, before an exit goes on.
        for _ in 0..=fitting + 1 {
            queue.add(None, Kind::Log, line.as_bytes(), Wait::UntilReleased);
        }
        for _ in 0..=fitting + 1 {
            reader.send(()).unwrap();
        }
        queue.wait_for_released();
        assert_eq!(written.try_iter().last().unwrap(), note(1));
        assert!(queue.is_empty());
    }

    /// Also for the line that is being written when Ctrl+C is pressed.
    #[test]
    fn an_exit_waits_only_for_lines_whose_writers_have_gone_on() {
        let (queue, reader, written) = blocked_queue();
        let cut_off = queue.add(None, Kind::Log, b"0", Wait::UntilReleased);
        while queue.state().answer.is_none() {
            std::thread::yield_now();
        }
        // Returns at once.
        queue.wait_for_released();
        queue.release();
        assert!(cut_off.recv_timeout(LIMIT).is_err());
        assert_eq!(queue.state().released, 1);
        reader.send(()).unwrap();
        queue.wait_for_released();
        assert_eq!(written.try_iter().collect::<String>(), "0");
        assert_eq!(queue.state().released, 0);
    }

    /// The last message of Ctrl+C. The process ends when it is written, and the
    /// press has released the writers.
    #[test]
    fn a_release_does_not_end_the_wait_for_a_message() {
        let (queue, reader, written) = blocked_queue();
        let before = queue.add(None, Kind::Log, b"0", Wait::UntilWritten);
        queue.release();
        let after = queue.add(None, Kind::Log, b"1", Wait::UntilWritten);
        queue.release();
        for message in [before, after] {
            assert_eq!(message.try_recv().unwrap_err(), mpsc::TryRecvError::Empty);
            reader.send(()).unwrap();
            message.recv_timeout(LIMIT).unwrap().unwrap();
        }
        assert_eq!(written.try_iter().collect::<String>(), "01");
    }
}
