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

use super::*;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

/// Generous for a loaded machine. Every script ends by itself within a minute.
const LIMIT: Duration = Duration::from_secs(20);

struct Script {
    directory: TempDir,
    path: PathBuf,
}

impl Script {
    /// A program that runs `body` in its own directory `$dir`.
    fn new(body: &str) -> Self {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("ask me");
        let content = format!("#!/bin/sh\ndir=${{0%/*}}\n{body}\n");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { directory, path }
    }

    fn answer(&self, timeout: Option<Duration>) -> io::Result<String> {
        let cancelled = AtomicBool::new(false);
        read_answer(self.path.as_os_str(), "Code: ", timeout, &cancelled)
            .map(|answer| answer.to_string())
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.directory.path().join(name)).unwrap_or_default()
    }

    /// The process IDs that the script wrote to `pids`.
    fn pids(&self) -> Vec<i32> {
        let pids = self.file("pids");
        pids.lines().map(|pid| pid.parse().unwrap()).collect()
    }

    /// Wait until `count` processes have started.
    fn wait_for_pids(&self, count: usize) {
        let deadline = Instant::now() + LIMIT;
        while self.pids().len() < count {
            assert!(Instant::now() < deadline, "the program did not start");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Check that `count` processes were started and none is left. Those that
    /// are not children of this process disappear a moment later.
    fn assert_all_gone(&self, count: usize) {
        let pids = self.pids();
        assert_eq!(pids.len(), count, "{pids:?}");
        let deadline = Instant::now() + LIMIT;
        for pid in pids {
            let pid = nix::unistd::Pid::from_raw(pid);
            while nix::sys::signal::kill(pid, None).is_ok() {
                assert!(Instant::now() < deadline, "{pid} is left");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[test]
fn the_first_line_is_the_answer() {
    for (body, expected) in [
        ("printf 's3cret\\nmore\\n'", "s3cret"),
        ("printf 's3cret\\r\\n'", "s3cret"),
        ("printf ' two words '", " two words "),
        ("echo", ""),
        ("exit 0", ""),
        (
            "printf 's3'; sleep 0.2; echo cret; sleep 0.2; echo more",
            "s3cret",
        ),
        // Closing the output is not the end of the program.
        ("echo s3cret; exec >&-; sleep 0.3", "s3cret"),
    ] {
        assert_eq!(Script::new(body).answer(Some(LIMIT)).unwrap(), expected);
    }
}

#[test]
fn a_program_without_an_answer_is_an_error_that_hides_its_output() {
    for (body, expected) in [
        ("echo s3cret; exit 3", "exit status: 3"),
        ("echo s3cret; kill -9 $$", "signal: 9"),
        ("printf 's3cret\\377\\n'", "not valid text"),
        ("printf 's3cret\\0more\\n'", "not valid text"),
    ] {
        let error = Script::new(body).answer(Some(LIMIT)).unwrap_err();
        let text = error.to_string();
        assert!(text.contains(expected), "{body}: {text}");
        assert!(text.contains("ask me'"), "{body}: {text}");
        assert!(!text.contains("s3cret"), "{body}: {text}");
    }
    let cancelled = AtomicBool::new(false);
    let missing = OsStr::new("/nonexistent/ask\x1b[31m");
    let error = read_answer(missing, "Code: ", Some(LIMIT), &cancelled).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    let text = error.to_string();
    assert!(text.contains("'/nonexistent/ask\\u{1b}[31m'"), "{text}");
}

#[test]
fn a_long_answer_is_refused_and_its_program_ended() {
    let line = |length| format!("head -c {length} /dev/zero | tr '\\0' x; echo");
    let longest = Script::new(&line(MAX_ANSWER_BYTES));
    assert_eq!(longest.answer(Some(LIMIT)).unwrap().len(), MAX_ANSWER_BYTES);
    let endless = "echo $$ > \"$dir/pids\"; exec yes";
    for body in [&line(MAX_ANSWER_BYTES + 1), endless] {
        let script = Script::new(body);
        let error = script.answer(None).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{body}");
        assert!(error.to_string().contains("too long"), "{error}");
        if body == endless {
            script.assert_all_gone(1);
        }
    }
}

#[test]
fn a_confirmation_needs_success_and_no_other_answer_than_yes() {
    for (body, expected) in [
        ("exit 0", true),
        ("echo", true),
        ("echo yes", true),
        ("echo YES", true),
        ("echo y", false),
        ("echo no", false),
        ("exit 1", false),
        ("echo yes; exit 1", false),
        ("kill $$", false),
    ] {
        let script = Script::new(&format!("echo $SSH_ASKPASS_PROMPT > \"$dir/hint\"; {body}"));
        let cancelled = AtomicBool::new(false);
        let program = script.path.as_os_str();
        let confirmed = confirm(program, "Go on?", LIMIT, &cancelled).unwrap();
        assert_eq!(confirmed, expected, "{body}");
        assert_eq!(script.file("hint"), "confirm\n");
    }
    let script = Script::new("exec sleep 60");
    let (limit, cancelled) = (Duration::from_millis(100), AtomicBool::new(false));
    assert!(!confirm(script.path.as_os_str(), "Go on?", limit, &cancelled).unwrap());
}

/// Programs that end on request, that do not, and whose own children stay behind.
const STUBBORN: [(&str, usize); 4] = [
    ("echo $$ > \"$dir/pids\"; exec sleep 60", 1),
    ("trap '' TERM; echo $$ > \"$dir/pids\"; exec sleep 60", 1),
    (
        "trap '' TERM; sleep 60 & printf '%s\\n' $$ $! > \"$dir/pids\"; wait",
        2,
    ),
    // Stopped, as after reading a terminal it does not have.
    ("echo $$ > \"$dir/pids\"; kill -STOP $$", 1),
];

#[test]
fn a_program_that_hangs_is_ended_at_the_limit_with_everything_it_started() {
    for (body, processes) in STUBBORN {
        let script = Script::new(body);
        let started = Instant::now();
        let error = script.answer(Some(Duration::from_secs(2))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{body}");
        assert!(started.elapsed() < LIMIT, "{body}");
        script.assert_all_gone(processes);
    }
}

#[test]
fn a_program_without_a_limit_is_ended_when_it_is_cancelled() {
    for (body, processes) in STUBBORN {
        let script = Script::new(body);
        let cancelled = Arc::new(AtomicBool::new(false));
        let (cancel, program) = (Arc::clone(&cancelled), script.path.clone());
        let (send, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = read_answer(program.as_os_str(), "Code: ", None, &cancel);
            let _ = send.send(result.map(|_| ()));
        });
        script.wait_for_pids(processes);
        cancelled.store(true, Ordering::Relaxed);
        let result = ended.recv_timeout(LIMIT).expect("the question hung");
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        script.assert_all_gone(processes);
    }
}

/// It holds the output open, which OpenSSH would wait for.
#[test]
fn a_process_left_behind_neither_delays_the_answer_nor_survives() {
    let script = Script::new("trap '' TERM; sleep 60 & echo $! > \"$dir/pids\"; echo s3cret");
    let started = Instant::now();
    assert_eq!(script.answer(None).unwrap(), "s3cret");
    assert!(started.elapsed() < LIMIT);
    script.assert_all_gone(1);
}

#[test]
fn the_question_is_one_argument_and_nothing_else_is_passed() {
    // Inherited by every child unless something is done about it.
    let leaked = std::fs::File::open("/dev/null").unwrap();
    fcntl(&leaked, FcntlArg::F_SETFD(nix::fcntl::FdFlag::empty())).unwrap();
    let descriptor = std::os::fd::AsRawFd::as_raw_fd(&leaked);
    let script = Script::new(&format!(
        "printf '%s|' \"$#\" \"$@\" > \"$dir/arguments\"\n\
         [ -e /dev/fd/{descriptor} ] && echo open > \"$dir/descriptor\"\n\
         (: < /dev/tty) 2> /dev/null && echo open > \"$dir/terminal\"\n\
         cat > \"$dir/input\"\n\
         env > \"$dir/environment\"\n\
         echo ok"
    ));
    let question = "-e $(touch owned) `touch owned`; 'a' \"b\" \\x1b\nsecond line: ";
    let cancelled = AtomicBool::new(false);
    let answer = read_answer(script.path.as_os_str(), question, Some(LIMIT), &cancelled);
    assert_eq!(answer.unwrap().as_str(), "ok");
    assert_eq!(script.file("arguments"), format!("1|{question}|"));
    for file in ["descriptor", "terminal", "input", "owned"] {
        assert_eq!(script.file(file), "", "{file}");
    }
    assert!(!script.file("environment").contains("SSH_ASKPASS_PROMPT"));

    let error = read_answer(script.path.as_os_str(), "a\0b", Some(LIMIT), &cancelled).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_notice_is_shown_until_it_is_cancelled() {
    let script = Script::new(
        "echo $SSH_ASKPASS_PROMPT \"$1\" > \"$dir/notice\"; echo ignored; echo $$ > \"$dir/pids\"; exec sleep 60",
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let (cancel, program) = (Arc::clone(&cancelled), script.path.clone());
    let notice = std::thread::spawn(move || {
        crate::utils::ask::show_notice(&program.into(), "Touch it", LIMIT, &cancel);
    });
    script.wait_for_pids(1);
    assert!(!notice.is_finished());
    cancelled.store(true, Ordering::Relaxed);
    notice.join().unwrap();
    assert_eq!(script.file("notice"), "none Touch it\n");
    script.assert_all_gone(1);
}
