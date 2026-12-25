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
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

/// Generous for a loaded machine, because it can include the questions of all other
/// tests. Every script ends by itself within ten minutes.
const LIMIT: Duration = Duration::from_secs(120);

fn never() -> bool {
    false
}

/// Whether `pid` runs. A process that has ended may stay as a zombie for as long
/// as its parent does not wait for it, as the init process of some containers.
fn is_running(pid: i32) -> bool {
    if nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), None).is_err() {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        // The state follows the name, which may contain anything.
        let state = stat.rsplit_once(") ").map(|(_, rest)| rest);
        return !state.is_some_and(|state| state.starts_with(['Z', 'X']));
    }
    true
}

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
        // Written by another process. Programs that parallel tests start would
        // inherit a descriptor of this one for a moment, and Linux does not run
        // a file that is open for writing.
        let written = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "umask 077; printf %s \"$1\" > \"$2\" && chmod 700 \"$2\"",
                "sh",
            ])
            .arg(content)
            .arg(&path)
            .status()
            .unwrap();
        assert!(written.success());
        Self { directory, path }
    }

    fn answer(&self, timeout: Option<Duration>) -> io::Result<String> {
        read_answer(self.path.as_os_str(), "Code: ", timeout, &never)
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
            while is_running(pid) {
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
    let missing = OsStr::new("/nonexistent/ask\x1b[31m");
    let error = read_answer(missing, "Code: ", Some(LIMIT), &never).unwrap_err();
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
        let program = script.path.as_os_str();
        let confirmed = confirm(program, "Go on?", LIMIT, &never).unwrap();
        assert_eq!(confirmed, expected, "{body}");
        assert_eq!(script.file("hint"), "confirm\n");
    }
    let script = Script::new("exec sleep 600");
    let limit = Duration::from_millis(100);
    assert!(!confirm(script.path.as_os_str(), "Go on?", limit, &never).unwrap());
}

/// Programs that end on request, that do not, and whose own children stay behind.
/// Otherwise the missing answer would be an empty one, which confirms.
#[test]
fn an_answer_may_come_from_a_process_that_outlives_the_program() {
    let later = |answer| Script::new(&format!("(sleep 0.5; echo {answer}) &"));
    assert_eq!(later("s3cret").answer(Some(LIMIT)).unwrap(), "s3cret");
    for (answer, expected) in [("no", false), ("yes", true)] {
        let script = later(answer);
        let confirmed = confirm(script.path.as_os_str(), "Go on?", LIMIT, &never);
        assert_eq!(confirmed.unwrap(), expected, "{answer}");
    }
    // Half of an answer is none either.
    for body in ["", "printf s3;"] {
        let script = Script::new(&format!("{body} sleep 600 & echo $! > \"$dir/pids\""));
        let limit = Duration::from_secs(2);
        let error = script.answer(Some(limit)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{body}");
        assert!(!confirm(script.path.as_os_str(), "Go on?", limit, &never).unwrap());
        script.assert_all_gone(1);
    }
}

/// The question may have no time limit.
#[test]
fn a_failure_does_not_wait_for_a_process_left_behind() {
    for end in ["exit 3", "kill -KILL $$"] {
        let script = Script::new(&format!("sleep 600 & echo $! > \"$dir/pids\"; {end}"));
        let started = Instant::now();
        assert!(script.answer(None).is_err(), "{end}");
        assert!(!confirm(script.path.as_os_str(), "Go on?", LIMIT, &never).unwrap());
        assert!(started.elapsed() < LIMIT, "{end}");
        script.assert_all_gone(1);
    }
}

#[test]
fn a_text_that_no_screen_holds_is_cut_and_keeps_its_start() {
    let menu = format!(
        "(user@host) {}Code: ",
        "a line\n".repeat(MAX_DIALOG_LINES - 1)
    );
    assert_eq!(fit_dialog(&menu), menu);
    let pushed = format!("(user@host) {}Local question: ", "\n".repeat(500));
    let shown = fit_dialog(&pushed);
    assert_eq!(shown.lines().count(), MAX_DIALOG_LINES + 1);
    assert!(shown.starts_with("(user@host) \n") && shown.ends_with("\n[476 more bytes]"));
    let long = format!("(user@host) {}", "é".repeat(MAX_DIALOG_BYTES));
    let shown = fit_dialog(&long);
    assert!(shown.starts_with("(user@host) é") && shown.ends_with("é[4108 more bytes]"));
    assert!(shown.len() < MAX_DIALOG_BYTES + 30);

    let script = Script::new("printf '%s' \"$1\" > \"$dir/question\"");
    read_answer(script.path.as_os_str(), &pushed, Some(LIMIT), &never).unwrap();
    assert_eq!(script.file("question"), fit_dialog(&pushed));
}

/// An application that waits for any child may take the program, and its ID then
/// belongs to somebody else.
#[test]
fn a_process_that_is_no_child_is_neither_ended_nor_waited_for() {
    let output = std::process::Command::new("/bin/bash")
        .args(["-c", "set -m; sleep 600 > /dev/null 2>&1 & echo $!"])
        .output()
        .unwrap();
    let pid: i32 = String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let error = process::end_for_test(pid).unwrap_err();
    let was_running = is_running(pid);
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGKILL,
    );
    assert_eq!(error.raw_os_error(), Some(libc::ECHILD));
    assert!(was_running);
}

const STUBBORN: [(&str, usize); 4] = [
    ("echo $$ > \"$dir/pids\"; exec sleep 600", 1),
    ("trap '' TERM; echo $$ > \"$dir/pids\"; exec sleep 600", 1),
    (
        "trap '' TERM; sleep 600 & printf '%s\\n' $$ $! > \"$dir/pids\"; wait",
        2,
    ),
    // Stopped, as after reading a terminal it does not have.
    ("echo $$ > \"$dir/pids\"; kill -STOP $$", 1),
];

#[test]
fn a_program_that_hangs_is_ended_at_the_limit_with_everything_it_started() {
    for (body, processes) in STUBBORN {
        // On a slow machine the script may not get anywhere at first.
        let script = [1, 4, 16]
            .into_iter()
            .map(|seconds| {
                let script = Script::new(body);
                let limit = Duration::from_secs(seconds);
                let started = Instant::now();
                let error = script.answer(Some(limit)).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{body}");
                assert!(started.elapsed() < limit + LIMIT, "{body}");
                script
            })
            .find(|script| script.pids().len() == processes)
            .expect("the program did not start");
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
            let result = read_answer(program.as_os_str(), "Code: ", None, &|| {
                cancel.load(Ordering::Relaxed)
            });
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
    let script = Script::new("trap '' TERM; sleep 600 & echo $! > \"$dir/pids\"; echo s3cret");
    let started = Instant::now();
    assert_eq!(script.answer(None).unwrap(), "s3cret");
    assert!(started.elapsed() < LIMIT);
    script.assert_all_gone(1);
}

#[test]
fn the_question_is_one_argument_and_nothing_else_is_passed() {
    // Inherited by every child unless something is done about it. The number is above
    // those of a shell, which has its script open as 10 or 255.
    let file = std::fs::File::open("/dev/null").unwrap();
    let descriptor = fcntl(&file, FcntlArg::F_DUPFD(100)).unwrap();
    // SAFETY: nothing else has this new descriptor.
    let _leaked =
        unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(descriptor) };
    let script = Script::new(&format!(
        "printf '%s|' \"$#\" \"$@\" > \"$dir/arguments\"\n\
         [ -e /dev/fd/{descriptor} ] && echo open > \"$dir/descriptor\"\n\
         (: < /dev/tty) 2> /dev/null && echo open > \"$dir/terminal\"\n\
         cat > \"$dir/input\"\n\
         env > \"$dir/environment\"\n\
         echo ok"
    ));
    let question = "-e $(touch owned) `touch owned`; 'a' \"b\" \\x1b\nsecond line: ";
    let answer = read_answer(script.path.as_os_str(), question, Some(LIMIT), &never);
    assert_eq!(answer.unwrap().as_str(), "ok");
    assert_eq!(script.file("arguments"), format!("1|{question}|"));
    for file in ["descriptor", "terminal", "input", "owned"] {
        assert_eq!(script.file(file), "", "{file}");
    }
    assert!(!script.file("environment").contains("SSH_ASKPASS_PROMPT"));

    let error = read_answer(script.path.as_os_str(), "a\0b", Some(LIMIT), &never).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_notice_is_shown_until_it_is_cancelled() {
    let script = Script::new(
        "echo $SSH_ASKPASS_PROMPT \"$1\" > \"$dir/notice\"; echo ignored; echo $$ > \"$dir/pids\"; exec sleep 600",
    );
    let cancelled = Arc::new(AtomicBool::new(false));
    let (cancel, program) = (Arc::clone(&cancelled), script.path.clone());
    let notice = std::thread::spawn(move || {
        crate::utils::ask::show_notice(&program.into(), "Touch it", &|| {
            cancel.load(Ordering::Relaxed)
        })
    });
    script.wait_for_pids(1);
    assert!(!notice.is_finished());
    cancelled.store(true, Ordering::Relaxed);
    assert!(!notice.join().unwrap(), "it did not end by itself");
    assert_eq!(script.file("notice"), "none Touch it\n");
    script.assert_all_gone(1);
}

#[test]
fn a_notice_that_the_user_closes_or_that_cannot_be_shown_is_over() {
    for program in [&Script::new("exit 1").path, &PathBuf::from("/nonexistent")] {
        let program = program.clone().into();
        assert!(crate::utils::ask::show_notice(&program, "Touch it", &never));
    }
}

/// A login that was cancelled while it waited for its turn.
#[test]
fn a_cancelled_question_starts_no_program() {
    let script = Script::new("echo $$ > \"$dir/pids\"");
    let error = read_answer(script.path.as_os_str(), "Code: ", None, &|| true).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(script.pids().is_empty());
}

/// As the init process of a container, this process inherits what a program
/// leaves behind and has to wait for it.
#[cfg(target_os = "linux")]
#[test]
fn an_init_process_keeps_no_zombies() {
    let set_subreaper = |value: libc::c_ulong| {
        // SAFETY: this only changes who inherits orphaned descendants.
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, value, 0, 0, 0) },
            0
        );
    };
    let script = Script::new("sleep 600 & sleep 600 & jobs -p > \"$dir/pids\"; echo s3cret");
    set_subreaper(1);
    let answer = script.answer(Some(LIMIT));
    set_subreaper(0);
    assert_eq!(answer.unwrap(), "s3cret");
    let pids = script.pids();
    assert_eq!(pids.len(), 2);
    for pid in pids {
        let pid = nix::unistd::Pid::from_raw(pid);
        assert!(nix::sys::signal::kill(pid, None).is_err(), "{pid} is left");
    }
}
