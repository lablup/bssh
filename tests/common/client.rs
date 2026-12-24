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

//! Runs the client with pipes that are read slowly, not at all, or closed.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

use std::io::{PipeReader, Read as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigHandler, Signal, kill, signal};
use nix::unistd::Pid;

use super::ssh_server::{Log, TestServer, workspace};
use super::terminal::Workspace;

/// Far more than everything here takes, for busy machines.
pub const LIMIT: Duration = Duration::from_secs(30);

/// A client without a terminal, which is killed when this is dropped.
pub struct Client {
    description: String,
    pub child: Child,
    pub stdout: Option<PipeReader>,
    pub stderr: Option<PipeReader>,
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Client {
    pub fn start(work: &Workspace, args: &[&str]) -> Self {
        Self::spawn(work.command(args), false)
    }

    /// With `merged`, standard error goes to the pipe of standard output.
    pub fn spawn(mut command: Command, merged: bool) -> Self {
        let (stdout, stdout_writer) = std::io::pipe().unwrap();
        let (stderr, stderr_writer) = std::io::pipe().unwrap();
        command.stderr(if merged {
            stdout_writer.try_clone().unwrap()
        } else {
            stderr_writer
        });
        command.stdin(Stdio::null()).stdout(stdout_writer);
        // SAFETY: all calls are async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                // Tools that run tests in the background may ignore these.
                for ignored in [Signal::SIGINT, Signal::SIGTERM] {
                    signal(ignored, SigHandler::SigDfl)?;
                }
                Ok(())
            });
        }
        // The command also holds the writing ends, and is dropped with them.
        let description = format!("{command:?}");
        let child = command.spawn().unwrap();
        Self {
            description,
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
        }
    }

    pub fn interrupt(&self) {
        let pid = Pid::from_raw(self.child.id().try_into().unwrap());
        kill(pid, Signal::SIGINT).unwrap();
    }

    /// Wait for the end, calling `meanwhile` every 300 ms.
    pub async fn wait_and(&mut self, mut meanwhile: impl FnMut(&Self)) -> ExitStatus {
        let start = Instant::now();
        let mut calls = 0;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(
                start.elapsed() < LIMIT,
                "the client did not end: {}",
                self.description
            );
            if start.elapsed() >= Duration::from_millis(300) * calls {
                meanwhile(self);
                calls += 1;
            }
            pause(10).await;
        }
    }

    pub async fn exit_code(&mut self) -> Option<i32> {
        self.wait_and(|_| ()).await.code()
    }

    pub fn read_to_end(mut reader: PipeReader) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::task::spawn_blocking(move || {
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).unwrap();
            bytes
        })
    }

    /// Read everything and return the exit code and both outputs.
    pub async fn finish(mut self) -> (Option<i32>, Vec<u8>, String) {
        let stdout = Self::read_to_end(self.stdout.take().unwrap());
        let (code, stderr) = self.exit_code_and_errors().await;
        (code, stdout.await.unwrap(), stderr)
    }

    /// Returns standard error without the notes about new host keys.
    pub async fn exit_code_and_errors(&mut self) -> (Option<i32>, String) {
        let stderr = Self::read_to_end(self.stderr.take().unwrap());
        let code = self.exit_code().await;
        let stderr = String::from_utf8(stderr.await.unwrap()).unwrap();
        let errors = stderr
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("Permanently added "))
            .collect();
        (code, errors)
    }

    /// Read standard output until it contains `text`.
    pub async fn read_until(&mut self, text: &'static str) -> String {
        let mut stdout = self.stdout.take().unwrap();
        let read = tokio::task::spawn_blocking(move || {
            let mut shown = Vec::new();
            let mut byte = [0];
            while !String::from_utf8_lossy(&shown).contains(text) {
                assert_eq!(stdout.read(&mut byte).unwrap(), 1, "{shown:?}");
                shown.push(byte[0]);
            }
            (stdout, String::from_utf8(shown).unwrap())
        });
        // A failure drops the client, which ends the reading.
        let (stdout, shown) = tokio::time::timeout(LIMIT, read)
            .await
            .unwrap_or_else(|_| {
                let _ = self.child.kill();
                panic!("{text:?} does not appear")
            })
            .unwrap();
        self.stdout = Some(stdout);
        shown
    }
}

pub async fn pause(millis: u64) {
    tokio::time::sleep(Duration::from_millis(millis)).await;
}

#[track_caller]
pub fn wait_until(condition: impl Fn() -> bool) -> impl Future<Output = ()> {
    let caller = std::panic::Location::caller();
    wait_until_at(condition, caller)
}

pub async fn wait_until_at(condition: impl Fn() -> bool, caller: &std::panic::Location<'_>) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < LIMIT, "never met: {caller}");
        pause(20).await;
    }
}

/// Two servers of this kind, their workspace and logs.
pub async fn two_hosts(server: TestServer) -> (Workspace, [Log; 2]) {
    let second = TestServer {
        log: Log::default(),
        ..server.clone()
    };
    let work = workspace(server.start().await, second.start().await);
    (work, [server.log, second.log])
}

/// The kinds of the files in `directory`, and their content.
pub fn saved_files(directory: &Path) -> Vec<(String, String)> {
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let (_, kind) = name.rsplit_once('.').unwrap();
            let content = std::fs::read_to_string(&path).unwrap();
            (kind.to_string(), content)
        })
        .collect();
    files.sort();
    files
}

pub fn kinds(files: &[(String, String)]) -> Vec<&str> {
    files.iter().map(|(kind, _)| kind.as_str()).collect()
}
