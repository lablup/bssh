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

//! What the SFTP and SCP handlers ask before each operation.
//!
//! A [`TransferGate`] is plain data: the policy, which is made once at the start,
//! and the name of the user. It has no reference to the server or to the
//! connection. What it decides goes through [`DecisionLog`].

use std::borrow::Cow;
use std::fmt::{self, Display};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::policy::{FilterPolicy, Verdict};
use super::{FilterResult, Operation, TransferFilter as _};

/// One decision about one operation of a client.
#[derive(Debug, Clone, Copy)]
pub struct Decision<'a> {
    /// What the client asked for.
    pub operation: Operation,
    /// The path on the host, after links were resolved.
    pub path: &'a Path,
    /// The new path of a rename, or the target of a symbolic link.
    pub target: Option<&'a Path>,
    /// The user of the connection.
    pub user: &'a str,
    /// What was decided.
    pub result: FilterResult,
    /// The rule that decided, or `None` for the default action and for errors.
    pub rule: Option<&'a str>,
}

/// Is told about each decision, once for each operation. A request that is
/// refused has one decision, also if it has several operations.
///
/// This must not wait for anything, because a client waits for it.
pub trait DecisionLog: Send + Sync {
    /// The operation goes on, or was refused.
    fn decided(&self, decision: &Decision<'_>);
}

/// Writes refusals and the action `log` to the log of the server.
#[derive(Debug, Clone, Copy, Default)]
pub struct ServerLog;

impl DecisionLog for ServerLog {
    fn decided(&self, decision: &Decision<'_>) {
        let Decision {
            operation,
            path,
            target,
            user,
            result,
            rule,
        } = decision;
        // Names come from clients, so they are quoted.
        match result {
            FilterResult::Allow => {}
            FilterResult::Log => tracing::info!(
                event = "transfer_allowed", %operation, ?path, ?target, ?user, ?rule,
                "The filter allows a file operation"
            ),
            FilterResult::Deny => tracing::warn!(
                event = "transfer_denied", %operation, ?path, ?target, ?user, ?rule,
                "The filter refuses a file operation"
            ),
        }
    }
}

/// The filter refuses an operation. The reason is only in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Permission denied")
    }
}

impl std::error::Error for Refused {}

/// All names of one file that are known: that of the client, those of the links
/// on the way, and last the one without links.
///
/// The names of everything in a directory begin with those of the directory, which
/// they share: a walk through a deep tree keeps the names of each level.
#[derive(Debug, Clone)]
pub(crate) struct Names {
    /// The names of a directory that the file is in, or of the file itself.
    first: Arc<[PathBuf]>,
    /// The way from there to the file, which is empty for the file itself.
    below: PathBuf,
    /// The path without links.
    path: PathBuf,
}

impl Names {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            first: [path.clone()].into(),
            below: PathBuf::new(),
            path,
        }
    }

    /// Add a name, which is nearer to the file than those before.
    pub(crate) fn push(&mut self, path: PathBuf) {
        if self.path != path {
            let names = self.all().map(Cow::into_owned);
            self.first = names.chain([path.clone()]).collect();
            self.below = PathBuf::new();
            self.path = path;
        }
    }

    /// The path as the client asked for it, on the host.
    pub(crate) fn asked(&self) -> Cow<'_, Path> {
        self.all().next().unwrap_or(Cow::Borrowed(&self.path))
    }

    /// The path without links.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn all(&self) -> impl Iterator<Item = Cow<'_, Path>> {
        let is_first = self.below.as_os_str().is_empty();
        self.first.iter().map(move |path| match is_first {
            true => Cow::Borrowed(path.as_path()),
            false => Cow::Owned(path.join(&self.below)),
        })
    }

    /// The names of the directory that this is in.
    pub(crate) fn parent(&self) -> Self {
        let parent = |path: &Path| path.parent().unwrap_or(path).to_path_buf();
        Self {
            first: self.all().map(|path| parent(&path)).collect(),
            below: PathBuf::new(),
            path: parent(&self.path),
        }
    }

    /// The names of something in this directory.
    pub(crate) fn join(&self, name: &Path) -> Self {
        Self {
            first: Arc::clone(&self.first),
            below: self.below.join(name),
            path: self.path.join(name),
        }
    }
}

/// The filter for one user.
#[derive(Clone)]
pub struct TransferGate {
    policy: Option<Arc<FilterPolicy>>,
    user: Arc<str>,
    log: Arc<dyn DecisionLog>,
}

impl Default for TransferGate {
    /// Without a filter.
    fn default() -> Self {
        Self {
            policy: None,
            user: "".into(),
            log: Arc::new(ServerLog),
        }
    }
}

impl TransferGate {
    /// A gate for `user`, which allows everything if the policy is disabled.
    pub fn new(policy: Arc<FilterPolicy>, user: &str, log: Arc<dyn DecisionLog>) -> Self {
        Self {
            policy: Some(policy).filter(|policy| policy.is_enabled()),
            user: user.into(),
            log,
        }
    }

    /// Whether there is a filter.
    pub fn is_active(&self) -> bool {
        self.policy.is_some()
    }

    /// Whether the size of files matters.
    pub(crate) fn uses_sizes(&self) -> bool {
        self.policy
            .as_ref()
            .is_some_and(|policy| policy.uses_sizes())
    }

    /// Begin to decide about one request.
    pub(crate) fn review(&self) -> Review<'_> {
        Review {
            gate: self,
            found: Vec::new(),
        }
    }

    /// Decide about a request with one operation on one file.
    pub(crate) fn check(
        &self,
        operation: Operation,
        names: &Names,
        size: Option<u64>,
    ) -> Result<(), Refused> {
        let mut review = self.review();
        review.check(operation, names, None, size)?;
        review.finish();
        Ok(())
    }

    /// Whether an operation that nobody asked for would be allowed. It is not
    /// reported.
    pub(crate) fn would_allow(
        &self,
        operation: Operation,
        names: &Names,
        size: Option<u64>,
    ) -> bool {
        let verdict = |policy| self.verdict(policy, operation, &[names], size);
        self.policy
            .as_deref()
            .is_none_or(|policy| verdict(policy).result != FilterResult::Deny)
    }

    /// Decide about more data for a file that `last` was decided for. Only a
    /// change is reported, because one file has thousands of requests.
    pub(crate) fn check_growth(
        &self,
        names: &Names,
        size: Option<u64>,
        last: &mut FilterResult,
    ) -> Result<(), Refused> {
        let Some(policy) = &self.policy else {
            return Ok(());
        };
        let verdict = self.verdict(policy, Operation::Upload, &[names], size);
        if verdict.result != *last {
            *last = verdict.result;
            self.report(Operation::Upload, names.path(), None, verdict);
        }
        match verdict.result {
            FilterResult::Deny => Err(Refused),
            _ => Ok(()),
        }
    }

    /// Refuse, because it is not clear what `path` is.
    pub(crate) fn fail(&self, operation: Operation, path: &Path, error: impl Display) -> Refused {
        tracing::warn!(%operation, ?path, "The filter cannot check a path: {error}");
        let verdict = Verdict {
            result: FilterResult::Deny,
            rule: None,
        };
        self.report(operation, path, None, verdict);
        Refused
    }

    fn verdict<'p>(
        &self,
        policy: &'p FilterPolicy,
        operation: Operation,
        files: &[&Names],
        size: Option<u64>,
    ) -> Verdict<'p> {
        files
            .iter()
            .flat_map(|names| names.all())
            .map(|path| policy.evaluate(&path, size, operation, &self.user))
            .reduce(Verdict::stricter)
            .unwrap_or(Verdict {
                result: FilterResult::Deny,
                rule: None,
            })
    }

    fn report(
        &self,
        operation: Operation,
        path: &Path,
        target: Option<&Path>,
        verdict: Verdict<'_>,
    ) {
        self.log.decided(&Decision {
            operation,
            path,
            target,
            user: &self.user,
            result: verdict.result,
            rule: verdict.rule,
        });
    }
}

/// What was found out about one request so far.
struct Found<'g> {
    operation: Operation,
    path: PathBuf,
    target: Option<PathBuf>,
    verdict: Verdict<'g>,
}

/// Decides about a request that has several operations, or several files.
#[must_use]
pub(crate) struct Review<'g> {
    gate: &'g TransferGate,
    found: Vec<Found<'g>>,
}

impl Review<'_> {
    /// Decide about one operation on `names`, and on `target` if it has one. A
    /// refusal is reported at once.
    pub(crate) fn check(
        &mut self,
        operation: Operation,
        names: &Names,
        target: Option<&Names>,
        size: Option<u64>,
    ) -> Result<(), Refused> {
        let Some(policy) = &self.gate.policy else {
            return Ok(());
        };
        let files = [names, target.unwrap_or(names)];
        let files = &files[..1 + usize::from(target.is_some())];
        let verdict = self.gate.verdict(policy, operation, files, size);
        let (path, target) = (names.path(), target.map(Names::path));
        if verdict.result == FilterResult::Deny {
            self.gate.report(operation, path, target, verdict);
            return Err(Refused);
        }
        let same = self
            .found
            .iter_mut()
            .find(|found| found.operation == operation);
        match same {
            // Everything in a directory is one operation.
            Some(found) if found.verdict.stricter(verdict) == found.verdict => {}
            same => {
                let found = Found {
                    operation,
                    path: path.to_path_buf(),
                    target: target.map(Path::to_path_buf),
                    verdict,
                };
                match same {
                    Some(same) => *same = found,
                    None => self.found.push(found),
                }
            }
        }
        Ok(())
    }

    /// Report what is allowed, once nothing was refused. Returns the result for
    /// uploads.
    pub(crate) fn finish(self) -> FilterResult {
        let mut upload = FilterResult::Allow;
        for found in self.found {
            if found.operation == Operation::Upload {
                upload = found.verdict.result;
            }
            let target = found.target.as_deref();
            self.gate
                .report(found.operation, &found.path, target, found.verdict);
        }
        upload
    }
}
