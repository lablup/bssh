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

//! The settings of one host.
//!
//! Every destination and every jump host has its own evaluation, with one host
//! as with many, and for `-G`. OpenSSH evaluates a jump host in a separate `ssh`
//! process, so a jump host has its own user, port and name in all criteria and
//! tokens. The files are parsed once, a host is evaluated once, and a `Match
//! exec` command runs once.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, atomic};

use anyhow::{Context, Result};

use super::diagnostic::{escape_field, invalid_line};
use super::identity_agent;
use super::include::{FileStore, IncludeSource, resolve_include_pattern};
use super::jump_host::Hop;
use super::match_directive::{MatchContext, execute_match_command, matches_all};
use super::once_map::{OnceMap, SharedError};
use super::parser::{IncludePerHost, Item, ParsedFile, Parser, check_include_limits};
use super::path::split_own_home;
use super::pattern::{Case, matches_pattern_list};
use super::resolver::{canonicalization_requested, effective_hostname, merge_host_config};
use super::tokens::{HostTokens, UnsetVariable, expand_user, expand_with_variables, local_user};
use super::types::{ConfigBlock, SshHostConfig};
use super::{
    validate_command_line_hostname, validate_command_line_remote_user,
    validate_trusted_shell_remote_user,
};
use crate::forwarding::spec::expand_socket_paths;
use crate::jump::JumpHost;
use crate::ssh::tokens::{canonical_host, last_jump_host};

/// A configuration source: the user's file, the system-wide file, or a string.
#[derive(Debug)]
pub(super) struct ConfigSource {
    pub(super) include: Option<IncludeSource>,
    pub(super) file: ParsedFile,
}

/// What a run obtains from files and commands. All hosts share it.
#[derive(Debug, Default)]
pub(super) struct RunResults {
    files: FileStore,
    reported_diagnostics: Mutex<HashSet<String>>,
    files_per_host: OnceMap<FileKey, Result<Option<Arc<ParsedFile>>, SharedError>>,
    paths: OnceMap<(usize, String), Result<Vec<PathBuf>, SharedError>>,
    commands: OnceMap<String, Result<bool, SharedError>>,
}

impl RunResults {
    pub(super) fn parser<'a>(&'a self, include: Option<&'a IncludeSource>) -> Parser<'a> {
        Parser::new(include, &self.files, &self.reported_diagnostics)
    }

    /// The results of the `Match exec` commands so far.
    pub(super) fn exec_results(&self) -> BTreeMap<String, bool> {
        let results = self.commands.computed().into_iter();
        results
            .filter_map(|(command, result)| Some((command, result.ok()?)))
            .collect()
    }

    /// The options that were already reported as unknown.
    pub(super) fn reported_diagnostics(&self) -> MutexGuard<'_, HashSet<String>> {
        self.reported_diagnostics
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing but what was reported, because the files are not parsed again.
    pub(super) fn for_new_run(&self) -> Self {
        Self {
            reported_diagnostics: Mutex::new(self.reported_diagnostics().clone()),
            ..Default::default()
        }
    }
}

/// The source, what the including line contributes, and the path.
type FileKey = (usize, (usize, Vec<String>), PathBuf);

/// What the user starts on the destination, for `Match` lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionContext {
    /// The command as typed, with single spaces.
    pub command: String,
    /// The type if the command line fixes it: `none` or `subsystem`.
    pub fixed_type: Option<&'static str>,
    /// `-P ""`, which cannot be an option line. It hides the `Tag` of ssh_config.
    pub has_empty_tag: bool,
    /// The results of `Match exec` commands that this run already has, from the
    /// process that started this one.
    pub exec_results: BTreeMap<String, bool>,
}

/// A host with what the command line or a jump specification says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub(super) struct Target {
    pub(super) host: String,
    pub(super) user: Option<String>,
    pub(super) port: Option<u16>,
    pub(super) is_jump_host: bool,
    /// The jump host before this one in the same specification. OpenSSH starts a
    /// jump host that is not the first one with `-J`, so its own `ProxyJump` and
    /// `ProxyCommand` do not count.
    pub(super) previous_jump_host: Option<String>,
}

impl Target {
    pub(super) fn jump_host(hop: &Hop) -> Self {
        let JumpHost {
            host, user, port, ..
        } = &hop.jump_host;
        Self {
            host: host.clone(),
            user: user.clone(),
            port: *port,
            is_jump_host: true,
            previous_jump_host: hop
                .previous
                .as_ref()
                .map(|hop| JumpHost::new(hop.host.clone(), None, None).to_connection_string()),
        }
    }
}

/// Whether a `Match exec` command may run.
#[derive(Debug, Clone, Copy)]
pub(super) enum Commands<'a> {
    Run,
    /// Without a result that is known already, the block does not apply, and the
    /// flag is set.
    Skip(&'a Cell<bool>),
}

/// Evaluate `sources` for `target`. `options` are the blocks of the command line
/// that apply to it.
pub(super) fn evaluate(
    target: &Target,
    options: &[SshHostConfig],
    sources: &[ConfigSource],
    session: &SessionContext,
    run: &RunResults,
    commands: Commands<'_>,
) -> Result<SshHostConfig> {
    let mut config = SshHostConfig {
        proxy_jump: target.previous_jump_host.clone(),
        ..Default::default()
    };
    for options in options {
        merge_host_config(&mut config, options, false);
    }
    if session.has_empty_tag && !target.is_jump_host {
        config.tag.get_or_insert_default();
    }
    let given_user = target.user.clone().or_else(|| config.user.clone());
    // As in OpenSSH. The names can become part of a shell command, for example of
    // a `ProxyCommand`.
    validate_command_line_hostname(&target.host)?;
    if let Some(user) = &given_user {
        validate_command_line_remote_user(user)?;
    }
    let mut evaluation = Evaluation {
        target,
        given_user,
        session,
        run,
        commands,
        config,
        final_host: None,
        requests_final: false,
        included_files: 0,
    };
    evaluation.pass(sources)?;
    if evaluation.requests_final || canonicalization_requested(&evaluation.config) {
        // OpenSSH fixes the name before it reads the files again, so a block in
        // the final pass cannot set it. `Host` lines are compared with it, too.
        let host = canonical_host(&effective_hostname(&evaluation.config, &target.host));
        evaluation.config.hostname = Some(host.replace('%', "%%"));
        evaluation.final_host = Some(host);
        evaluation.included_files = 0;
        evaluation.pass(sources)?;
    }
    if let Some(refusal) = evaluation.config.refused_by {
        anyhow::bail!("{}", refusal);
    }
    evaluation.expand_settings()?;
    let mut config = evaluation.config;
    if target.previous_jump_host.is_some() {
        config.proxy_jump = None;
        config.proxy_command = None;
    }
    Ok(config)
}

struct Evaluation<'a> {
    target: &'a Target,
    given_user: Option<String>,
    session: &'a SessionContext,
    run: &'a RunResults,
    commands: Commands<'a>,
    /// The settings obtained so far.
    config: SshHostConfig,
    /// The name of the host in the final pass.
    final_host: Option<String>,
    requests_final: bool,
    included_files: usize,
}

impl Evaluation<'_> {
    fn pass(&mut self, sources: &[ConfigSource]) -> Result<()> {
        for (index, source) in sources.iter().enumerate() {
            let include = source.include.as_ref().map(|include| (index, include));
            self.file(&source.file, include, true)?;
        }
        Ok(())
    }

    /// Apply a file. `is_active` says whether the block with its Include does.
    ///
    /// Also without that, a `Match final` in the file requests the final pass,
    /// and a file that cannot be read is an error. OpenSSH then also runs the
    /// `Match exec` commands in it. Their results change nothing, so bssh does
    /// not.
    fn file(
        &mut self,
        file: &ParsedFile,
        source: Option<(usize, &IncludeSource)>,
        is_active: bool,
    ) -> Result<()> {
        self.requests_final |= file.requests_final;
        if !is_active && !file.has_files_per_host {
            return Ok(());
        }
        let position = |line| match &file.path {
            Some(path) => invalid_line(path, line),
            None => format!("Error at line {line}"),
        };
        let mut applies = is_active;
        for item in &file.items {
            match item {
                Item::Block { config, line } => {
                    applies = is_active && self.matches(config).with_context(|| position(*line))?;
                    if applies {
                        self.merge(config);
                    }
                }
                Item::Options(config) if applies => self.merge(config),
                Item::Options(_) => {}
                Item::Include { files, line } => {
                    for file in files {
                        self.file(file, source, applies)
                            .with_context(|| position(*line))?;
                    }
                }
                Item::IncludePerHost(include) => self
                    .include(include, file, source, applies)
                    .with_context(|| position(include.line))?,
            }
        }
        Ok(())
    }

    fn merge(&mut self, block: &SshHostConfig) {
        merge_host_config(&mut self.config, block, self.final_host.is_some());
    }

    fn include(
        &mut self,
        include: &IncludePerHost,
        file: &ParsedFile,
        source: Option<(usize, &IncludeSource)>,
        applies: bool,
    ) -> Result<()> {
        let (Some((index, source)), Some(including)) = (source, &file.path) else {
            return Ok(());
        };
        let pattern = match expand_with_variables(&include.pattern, &self.trusted_tokens()?) {
            // The settings of the file are for other hosts.
            Err(error) if !applies && error.is::<UnsetVariable>() => return Ok(()),
            pattern => pattern?,
        };
        let key = (index, pattern.clone());
        let paths = self.run.paths.get_or_compute(key, || {
            let paths = resolve_include_pattern(&pattern, source)?;
            if paths.is_empty() {
                source.warn_about_former_match(&pattern, including, include.line);
            }
            Ok(paths)
        });
        let paths = paths.with_context(|| {
            format!(
                "Failed to resolve Include '{}'",
                escape_field(&include.pattern)
            )
        })?;
        for path in paths {
            self.included_files += 1;
            check_include_limits(1, self.included_files)?;
            let key = (index, include.key(), path.clone());
            let included = self.run.files_per_host.get_or_compute(key, || {
                self.run
                    .parser(Some(source))
                    .parse_for_host(include, &path)
                    .map_err(SharedError::from)
            })?;
            if let Some(included) = included {
                self.file(&included, Some((index, source)), applies)?;
            }
        }
        Ok(())
    }

    /// Whether a `Host` or `Match` line applies.
    fn matches(&self, block: &SshHostConfig) -> Result<bool> {
        match &block.block_type {
            Some(ConfigBlock::Match(conditions)) => {
                let host = self.host();
                let command = match self.target.is_jump_host {
                    true => "",
                    false => self.session.command.as_str(),
                };
                let context = MatchContext {
                    host: &host,
                    original_host: &self.target.host,
                    user: self.user(),
                    tag: self.config.tag.as_deref().unwrap_or_default(),
                    command,
                    session_type: self.session_type(command),
                    final_pass: self.final_host.is_some(),
                };
                let mut is_known = true;
                let applies = matches_all(conditions, &context, |command| {
                    let result = self.run_command(command)?;
                    is_known &= result.is_some();
                    Ok(result.unwrap_or_default())
                })?;
                // Not even with a negated condition.
                Ok(applies && is_known)
            }
            Some(ConfigBlock::Host(patterns)) => {
                let host = self.final_host.as_deref().unwrap_or(&self.target.host);
                Ok(matches_pattern_list(host, patterns, Case::Sensitive))
            }
            None => Ok(true),
        }
    }

    /// The result of a command, or none if it is not known and must not run.
    fn run_command(&self, command: &str) -> Result<Option<bool>> {
        let expanded = self.trusted_tokens()?.expand(command)?;
        if let Some(result) = self.session.exec_results.get(&expanded) {
            return Ok(Some(*result));
        }
        if let Commands::Skip(is_unknown) = self.commands {
            // Another host may have needed it.
            let result = self.run.commands.known(&expanded).and_then(Result::ok);
            is_unknown.set(is_unknown.get() || result.is_none());
            return Ok(result);
        }
        let result = self.run.commands.get_or_compute(expanded.clone(), || {
            execute_match_command(&expanded).map_err(SharedError::from)
        });
        let result =
            result.with_context(|| format!("Match exec '{}' failed", escape_field(&expanded)));
        result.map(Some)
    }

    /// The name to connect to, as far as it is known.
    fn host(&self) -> String {
        self.final_host
            .clone()
            .unwrap_or_else(|| effective_hostname(&self.config, &self.target.host))
    }

    fn user(&self) -> &str {
        let given = self.target.user.as_deref().or(self.config.user.as_deref());
        given.unwrap_or_else(|| local_user())
    }

    fn session_type(&self, command: &str) -> &str {
        // A jump host only forwards, as with `-W`.
        let fixed = match self.target.is_jump_host {
            true => Some("none"),
            false => self.session.fixed_type,
        };
        let configured = self.config.session_type.as_deref();
        fixed
            .or(configured.filter(|value| *value != "default"))
            .unwrap_or(if command.is_empty() { "shell" } else { "exec" })
    }

    /// The values of the tokens for `Match` and `Include` lines. What the user
    /// typed may become part of a shell command here, so it must be harmless.
    fn trusted_tokens(&self) -> Result<HostTokens> {
        if let Some(user) = self.given_user.as_deref() {
            validate_trusted_shell_remote_user(user)?;
        }
        Ok(self.tokens(self.last_jump_host()?))
    }

    fn last_jump_host(&self) -> Result<String> {
        last_jump_host(self.config.proxy_jump.as_deref().unwrap_or_default())
    }

    fn tokens(&self, jump_host: String) -> HostTokens {
        let host = self.host();
        let config = &self.config;
        HostTokens {
            key_alias: config
                .host_key_alias
                .clone()
                .unwrap_or_else(|| host.clone()),
            host,
            original_host: self.target.host.clone(),
            user: self.user().to_string(),
            port: self.target.port.or(config.port).unwrap_or(22),
            jump_host,
            hash: OnceLock::new(),
        }
    }

    /// Replace the tokens in the settings that a connection uses as they are.
    /// For the other ones, such as `ControlPath`, the code that uses them does it.
    fn expand_settings(&mut self) -> Result<()> {
        // The check of the route reports an invalid `ProxyJump` if it is used.
        let mut tokens = self.tokens(self.last_jump_host().unwrap_or_default());
        tokens.host = canonical_host(&tokens.host);
        if self.config.host_key_alias.is_none() {
            // On `Match` and `Include` lines, it is the address.
            tokens.key_alias.clone_from(&self.target.host);
        }
        let config = &mut self.config;
        if self.target.user.is_none()
            && let Some(user) = &mut config.user
            && user.contains(['%', '$'])
        {
            *user = expand_user(user, &tokens).context("Invalid value of User")?;
            validate_command_line_remote_user(user)?;
            tokens.user.clone_from(user);
        }
        for file in &mut config.identity_files {
            expand_file(file, &tokens).context("Invalid value of IdentityFile")?;
        }
        for file in &mut config.certificate_files {
            expand_file(file, &tokens).context("Invalid value of CertificateFile")?;
        }
        // `$NAME` is looked up when the agent is used.
        if let Some(socket) = &mut config.forward_agent_socket_path
            && (!socket.starts_with('$') || socket.starts_with("${"))
        {
            *socket = expand_path(socket, &tokens).context("Invalid value of ForwardAgent")?;
        }
        if let Some(agent) = &mut config.identity_agent
            && !identity_agent::is_no_path(agent)
        {
            *agent = expand_path(agent, &tokens).context("Invalid value of IdentityAgent")?;
        }
        let expand = |value: &str| tokens.expand(value);
        let forwards = config.local_forward.iter_mut();
        for forward in forwards.chain(&mut config.remote_forward) {
            *forward = expand_socket_paths(forward, expand)?;
        }
        for directive in &mut config.forwarding_directives {
            *directive = directive.with_expanded_paths(expand)?;
        }
        config.tokens = Some(Arc::new(tokens));
        Ok(())
    }
}

/// Replace `~`, `~user`, the tokens and `${NAME}`.
fn expand_path(path: &str, tokens: &HostTokens) -> Result<String> {
    let (home, rest) = split_own_home(path)?;
    Ok(home + &expand_with_variables(rest, tokens)?)
}

/// The path was checked without the values of the tokens and of most variables.
fn expand_file(file: &mut PathBuf, tokens: &HostTokens) -> Result<()> {
    let is_template = |path: &&str| path.contains('%') || path.contains("${");
    let Some(path) = file.to_str().filter(is_template) else {
        return Ok(());
    };
    let expanded = expand_with_variables(path, tokens)?;
    let mut components = Path::new(&expanded).components();
    if components.any(|component| component == Component::ParentDir) {
        anyhow::bail!("The path '{}' contains '..'", escape_field(&expanded));
    }
    *file = expanded.into();
    Ok(())
}

/// Call `evaluate` for each item, with several threads if `waits`, because the
/// commands of the hosts then do not run one after the other. The error is the
/// one of the first item that has one.
pub(super) fn evaluate_each<T: Sync>(
    items: &[T],
    waits: bool,
    evaluate: impl Fn(&T) -> Result<()> + Sync,
) -> Result<()> {
    const MAX_THREADS: usize = 16;

    if !waits || items.len() < 2 {
        return items.iter().try_for_each(evaluate);
    }
    let next = atomic::AtomicUsize::new(0);
    let first_error = Mutex::new(None::<(usize, anyhow::Error)>);
    let work = || {
        while let Some((index, item)) = {
            let index = next.fetch_add(1, atomic::Ordering::Relaxed);
            items.get(index).map(|item| (index, item))
        } {
            if let Err(error) = evaluate(item) {
                // The items before this one are already in progress.
                next.store(items.len(), atomic::Ordering::Relaxed);
                let mut first = first_error.lock().unwrap_or_else(PoisonError::into_inner);
                if first.as_ref().is_none_or(|(other, _)| index < *other) {
                    *first = Some((index, error));
                }
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..items.len().min(MAX_THREADS) {
            scope.spawn(work);
        }
    });
    match first_error
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
    {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}
