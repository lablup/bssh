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

//! Core SSH configuration parsing functionality
//!
//! A file is parsed once for all hosts. Which of its blocks apply to a host is
//! decided later.

use crate::ssh::ssh_config::diagnostic::{escape_error, escape_field, escape_path, invalid_line};
use crate::ssh::ssh_config::include::{
    FileStore, IncludeSource, MAX_INCLUDE_DEPTH, MAX_INCLUDED_FILES, parse_include_line,
    resolve_include_pattern,
};
use crate::ssh::ssh_config::match_directive::{MatchCondition, requests_final_pass};
use crate::ssh::ssh_config::pattern::{Case, matches_pattern_list};
use crate::ssh::ssh_config::resolver::merge_host_config;
use crate::ssh::ssh_config::tokens::expand_common_path;
use crate::ssh::ssh_config::types::{ConfigBlock, SshHostConfig};
use crate::ssh::ssh_config::value::{split_keyword, takes_command_line, tokenize};
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use super::diagnostic::DiagnosticSource;
use super::options;

/// One configuration file with the files that it includes for every host.
///
/// Which parts apply depends on the host, see [`crate::ssh::ssh_config::evaluation`].
#[derive(Debug, Default)]
pub(in crate::ssh::ssh_config) struct ParsedFile {
    pub(in crate::ssh::ssh_config) path: Option<PathBuf>,
    pub(in crate::ssh::ssh_config) items: Vec<Item>,
    /// Whether a line here or in an included file requests the final pass.
    pub(in crate::ssh::ssh_config) requests_final: bool,
    /// Whether this or an included file includes different files for each host.
    pub(in crate::ssh::ssh_config) has_files_per_host: bool,
}

#[derive(Debug)]
pub(in crate::ssh::ssh_config) enum Item {
    /// A `Host` or `Match` line with the options up to the next such line or
    /// Include.
    Block {
        config: Arc<SshHostConfig>,
        line: usize,
    },
    /// Options after an Include, or before the first `Host` or `Match` line of
    /// the file. They belong to the line before, which may be in another file.
    Options(Arc<SshHostConfig>),
    /// One path of an Include, with its files.
    Include {
        files: Vec<Arc<ParsedFile>>,
        line: usize,
    },
    /// One path of an Include with a token that depends on the host.
    IncludePerHost(IncludePerHost),
}

#[derive(Debug)]
pub(in crate::ssh::ssh_config) struct IncludePerHost {
    pub(in crate::ssh::ssh_config) pattern: String,
    pub(in crate::ssh::ssh_config) line: usize,
    depth: usize,
    ignored_unknown: IgnoredUnknown,
}

impl IncludePerHost {
    /// What the result of [`Parser::parse_for_host`] depends on, in addition to
    /// the path.
    pub(in crate::ssh::ssh_config) fn key(&self) -> (usize, Vec<String>) {
        (self.depth, self.ignored_unknown.patterns.clone())
    }
}

impl ParsedFile {
    /// All blocks that are known without a host, in the order of the source.
    pub(in crate::ssh::ssh_config) fn collect_blocks(&self, blocks: &mut Vec<Arc<SshHostConfig>>) {
        for item in &self.items {
            match item {
                Item::Block { config, .. } | Item::Options(config) => {
                    blocks.push(Arc::clone(config));
                }
                Item::Include { files, .. } => {
                    files.iter().for_each(|file| file.collect_blocks(blocks));
                }
                Item::IncludePerHost(_) => {}
            }
        }
    }

    fn push(&mut self, item: Item) {
        match &item {
            Item::Block { config, .. } => {
                if let Some(ConfigBlock::Match(conditions)) = &config.block_type {
                    self.requests_final |= requests_final_pass(conditions);
                }
            }
            Item::Options(_) => {}
            Item::Include { files, .. } => {
                self.requests_final |= files.iter().any(|file| file.requests_final);
                self.has_files_per_host |= files.iter().any(|file| file.has_files_per_host);
            }
            Item::IncludePerHost(_) => self.has_files_per_host = true,
        }
        self.items.push(item);
    }
}

/// Reads the files of one configuration source.
pub(in crate::ssh::ssh_config) struct Parser<'a> {
    /// Where Includes start. Without it, Include lines are skipped.
    include: Option<&'a IncludeSource>,
    files: &'a FileStore,
    reported_diagnostics: &'a Mutex<HashSet<String>>,
    ignored_unknown: IgnoredUnknown,
    depth: usize,
    file_count: usize,
}

impl<'a> Parser<'a> {
    pub(in crate::ssh::ssh_config) fn new(
        include: Option<&'a IncludeSource>,
        files: &'a FileStore,
        reported_diagnostics: &'a Mutex<HashSet<String>>,
    ) -> Self {
        Self {
            include,
            files,
            reported_diagnostics,
            ignored_unknown: IgnoredUnknown::default(),
            depth: 0,
            file_count: 0,
        }
    }

    /// Parse the content of a file, or of a string without a `path`.
    pub(in crate::ssh::ssh_config) fn parse(
        mut self,
        path: Option<&Path>,
        content: &str,
    ) -> Result<ParsedFile> {
        self.parse_file(path, content).map_err(escape_error)
    }

    /// Parse a file that `include` names for one host.
    pub(in crate::ssh::ssh_config) fn parse_for_host(
        mut self,
        include: &IncludePerHost,
        path: &Path,
    ) -> Result<Option<Arc<ParsedFile>>> {
        self.depth = include.depth;
        self.ignored_unknown = include.ignored_unknown.clone();
        self.included_file(path).map_err(escape_error)
    }

    fn parse_file(&mut self, path: Option<&Path>, content: &str) -> Result<ParsedFile> {
        let mut file = FileBuilder::new(path);
        for (index, line) in content.lines().enumerate() {
            let number = index + 1;
            let result = self.parse_line(&mut file, line, number);
            match path {
                Some(path) => result.with_context(|| invalid_line(path, number))?,
                None => result?,
            }
        }
        Ok(file.finish())
    }

    fn parse_line(&mut self, file: &mut FileBuilder<'_>, line: &str, number: usize) -> Result<()> {
        // Enough for a `Host` line with thousands of names.
        const MAX_LINE_LENGTH: usize = 1024 * 1024;

        // Security: Check line length to prevent DoS
        if line.len() > MAX_LINE_LENGTH {
            anyhow::bail!("Line {number} exceeds maximum length of {MAX_LINE_LENGTH} bytes");
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(patterns) = parse_include_line(line)? {
            file.end_block();
            for pattern in patterns {
                if let Some(item) = self.include(file.parsed.path.as_deref(), &pattern, number)? {
                    file.parsed.push(item);
                }
            }
            return Ok(());
        }
        // The name must be exact: "host", not "hostname".
        match split_keyword(line).0.as_str() {
            "match" => {
                let conditions = MatchCondition::parse_match_line(line, number)?;
                file.start_block(ConfigBlock::Match(conditions), number);
                return Ok(());
            }
            "host" => {
                file.start_block(ConfigBlock::Host(parse_host_line(line, number)?), number);
                return Ok(());
            }
            _ => {}
        }

        let (keyword, args) = parse_option_line(line, number)?;
        if keyword.is_empty() || self.ignored_unknown.ignores(&keyword) {
            return Ok(());
        }
        self.ignored_unknown.note(&keyword, &args);
        let source = DiagnosticSource::Config {
            path: file.path,
            line_number: number,
        };
        let mut reported = self
            .reported_diagnostics
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        parse_option_first(file.block(), &keyword, &args, source, &mut reported)
            .with_context(|| format!("Error at line {number}: {line}"))
    }

    fn include(&mut self, path: Option<&Path>, pattern: &str, line: usize) -> Result<Option<Item>> {
        let (Some(source), Some(path)) = (self.include, path) else {
            tracing::debug!("Skipping Include directive at line {line} (not in file mode)");
            return Ok(None);
        };
        let Some(expanded) = expand_common_path(pattern)? else {
            return Ok(Some(Item::IncludePerHost(IncludePerHost {
                pattern: pattern.to_string(),
                line,
                depth: self.depth,
                ignored_unknown: self.ignored_unknown.clone(),
            })));
        };
        let paths = resolve_include_pattern(&expanded, source)
            .with_context(|| format!("Failed to resolve Include '{}'", escape_field(pattern)))?;
        if paths.is_empty() {
            source.warn_about_former_match(&expanded, path, line);
        }
        let mut files = Vec::new();
        for path in paths {
            files.extend(self.included_file(&path)?);
        }
        Ok(Some(Item::Include { files, line }))
    }

    /// Read and parse an included file, unless it was removed meanwhile.
    fn included_file(&mut self, path: &Path) -> Result<Option<Arc<ParsedFile>>> {
        self.file_count += 1;
        check_include_limits(self.depth + 1, self.file_count)
            .with_context(|| format!("Failed to include file: {}", escape_path(path)))?;
        let Some(content) = self.files.read_included(path)? else {
            return Ok(None);
        };
        self.depth += 1;
        let file = self.parse_file(Some(path), &content)?;
        self.depth -= 1;
        Ok(Some(Arc::new(file)))
    }
}

/// Check the depth of an included file, from 1, and the number of files so far.
pub(in crate::ssh::ssh_config) fn check_include_limits(depth: usize, files: usize) -> Result<()> {
    if depth > MAX_INCLUDE_DEPTH {
        anyhow::bail!(
            "Maximum include depth ({MAX_INCLUDE_DEPTH}) exceeded. This may indicate an include cycle or misconfiguration."
        );
    }
    if files > MAX_INCLUDED_FILES {
        anyhow::bail!(
            "Maximum number of included files ({MAX_INCLUDED_FILES}) exceeded. This limit exists to prevent DoS attacks."
        );
    }
    Ok(())
}

struct FileBuilder<'a> {
    path: Option<&'a Path>,
    parsed: ParsedFile,
    /// The `Host` or `Match` line that applies.
    scope: ConfigBlock,
    /// The options so far, and the line that starts the block, if it is new.
    current: Option<(SshHostConfig, Option<usize>)>,
}

impl<'a> FileBuilder<'a> {
    fn new(path: Option<&'a Path>) -> Self {
        Self {
            path,
            parsed: ParsedFile {
                path: path.map(Path::to_path_buf),
                ..Default::default()
            },
            scope: ConfigBlock::Host(vec!["*".to_string()]),
            current: None,
        }
    }

    fn start_block(&mut self, scope: ConfigBlock, line: usize) {
        self.end_block();
        self.scope = scope;
        self.current = Some((self.new_config(), Some(line)));
    }

    /// The block that the next option belongs to.
    fn block(&mut self) -> &mut SshHostConfig {
        if self.current.is_none() {
            self.current = Some((self.new_config(), None));
        }
        &mut self.current.as_mut().expect("it was set").0
    }

    fn new_config(&self) -> SshHostConfig {
        SshHostConfig {
            host_patterns: match &self.scope {
                ConfigBlock::Host(patterns) => patterns.clone(),
                ConfigBlock::Match(_) => Vec::new(),
            },
            block_type: Some(self.scope.clone()),
            ..Default::default()
        }
    }

    fn end_block(&mut self) {
        if let Some((config, line)) = self.current.take() {
            let config = Arc::new(config);
            self.parsed.push(match line {
                Some(line) => Item::Block { config, line },
                None => Item::Options(config),
            });
        }
    }

    fn finish(mut self) -> ParsedFile {
        self.end_block();
        self.parsed
    }
}

/// Parse SSH configuration content without Includes.
#[cfg(test)]
pub fn parse(content: &str) -> Result<Vec<Arc<SshHostConfig>>> {
    let mut blocks = Vec::new();
    Parser::new(None, &FileStore::default(), &Mutex::default())
        .parse(None, content)?
        .collect_blocks(&mut blocks);
    Ok(blocks)
}

/// Parse raw `-o Key=Value` arguments into a leading `Host *` overlay.
///
/// Keeping the overlay as a structured block lets the ordinary resolver apply
/// OpenSSH's first-obtained rule: CLI options are visited before file blocks,
/// while repeated `-o` scalars retain the first CLI value.
pub(crate) fn parse_cli_options(
    options: &[String],
    reported_diagnostics: &mut HashSet<String>,
) -> Result<Option<SshHostConfig>> {
    parse_cli_options_with_emission(options, reported_diagnostics, true, false)
}

/// Parse `options`, which also contain entries built from dedicated flags.
/// `typed_options` are the `-o` arguments among them. Errors in those are found
/// first and have the number that the user counts.
pub(crate) fn parse_command_line(
    options: &[String],
    typed_options: &[String],
) -> Result<Option<SshHostConfig>> {
    let mut reported = HashSet::new();
    parse_cli_options_with_emission(typed_options, &mut reported, false, false)?;
    parse_cli_options_with_emission(options, &mut reported, false, true)
}

fn parse_cli_options_with_emission(
    options: &[String],
    reported_diagnostics: &mut HashSet<String>,
    emit_diagnostics: bool,
    from_flags: bool,
) -> Result<Option<SshHostConfig>> {
    const MAX_LINE_LENGTH: usize = 8192;

    if options.is_empty() {
        return Ok(None);
    }

    // The user did not type an option that comes from a flag.
    let name = |option_number: usize| {
        if from_flags {
            "command-line option".to_string()
        } else {
            format!("-o option #{option_number}")
        }
    };
    let mut overlay = SshHostConfig {
        host_patterns: vec!["*".to_string()],
        block_type: Some(ConfigBlock::Host(vec!["*".to_string()])),
        from_command_line: true,
        ..Default::default()
    };
    let mut ignored_unknown = IgnoredUnknown::default();
    for (index, option) in options.iter().enumerate() {
        let option_number = index + 1;
        if option.contains(['\r', '\n']) {
            anyhow::bail!(
                "{} must be a single configuration line",
                name(option_number)
            );
        }
        if option.len() > MAX_LINE_LENGTH {
            anyhow::bail!("{} exceeds {MAX_LINE_LENGTH} bytes", name(option_number));
        }

        let (keyword, args) = parse_option_line(option, option_number)
            .with_context(|| format!("Invalid {}", name(option_number)))?;
        if keyword.is_empty() {
            anyhow::bail!("{} has no keyword", name(option_number));
        }
        if ignored_unknown.ignores(&keyword) {
            continue;
        }
        ignored_unknown.note(&keyword, &args);
        parse_option_first_with_emission(
            &mut overlay,
            &keyword,
            &args,
            DiagnosticSource::CliOption { option_number },
            reported_diagnostics,
            emit_diagnostics,
        )
        .with_context(|| format!("Invalid {} ({keyword})", name(option_number)))?;
    }

    Ok(Some(overlay))
}

/// Patterns from `IgnoreUnknown` directives seen so far in one source.
///
/// OpenSSH drops an unknown keyword silently when it matches the
/// `IgnoreUnknown` list already in effect, so only later lines are affected.
/// Unlike OpenSSH, which only takes the list from blocks that apply to the
/// destination, every `IgnoreUnknown` line contributes here because blocks are
/// parsed before the destination is known; the result is never stricter.
#[derive(Debug, Clone, Default)]
struct IgnoredUnknown {
    patterns: Vec<String>,
}

impl IgnoredUnknown {
    fn note(&mut self, keyword: &str, args: &[String]) {
        if keyword != "ignoreunknown" {
            return;
        }
        if let Some(list) = args.first() {
            self.patterns.extend(
                list.split(',')
                    .filter(|pattern| !pattern.is_empty())
                    .map(str::to_ascii_lowercase),
            );
        }
    }

    fn ignores(&self, keyword: &str) -> bool {
        !self.patterns.is_empty()
            && !options::is_known_keyword(keyword)
            && matches_pattern_list(keyword, &self.patterns, Case::Ignored)
    }
}

/// Parse one directive independently, then merge it into its surrounding
/// Host/Match block. This preserves OpenSSH's first-obtained rule even for
/// repeated directives separated by Include file boundaries, while additive
/// options continue to accumulate through the shared resolver merge logic.
fn parse_option_first(
    target: &mut SshHostConfig,
    keyword: &str,
    args: &[String],
    source: DiagnosticSource<'_>,
    reported_diagnostics: &mut HashSet<String>,
) -> Result<()> {
    parse_option_first_with_emission(target, keyword, args, source, reported_diagnostics, true)
}

fn parse_option_first_with_emission(
    target: &mut SshHostConfig,
    keyword: &str,
    args: &[String],
    source: DiagnosticSource<'_>,
    reported_diagnostics: &mut HashSet<String>,
    emit_diagnostics: bool,
) -> Result<()> {
    let mut parsed = SshHostConfig::default();
    options::parse_option(
        &mut parsed,
        keyword,
        args,
        source,
        reported_diagnostics,
        emit_diagnostics,
    )?;
    // A ProxyJump before it in the block does not hide it yet, because an earlier
    // block may have `ProxyJump none`.
    if target.proxy_command.is_none() {
        target.proxy_command.clone_from(&parsed.proxy_command);
    }
    merge_host_config(target, &parsed, false);
    Ok(())
}

/// Parse an option while retaining the shell grammar of command-valued
/// directives. OpenSSH passes these remainders to a shell later, so removing
/// quotes here can turn protected metacharacters into live operators.
fn parse_option_line(line: &str, line_number: usize) -> Result<(String, Vec<String>)> {
    let (keyword, args) = parse_config_line(line, line_number)?;
    if !takes_command_line(&keyword) || args.is_empty() {
        return Ok((keyword, args));
    }

    let (_, value) = split_keyword(line);
    Ok((keyword, vec![normalize_command_remainder(value)]))
}

/// Collapse configuration separators without rewriting shell syntax. This
/// preserves the parser's established single-separator representation while
/// retaining whitespace protected by quotes or backslashes for the shell.
fn normalize_command_remainder(remainder: &str) -> String {
    let mut normalized = String::with_capacity(remainder.len());
    let mut chars = remainder.chars();
    let mut quote = None;
    let mut pending_separator = false;

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if pending_separator && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_separator = false;
            normalized.push(ch);
            if let Some(escaped) = chars.next() {
                normalized.push(escaped);
            }
        } else if quote == Some(ch) {
            normalized.push(ch);
            quote = None;
        } else if quote.is_none() && matches!(ch, '\'' | '"') {
            if pending_separator && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_separator = false;
            normalized.push(ch);
            quote = Some(ch);
        } else if quote.is_none() && matches!(ch, ' ' | '\t') {
            pending_separator = true;
        } else {
            if pending_separator && !normalized.is_empty() {
                normalized.push(' ');
            }
            pending_separator = false;
            normalized.push(ch);
        }
    }

    normalized
}

/// Parse a Host directive line
pub(super) fn parse_host_line(line: &str, line_number: usize) -> Result<Vec<String>> {
    let (keyword, value) = split_keyword(line);
    if keyword != "host" {
        anyhow::bail!("Invalid Host directive at line {line_number}");
    }
    let patterns = tokenize(value, line_number)?;
    // As in OpenSSH, a line with only a comment starts a block for no host.
    if value.is_empty() || patterns.iter().any(String::is_empty) {
        anyhow::bail!("Host directive requires at least one pattern at line {line_number}");
    }
    Ok(patterns)
}

/// Parse a configuration line into keyword and arguments
pub(super) fn parse_config_line(line: &str, line_number: usize) -> Result<(String, Vec<String>)> {
    let (keyword, value) = split_keyword(line);
    if keyword.is_empty() {
        return Ok((keyword, Vec::new()));
    }
    let args = tokenize(value, line_number)?;
    Ok((keyword, args))
}

#[cfg(test)]
mod command_remainder_tests {
    use super::normalize_command_remainder;

    #[test]
    fn normalizes_only_unquoted_command_separators() {
        assert_eq!(
            normalize_command_remainder(r#"printf    '%h  %k'    escaped\ space    "%n  %p""#),
            r#"printf '%h  %k' escaped\ space "%n  %p""#
        );
    }
}
