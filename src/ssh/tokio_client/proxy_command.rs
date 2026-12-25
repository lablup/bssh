//! OpenSSH-compatible `ProxyCommand` transport support.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::{ChildStderr, Command};
use tokio::sync::Notify;
use tokio::task::AbortHandle;

use super::Error;
use crate::ssh::tokens::canonical_host;

const MAX_CAPTURED_STDERR: usize = 64 * 1024;

/// A proxy decision resolved from command-line, ssh_config, and YAML inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyMode {
    /// An explicit `ProxyCommand none` or `ProxyJump none` disables fallback.
    Direct,
    /// Connect through an ssh_config `ProxyCommand` child process.
    Command(ProxyCommandConfig),
    /// Connect through one or more jump hosts.
    Jump(String),
}

/// Return whether a ProxyJump value explicitly requests a direct connection.
///
/// The empty value is the internal sentinel used to retain an explicit direct
/// decision while passing through APIs that represent jump hosts as a string.
pub(crate) fn is_direct_proxy_jump(value: &str) -> bool {
    let value = value.trim();
    value.is_empty() || value.eq_ignore_ascii_case("none") || value.eq_ignore_ascii_case("direct")
}

/// Select the actual jump chain from an explicit caller override and the
/// resolver's lower-priority transport decision.
pub(crate) fn select_proxy_jump<'a>(
    explicit_jump: Option<&'a str>,
    resolved_mode: Option<&'a ProxyMode>,
) -> Option<&'a str> {
    if let Some(explicit) = explicit_jump {
        return (!is_direct_proxy_jump(explicit)).then_some(explicit);
    }
    match resolved_mode {
        Some(ProxyMode::Jump(jump)) if !is_direct_proxy_jump(jump) => Some(jump.as_str()),
        Some(ProxyMode::Jump(_) | ProxyMode::Command(_) | ProxyMode::Direct) | None => None,
    }
}

/// The unexpanded `ProxyCommand` and the context needed by its percent tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCommandConfig {
    pub command: String,
    pub original_host: String,
    pub host_key_alias: Option<String>,
    pub use_fdpass: bool,
}

impl ProxyCommandConfig {
    #[must_use]
    pub fn new(command: impl Into<String>, original_host: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            original_host: original_host.into(),
            host_key_alias: None,
            use_fdpass: false,
        }
    }

    #[must_use]
    pub fn with_host_key_alias(mut self, alias: Option<String>) -> Self {
        self.host_key_alias = alias;
        self
    }

    #[must_use]
    pub fn with_fdpass(mut self, enabled: bool) -> Self {
        self.use_fdpass = enabled;
        self
    }

    /// Expand endpoint tokens only when their data is safe in a shell word.
    ///
    /// Only expanded token values are checked; unused fields are unrestricted.
    /// Token values must be nonempty ASCII letters/digits or `.`, `_`, `:`,
    /// `@`, `-`, and must not begin with `-`. This intentionally rejects shell
    /// expansions, whitespace, glob patterns, and option-like values, even
    /// inside quotes. Use unbracketed IPv6 and ASCII (punycode) hostnames.
    /// The authored command remains trusted executable code, including any
    /// explicit reinterpretation of its arguments by `eval` or nested shells.
    pub fn expand(&self, host: &str, port: u16, remote_user: &str) -> Result<String, Error> {
        let key_alias = self
            .host_key_alias
            .as_deref()
            .unwrap_or(&self.original_host);
        let host = canonical_host(host);
        let port = port.to_string();
        let mut expanded = String::with_capacity(self.command.len());
        let mut chars = self.command.chars();

        while let Some(ch) = chars.next() {
            if ch != '%' {
                expanded.push(ch);
                continue;
            }

            let Some(token) = chars.next() else {
                return Err(Error::InvalidProxyCommandToken {
                    command: self.command.clone(),
                    token: "%".to_string(),
                });
            };
            match token {
                '%' => expanded.push('%'),
                'p' => expanded.push_str(&port),
                'h' | 'k' | 'n' | 'r' => {
                    let (token, value) = match token {
                        'h' => ("%h", host.as_str()),
                        'k' => ("%k", key_alias),
                        'n' => ("%n", self.original_host.as_str()),
                        _ => ("%r", remote_user),
                    };
                    // Check only data entering the shell program, at the
                    // common boundary shared by every input path. Literal
                    // %% escapes and unused endpoint fields need no check.
                    if value.is_empty()
                        || value.starts_with('-')
                        || !value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric()
                                || matches!(byte, b'.' | b'_' | b':' | b'@' | b'-')
                        })
                    {
                        return Err(Error::UnsafeProxyCommandValue { token });
                    }
                    expanded.push_str(value);
                }
                other => {
                    return Err(Error::InvalidProxyCommandToken {
                        command: self.command.clone(),
                        token: format!("%{other}"),
                    });
                }
            }
        }

        Ok(expanded)
    }
}

/// The split stdout/stdin pair presented to russh as one duplex stream.
pub(crate) struct ProxyCommandStream {
    stdout: tokio::process::ChildStdout,
    stdin: tokio::process::ChildStdin,
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct ProxyCompletion {
    status: Result<ExitStatus, String>,
}

#[derive(Debug)]
struct ProxyProcessState {
    command: String,
    completion: Mutex<Option<ProxyCompletion>>,
    completed: Notify,
    messages: Mutex<Messages>,
}

impl ProxyProcessState {
    fn record(&self, status: io::Result<ExitStatus>) {
        let completion = ProxyCompletion {
            status: status.map_err(|error| error.to_string()),
        };
        *self
            .completion
            .lock()
            .expect("proxy completion mutex poisoned") = Some(completion);
        self.completed.notify_waiters();
    }

    fn failure(&self) -> Option<ProxyFailure> {
        let completion = self
            .completion
            .lock()
            .expect("proxy completion mutex poisoned");
        let completion = completion.as_ref()?;
        let status = match &completion.status {
            Ok(status) if status.success() => return None,
            Ok(status) => status.to_string(),
            Err(error) => format!("could not read exit status: {error}"),
        };
        let messages = lock(&self.messages);
        let mut stderr = String::from_utf8_lossy(&messages.captured)
            .trim()
            .to_string();
        if messages.is_truncated {
            stderr.push_str("\n[proxy stderr truncated]");
        }

        Some(ProxyFailure {
            command: self.command.clone(),
            status,
            stderr: if stderr.is_empty() {
                "no stderr output".to_string()
            } else {
                stderr
            },
        })
    }

    async fn wait_for_failure(&self, wait: Duration) -> Option<ProxyFailure> {
        if self
            .completion
            .lock()
            .expect("proxy completion mutex poisoned")
            .is_none()
        {
            let notified = self.completed.notified();
            if self
                .completion
                .lock()
                .expect("proxy completion mutex poisoned")
                .is_none()
            {
                let _ = tokio::time::timeout(wait, notified).await;
            }
        }
        self.failure()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProxyFailure {
    pub command: String,
    pub status: String,
    pub stderr: String,
}

/// Keeps the proxy child monitor alive for exactly as long as the SSH client.
pub(crate) struct ProxyCommandProcess {
    state: Arc<ProxyProcessState>,
    monitor: AbortHandle,
}

impl ProxyCommandProcess {
    pub(crate) async fn wait_for_failure(&self, wait: Duration) -> Option<ProxyFailure> {
        self.state.wait_for_failure(wait).await
    }

    pub(crate) fn terminate(&self) {
        self.monitor.abort();
        // The error has those of a proxy that failed.
        if self.state.failure().is_none() {
            show_waiting(&self.state.messages);
        }
    }
}

impl fmt::Debug for ProxyCommandProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCommandProcess")
            .field("command", &self.state.command)
            .finish_non_exhaustive()
    }
}

impl Drop for ProxyCommandProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

pub(crate) struct ProxyCommandSession {
    pub stream: ProxyCommandStream,
    pub process: Arc<ProxyCommandProcess>,
}

/// Spawn a proxy via the user's shell, matching OpenSSH's `exec <command>` form.
pub(crate) fn spawn_proxy_command(
    config: &ProxyCommandConfig,
    host: &str,
    port: u16,
    remote_user: &str,
) -> Result<ProxyCommandSession, Error> {
    if config.use_fdpass {
        return Err(Error::ProxyUseFdpassUnsupported {
            command: config.command.clone(),
        });
    }

    let expanded = config.expand(host, port, remote_user)?;
    let mut command = shell_command(&expanded);
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);

    let mut child = command.spawn().map_err(|source| Error::ProxyCommandSpawn {
        command: expanded.clone(),
        source,
    })?;
    let stdin = child.stdin.take().ok_or_else(|| Error::ProxyCommandSpawn {
        command: expanded.clone(),
        source: io::Error::other("proxy child stdin was not captured"),
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::ProxyCommandSpawn {
            command: expanded.clone(),
            source: io::Error::other("proxy child stdout was not captured"),
        })?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| Error::ProxyCommandSpawn {
            command: expanded.clone(),
            source: io::Error::other("proxy child stderr was not captured"),
        })?;

    let state = Arc::new(ProxyProcessState {
        command: expanded,
        completion: Mutex::new(None),
        completed: Notify::new(),
        messages: Mutex::default(),
    });
    let monitor_state = Arc::clone(&state);
    let monitor = tokio::spawn(async move {
        let messages = &monitor_state.messages;
        let (status, ()) = tokio::join!(child.wait(), take_messages(stderr, messages));
        if status.as_ref().is_ok_and(ExitStatus::success) {
            show_waiting(messages);
        }
        monitor_state.record(status);
    });
    let monitor = monitor.abort_handle();

    Ok(ProxyCommandSession {
        stream: ProxyCommandStream { stdout, stdin },
        process: Arc::new(ProxyCommandProcess { state, monitor }),
    })
}

/// The messages of a proxy. As with OpenSSH, the user sees them while it runs: it
/// may ask to log in somewhere and wait for that. Those of a proxy that fails are
/// in the error, so they appear only after a moment.
#[derive(Debug, Default)]
struct Messages {
    /// For the error.
    captured: Vec<u8>,
    is_truncated: bool,
    /// What the user has not seen yet.
    waiting: Vec<u8>,
}

impl Messages {
    /// How long a proxy may take to end after the message that says why.
    const DELAY: Duration = Duration::from_millis(500);

    fn add(&mut self, bytes: &[u8]) {
        let room = MAX_CAPTURED_STDERR.saturating_sub(self.captured.len());
        self.captured
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
        self.is_truncated |= bytes.len() > room;
        self.waiting.extend_from_slice(bytes);
    }
}

fn lock(messages: &Mutex<Messages>) -> std::sync::MutexGuard<'_, Messages> {
    messages
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Show what the user has not seen of the messages of a proxy.
fn show_waiting(messages: &Mutex<Messages>) {
    let waiting = std::mem::take(&mut lock(messages).waiting);
    if !waiting.is_empty() {
        crate::utils::diagnostics::write_of_program(&waiting);
    }
}

async fn take_messages(mut stderr: ChildStderr, messages: &Mutex<Messages>) {
    let mut buffer = [0_u8; 4096];
    let mut due: Option<tokio::time::Instant> = None;
    loop {
        let delay = async {
            match due {
                Some(due) => tokio::time::sleep_until(due).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            read = stderr.read(&mut buffer) => match read {
                Ok(read) if read > 0 => {
                    let now = tokio::time::Instant::now();
                    let mut messages = lock(messages);
                    messages.add(&buffer[..read]);
                    if messages.waiting.len() > MAX_CAPTURED_STDERR {
                        due = Some(now);
                    } else {
                        due.get_or_insert(now + Messages::DELAY);
                    }
                }
                _ => return,
            },
            () = delay => {
                show_waiting(messages);
                due = None;
            }
        }
    }
}

#[cfg(unix)]
fn shell_command(command: &str) -> Command {
    let shell = std::env::var_os("SHELL")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| OsString::from("/bin/sh"));
    let mut process = Command::new(shell);
    process.arg("-c").arg(format!("exec {command}"));
    crate::utils::descriptors::only_standard_streams(process.as_std_mut());
    process
}

#[cfg(windows)]
fn shell_command(command: &str) -> Command {
    let shell = std::env::var_os("COMSPEC")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| OsString::from("cmd.exe"));
    let mut process = Command::new(shell);
    process.arg("/C").arg(command);
    process
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[test]
    fn expands_all_openssh_proxy_tokens() {
        let config = ProxyCommandConfig::new("echo %% %h %k %n %p %r", "original.example.com")
            .with_host_key_alias(Some("key-alias.example.com".to_string()));

        assert_eq!(
            config.expand("target.internal", 2200, "alice").unwrap(),
            "echo % target.internal key-alias.example.com original.example.com 2200 alice"
        );
    }

    #[test]
    fn rejects_unknown_proxy_tokens() {
        let config = ProxyCommandConfig::new("echo %x", "target");
        let error = config.expand("target", 22, "alice").unwrap_err();
        assert!(matches!(error, Error::InvalidProxyCommandToken { .. }));
        assert!(error.to_string().contains("%x"));
    }

    #[test]
    fn unused_endpoint_fields_and_escaped_tokens_are_not_validated() {
        let unsafe_value = "$(touch unused)";
        let config = ProxyCommandConfig::new("nc %h %p", unsafe_value)
            .with_host_key_alias(Some(unsafe_value.to_string()));
        assert_eq!(
            config.expand("target", 22, unsafe_value).unwrap(),
            "nc target 22"
        );

        for command in ["fixed-proxy", "echo %%h %%n %%r %%k"] {
            let config = ProxyCommandConfig::new(command, unsafe_value)
                .with_host_key_alias(Some(unsafe_value.to_string()));
            assert_eq!(
                config.expand(unsafe_value, 22, unsafe_value).unwrap(),
                command.replace("%%", "%")
            );
        }
        let config = ProxyCommandConfig::new("nc %h %p; echo %r", "alias");
        assert!(matches!(
            config.expand("target", 22, unsafe_value),
            Err(Error::UnsafeProxyCommandValue { token: "%r" })
        ));
    }

    #[tokio::test]
    async fn unsafe_endpoint_tokens_are_rejected_before_any_shell_side_effect() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("proxy-started");
        let substitution = format!("$(touch {})", marker.display());
        let backticks = format!("`touch {}`", marker.display());
        let values = [
            "",
            "two words",
            "host\toption",
            "host\ncommand",
            "host\rcommand",
            "host\0suffix",
            "-oProxyCommand=evil",
            "a;b",
            "a|b",
            "a&b",
            "a>b",
            "a<b",
            "a'b",
            "a\"b",
            "a\\b",
            "$USER",
            "${USER}",
            "*",
            "?",
            "[ab]",
            "{a,b}",
            "~root",
            "!value!",
            "%PATH%",
            "høst",
            "[::1]",
            "fe80::1%eth0",
            substitution.as_str(),
            backticks.as_str(),
        ];
        for token in ["%h", "%n", "%r", "%k"] {
            for value in values {
                for quoted_token in [
                    token.to_string(),
                    format!("'{token}'"),
                    format!("\"{token}\""),
                ] {
                    // A launch itself would create the marker, independently
                    // of whether the payload happens to work in this shell.
                    let command =
                        format!("touch {}; printf '%%s' {quoted_token}", marker.display());
                    let mut config = ProxyCommandConfig::new(command, "alias");
                    let mut host = "target";
                    let mut user = "alice";
                    match token {
                        "%h" => host = value,
                        "%n" => config.original_host = value.to_string(),
                        "%r" => user = value,
                        "%k" => config.host_key_alias = Some(value.to_string()),
                        _ => unreachable!(),
                    }
                    assert!(
                        matches!(
                            spawn_proxy_command(&config, host, 22, user),
                            Err(Error::UnsafeProxyCommandValue { token: rejected }) if rejected == token
                        ),
                        "accepted {token} value {value:?}"
                    );
                    assert!(!marker.exists(), "proxy shell was launched for {token}");
                }
            }
        }
    }

    #[tokio::test]
    async fn detailed_inventory_values_cannot_execute_proxy_shell_code() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("inventory-injection");
        for field in ["host", "user"] {
            let yaml = format!(
                "clusters:\n  test:\n    nodes:\n      - host: target\n        user: alice\n        {field}: '$(touch {})'\n",
                marker.display()
            );
            // Build a single occurrence of each key to exercise normal YAML
            // deserialization rather than duplicate-key handling.
            let yaml = if field == "host" {
                yaml.replace(
                    "      - host: target\n        user: alice",
                    "      - user: alice",
                )
            } else {
                yaml.replace("        user: alice\n", "")
            };
            let inventory: crate::config::Config = serde_saphyr::from_str(&yaml).unwrap();
            let nodes = inventory.resolve_nodes("test", Default::default()).unwrap();
            let node = &nodes[0];
            let proxy = ProxyCommandConfig::new("cat %h %r", "inventory-alias");
            assert!(matches!(
                spawn_proxy_command(&proxy, &node.host, node.port, &node.username),
                Err(Error::UnsafeProxyCommandValue { .. })
            ));
            assert!(!marker.exists());
        }
    }

    #[tokio::test]
    async fn environment_inventory_tokens_are_checked_after_expansion() {
        const PAYLOAD_ENV: &str = "BSSH_TEST_PROXY_TOKEN_PAYLOAD_326";
        if let Ok(payload) = std::env::var(PAYLOAD_ENV) {
            for field in ["host", "user"] {
                let yaml = if field == "host" {
                    format!(
                        "clusters:\n  test:\n    nodes:\n      - host: '${{{PAYLOAD_ENV}}}'\n        user: alice\n"
                    )
                } else {
                    format!(
                        "clusters:\n  test:\n    nodes:\n      - host: target\n        user: '${{{PAYLOAD_ENV}}}'\n"
                    )
                };
                let inventory: crate::config::Config = serde_saphyr::from_str(&yaml).unwrap();
                let nodes = inventory.resolve_nodes("test", Default::default()).unwrap();
                let node = &nodes[0];
                assert_eq!(
                    if field == "host" {
                        &node.host
                    } else {
                        &node.username
                    },
                    &payload
                );
                let proxy = ProxyCommandConfig::new("cat %h %r", "inventory-alias");
                assert!(matches!(
                    spawn_proxy_command(&proxy, &node.host, node.port, &node.username),
                    Err(Error::UnsafeProxyCommandValue { .. })
                ));
            }
            return;
        }
        // Give only a subprocess the environment override: parallel tests
        // must not observe process-global environment mutation.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("environment-injection");
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "ssh::tokio_client::proxy_command::tests::environment_inventory_tokens_are_checked_after_expansion", "--nocapture"])
            .env(PAYLOAD_ENV, format!("$(touch {})", marker.display()))
            .kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(10), child.output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn ipv6_aliases_and_quoted_pipeline_tokens_remain_literal_arguments() {
        let spec = crate::node::parse_node_spec("alice@[2001:db8::1]:2222").unwrap();
        let proxy = ProxyCommandConfig::new(
            "printf '%%s\\n' %h '%n' \"%k\" %p %r | tr A-Z a-z",
            "Prod_alias-1",
        )
        .with_host_key_alias(Some("Key_alias-1".to_string()));
        let mut session =
            spawn_proxy_command(&proxy, spec.host, spec.port.unwrap(), spec.user.unwrap()).unwrap();
        let mut output = String::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            session.stream.read_to_string(&mut output),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            output,
            "2001:db8::1\nprod_alias-1\nkey_alias-1\n2222\nalice\n"
        );
    }

    #[tokio::test]
    async fn shell_pipeline_is_preserved() {
        let config = ProxyCommandConfig::new("printf PROXY | tr A-Z a-z", "target");
        let mut session = spawn_proxy_command(&config, "target", 22, "alice").unwrap();
        let mut output = String::new();
        session.stream.read_to_string(&mut output).await.unwrap();
        assert_eq!(output, "proxy");
        assert!(
            session
                .process
                .wait_for_failure(Duration::from_secs(1))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn failure_captures_exit_status_and_stderr() {
        let config =
            ProxyCommandConfig::new("sh -c 'printf proxy\\ exploded >&2; exit 42'", "target");
        let session = spawn_proxy_command(&config, "target", 22, "alice").unwrap();
        let failure = session
            .process
            .wait_for_failure(Duration::from_secs(1))
            .await
            .expect("proxy must fail");
        assert!(failure.status.contains("42"));
        assert_eq!(failure.stderr, "proxy exploded");
        assert!(failure.command.contains("exit 42"));
    }

    #[test]
    fn fdpass_is_rejected_before_spawn() {
        let config = ProxyCommandConfig::new("echo unused", "target").with_fdpass(true);
        let error = match spawn_proxy_command(&config, "target", 22, "alice") {
            Ok(_) => panic!("ProxyUseFdpass must be rejected before spawn"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::ProxyUseFdpassUnsupported { .. }));
    }
}
