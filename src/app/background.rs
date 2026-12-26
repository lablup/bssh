// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Safe background-process supervision for SSH-compatible invocations.
//!
//! Tokio and russh may own worker threads by the time authentication finishes,
//! so calling `fork(2)` at that point would leave the child with an invalid
//! snapshot of their synchronization state. The foreground process instead
//! resolves enough configuration to decide whether detachment is needed, then
//! re-executes bssh before creating the SSH transport. The worker authenticates;
//! the supervisor either waits for its exit or becomes the foreground passenger
//! of a persistent control master.

use std::collections::BTreeMap;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use std::io::Write as _;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::{ExitStatus, Stdio};
#[cfg(unix)]
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result};
use bssh::ssh::{SessionPolicy, SessionRequest, TimeLimit, control::SessionOpenRequest};
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use bssh::ssh::control::{AttachOutcome, attach_session_within, verify_same_user};
#[cfg(unix)]
use bssh::utils::HeldSignals;
#[cfg(unix)]
use nix::sys::signal::Signal;
#[cfg(unix)]
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

const WORKER_SOCKET_ENV: &str = "BSSH_INTERNAL_BACKGROUND_SOCKET";
const WORKER_PARENT_ENV: &str = "BSSH_INTERNAL_BACKGROUND_PARENT";
/// The file next to the socket with the results of `Match exec` commands.
const EXEC_RESULTS_FILE: &str = "exec-results";
#[cfg(unix)]
const MAX_EVENT_BYTES: usize = 1024 * 1024;
#[cfg(unix)]
const MAX_PORTABLE_SOCKET_PATH_BYTES: usize = 100;
#[cfg(unix)]
const SUPERVISOR_ACK: u8 = 0xa5;
#[cfg(unix)]
const SUPERVISOR_ACK_TIMEOUT: Duration = Duration::from_secs(3);

/// A lifecycle transition sent by the authenticated worker to its supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BackgroundEvent {
    /// `-f`: authentication and forwarding setup completed successfully.
    Detached { exit_code: i32 },
    /// A ControlPersist master is ready; the supervisor owns the initial
    /// foreground session while the worker keeps the authenticated transport.
    PersistentMaster {
        control_path: PathBuf,
        session_request: Box<SessionOpenRequest>,
        invoking_policy: SessionPolicy,
        time_limit: Option<TimeLimit>,
    },
}

/// Which output still goes where the program was started. A process in the
/// background that keeps a pipe also keeps its reader waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptOutput {
    /// Both outputs of the remote command, until [`Self::end_of_command`].
    pub command: bool,
    /// Messages of bssh on standard error. Those in a file of `-E` always stay.
    pub messages: bool,
}

impl KeptOutput {
    /// What a persistent master keeps, which outlives its first session.
    pub const NOTHING: Self = Self {
        command: false,
        messages: false,
    };

    /// What `-f` keeps, as in OpenSSH: with `-v`, messages still appear, unless
    /// they go to a file.
    pub fn for_fork(session: &SessionPolicy, is_verbose: bool) -> Self {
        Self {
            command: !matches!(session.request, SessionRequest::None),
            messages: is_verbose && !bssh::utils::diagnostics::has_log_file(),
        }
    }

    /// Let the readers of the output see its end. The process may live on, for
    /// example as the master of other sessions.
    #[cfg(unix)]
    pub fn end_of_command(self) -> Result<()> {
        std::io::stdout().flush().ok();
        redirect_to_null(&self.unused_after_command())
    }

    #[cfg(not(unix))]
    pub fn end_of_command(self) -> Result<()> {
        Ok(())
    }

    #[cfg(unix)]
    fn unused_after_command(self) -> Vec<libc::c_int> {
        let mut unused = vec![libc::STDOUT_FILENO];
        unused.extend((!self.messages).then_some(libc::STDERR_FILENO));
        unused
    }
}

/// Worker-side notification channel, present only in the re-executed process.
#[derive(Debug)]
pub struct BackgroundWorker {
    socket_path: PathBuf,
    #[cfg(unix)]
    supervisor: Mutex<Option<Supervisor>>,
}

/// The connection to the process that the user has started.
#[cfg(unix)]
#[derive(Debug)]
struct Supervisor {
    /// Ends this process with the other one, until `detaching`.
    watch: tokio::task::JoinHandle<UnixStream>,
    detaching: CancellationToken,
}

impl BackgroundWorker {
    /// Discover a worker launched by this process's direct parent.
    ///
    /// Checking the recorded parent PID prevents LocalCommand, ProxyCommand,
    /// and other descendants from accidentally inheriting the internal role.
    pub fn from_environment() -> Result<Option<Self>> {
        let Some(socket_path) = std::env::var_os(WORKER_SOCKET_ENV) else {
            return Ok(None);
        };
        let recorded_parent = std::env::var(WORKER_PARENT_ENV)
            .context("Background worker is missing its parent PID")?
            .parse::<u32>()
            .context("Background worker parent PID is invalid")?;
        if recorded_parent != parent_process_id() {
            return Ok(None);
        }
        Ok(Some(Self {
            socket_path: PathBuf::from(socket_path),
            #[cfg(unix)]
            supervisor: Mutex::default(),
        }))
    }

    /// End this process when the supervisor ends, until [`Self::detach`]. For the
    /// user, both are one program, so a signal for one of them ends the login.
    #[cfg(unix)]
    pub async fn follow_supervisor(&mut self) -> Result<()> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .await
            .with_context(|| {
                format!(
                    "Could not connect to background supervisor '{}'",
                    self.socket_path.display()
                )
            })?;
        wait_for_supervisor_ack(&mut stream).await?;
        let detaching = CancellationToken::new();
        let watch = tokio::spawn({
            let detaching = detaching.clone();
            async move {
                tokio::select! {
                    biased;
                    () = detaching.cancelled() => stream,
                    // It never sends anything, so this is its end. Leaving with
                    // `exit` restores the terminal.
                    _ = stream.read_u8() => std::process::exit(255),
                }
            }
        });
        *self
            .supervisor
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = Some(Supervisor { watch, detaching });
        Ok(())
    }

    #[cfg(not(unix))]
    pub async fn follow_supervisor(&mut self) -> Result<()> {
        Ok(())
    }

    /// The results of the `Match exec` commands that the supervisor ran to find
    /// out whether it needs this worker. Another run could give other ones.
    pub fn exec_results(&self) -> Result<BTreeMap<String, bool>> {
        let path = self.socket_path.with_file_name(EXEC_RESULTS_FILE);
        take_exec_results(&path).with_context(|| format!("Could not read '{}'", path.display()))
    }

    /// Detach the authenticated worker and report readiness to the supervisor.
    ///
    /// The worker keeps what is in `kept` and prints nothing else from then on.
    #[cfg(unix)]
    pub async fn detach(&self, event: &BackgroundEvent, kept: KeptOutput) -> Result<()> {
        let supervisor = self
            .supervisor
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .context("The background worker has no supervisor")?;
        supervisor.detaching.cancel();
        let mut stream = supervisor.watch.await?;
        detach_process(kept)?;
        write_event(&mut stream, event).await?;
        stream.shutdown().await?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub async fn detach(&self, _event: &BackgroundEvent, _kept: KeptOutput) -> Result<()> {
        let _ = &self.socket_path;
        anyhow::bail!("background-after-authentication currently requires Unix")
    }
}

/// Re-execute a single-destination SSH invocation and proxy its lifecycle.
///
/// `exec_results` are the ones for [`BackgroundWorker::exec_results`].
#[cfg(unix)]
pub async fn supervise(args: &[String], exec_results: &BTreeMap<String, bool>) -> Result<i32> {
    let socket_dir = create_socket_directory()?;
    let socket_path = socket_dir.join("s");
    let listener = UnixListener::bind(&socket_path).with_context(|| {
        format!(
            "Could not bind background supervisor socket '{}'",
            socket_path.display()
        )
    })?;
    set_owner_only(&socket_path, 0o600)?;
    let exec_results_path = socket_dir.join(EXEC_RESULTS_FILE);
    let _cleanup = SocketDirectoryGuard {
        files: [socket_path.clone(), exec_results_path.clone()],
        directory: socket_dir,
    };
    write_exec_results(&exec_results_path, exec_results)
        .with_context(|| format!("Could not write '{}'", exec_results_path.display()))?;

    let executable = std::env::current_exe().context("Could not locate the bssh executable")?;
    let mut command = tokio::process::Command::new(executable);
    command
        .args(args.iter().skip(1))
        .env(WORKER_SOCKET_ENV, &socket_path)
        .env(WORKER_PARENT_ENV, std::process::id().to_string())
        // The worker remains the foreground SSH client for ordinary calls, so
        // piped input must survive the re-exec. `-f` replaces this descriptor
        // with /dev/null only after authentication has completed.
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(false);
    let mut child = command
        .spawn()
        .context("Could not start background worker")?;

    // The worker may have changed the terminal, so it has to end first.
    let signals = HeldSignals::new();
    let report = tokio::select! {
        report = wait_for_worker(&listener, &mut child) => report?,
        signal = signals.arrived() => {
            end_worker(&mut child, signal).await;
            signals.take_effect()?;
            return Ok(255);
        }
    };
    // One may have come at the same moment.
    signals.take_effect()?;
    match report {
        WorkerReport::Ended(status) => exit_status_code(status),
        WorkerReport::Event(BackgroundEvent::Detached { exit_code }) => Ok(exit_code),
        WorkerReport::Event(BackgroundEvent::PersistentMaster {
            control_path,
            session_request,
            invoking_policy,
            time_limit,
        }) => match attach_session_within(
            &control_path,
            *session_request,
            &invoking_policy,
            time_limit.as_ref(),
        )
        .await?
        {
            AttachOutcome::ExitStatus(status) => Ok(i32::try_from(status).unwrap_or(255)),
            AttachOutcome::Refused(refusal) => anyhow::bail!("{refusal}"),
            AttachOutcome::NoMaster => anyhow::bail!(
                "Persistent control master disappeared before the initial session attached"
            ),
        },
    }
}

#[cfg(unix)]
enum WorkerReport {
    Event(BackgroundEvent),
    /// It has done everything in the foreground, or it has failed.
    Ended(ExitStatus),
}

#[cfg(unix)]
async fn wait_for_worker(
    listener: &UnixListener,
    child: &mut tokio::process::Child,
) -> Result<WorkerReport> {
    let accepted = tokio::select! {
        accepted = listener.accept() => accepted,
        status = child.wait() => {
            let status = status.context("Could not wait for bssh worker")?;
            return Ok(WorkerReport::Ended(status));
        }
    };
    let (mut stream, _) = accepted.context("Could not accept the background worker")?;
    verify_same_user(&stream).context("Rejected background worker owned by another user")?;
    let event = async {
        stream.write_u8(SUPERVISOR_ACK).await?;
        read_event(&mut stream).await
    }
    .await;
    match event {
        Ok(event) => Ok(WorkerReport::Event(event)),
        // It has closed the connection, so it is about to end.
        Err(error) if error.is::<std::io::Error>() => {
            let status = child.wait().await;
            status
                .context("Could not wait for bssh worker")
                .map(WorkerReport::Ended)
        }
        Err(error) => Err(error),
    }
}

/// End the worker with `signal`, or with SIGKILL if that is not enough.
#[cfg(unix)]
async fn end_worker(child: &mut tokio::process::Child, signal: Signal) {
    let steps = [
        // A terminal sends its signals to the worker as well.
        (None, Duration::from_millis(200)),
        (Some(signal), Duration::from_secs(3)),
        (Some(Signal::SIGKILL), Duration::from_secs(3)),
    ];
    for (signal, limit) in steps {
        let pid = child.id().and_then(|pid| i32::try_from(pid).ok());
        if let (Some(signal), Some(pid)) = (signal, pid) {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
        }
        if tokio::time::timeout(limit, child.wait()).await.is_ok() {
            return;
        }
    }
}

/// Write the results of `Match exec` to a new file for this user only.
#[cfg(unix)]
fn write_exec_results(path: &Path, results: &BTreeMap<String, bool>) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&serde_json::to_vec(results)?)?;
    Ok(())
}

/// Read the results of `Match exec` and delete the file, so that nothing is left
/// if a process is killed. They select settings, so only the file that
/// [`write_exec_results`] made is good enough.
#[cfg(unix)]
fn take_exec_results(path: &Path) -> Result<BTreeMap<String, bool>> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no arguments and cannot fail.
    let user = unsafe { libc::geteuid() };
    anyhow::ensure!(
        metadata.is_file() && metadata.uid() == user && metadata.mode() & 0o077 == 0,
        "It is not a private file of this user"
    );
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    std::fs::remove_file(path)?;
    Ok(serde_json::from_slice(&content)?)
}

#[cfg(not(unix))]
fn take_exec_results(_path: &std::path::Path) -> Result<BTreeMap<String, bool>> {
    anyhow::bail!("background-after-authentication currently requires Unix")
}

#[cfg(unix)]
async fn wait_for_supervisor_ack(stream: &mut UnixStream) -> Result<()> {
    let acknowledgement = tokio::time::timeout(SUPERVISOR_ACK_TIMEOUT, stream.read_u8())
        .await
        .context("Timed out waiting for background supervisor authentication")??;
    anyhow::ensure!(
        acknowledgement == SUPERVISOR_ACK,
        "Background supervisor sent an invalid authentication acknowledgement"
    );
    Ok(())
}

#[cfg(not(unix))]
pub async fn supervise(_args: &[String], _exec_results: &BTreeMap<String, bool>) -> Result<i32> {
    anyhow::bail!("background-after-authentication currently requires Unix")
}

#[cfg(unix)]
async fn write_event(stream: &mut UnixStream, event: &BackgroundEvent) -> Result<()> {
    let payload = serde_json::to_vec(event).context("Could not encode background event")?;
    anyhow::ensure!(
        payload.len() <= MAX_EVENT_BYTES,
        "Background event exceeds {MAX_EVENT_BYTES} bytes"
    );
    let length = u32::try_from(payload.len()).context("Background event length overflow")?;
    stream.write_u32(length).await?;
    stream.write_all(&payload).await?;
    Ok(())
}

#[cfg(unix)]
async fn read_event(stream: &mut UnixStream) -> Result<BackgroundEvent> {
    let length = usize::try_from(stream.read_u32().await?)
        .context("Background event length is not representable")?;
    anyhow::ensure!(
        length <= MAX_EVENT_BYTES,
        "Background event exceeds {MAX_EVENT_BYTES} bytes"
    );
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload).await?;
    serde_json::from_slice(&payload).context("Could not decode background event")
}

#[cfg(unix)]
fn create_socket_directory() -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;

    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let component = format!("bssh-{}-{}", std::process::id(), &nonce[..12]);
    let temp_directory = std::env::temp_dir();
    let parent = socket_parent_for(&temp_directory, &component);
    let directory = parent.join(component);
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    builder
        .create(&directory)
        .with_context(|| format!("Could not create '{}'", directory.display()))?;
    Ok(directory)
}

#[cfg(unix)]
fn socket_parent_for<'a>(temp_directory: &'a Path, component: &str) -> &'a Path {
    let candidate = temp_directory.join(component).join("s");
    if candidate.as_os_str().as_encoded_bytes().len() < MAX_PORTABLE_SOCKET_PATH_BYTES {
        temp_directory
    } else {
        Path::new("/tmp")
    }
}

#[cfg(unix)]
fn set_owner_only(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("Could not restrict permissions on '{}'", path.display()))
}

#[cfg(unix)]
fn detach_process(kept: KeptOutput) -> Result<()> {
    nix::unistd::setsid().context("Could not create background process session")?;
    std::io::stdout().flush().ok();
    std::io::stderr().flush().ok();
    if !kept.messages {
        bssh::utils::diagnostics::discard_unless_in_file()?;
    }
    redirect_to_null(&[libc::STDIN_FILENO])?;
    if kept.command {
        return Ok(());
    }
    redirect_to_null(&kept.unused_after_command())
}

#[cfg(unix)]
fn redirect_to_null(descriptors: &[libc::c_int]) -> Result<()> {
    use std::os::fd::AsRawFd as _;

    let null = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .context("Could not open /dev/null for background process")?;
    for &descriptor in descriptors {
        // SAFETY: `null` remains open for the entire loop, and each target is a
        // conventional process-owned standard descriptor. `dup2` atomically
        // replaces only that descriptor and does not copy Tokio/russh memory.
        if unsafe { libc::dup2(null.as_raw_fd(), descriptor) } == -1 {
            return Err(std::io::Error::last_os_error())
                .context("Could not redirect background process standard I/O");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn exit_status_code(status: ExitStatus) -> Result<i32> {
    if let Some(code) = status.code() {
        return Ok(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;

        if let Some(signal) = status.signal() {
            return Ok(128 + signal);
        }
    }
    anyhow::bail!("bssh worker terminated without an exit status")
}

#[cfg(unix)]
fn parent_process_id() -> u32 {
    u32::try_from(nix::unistd::getppid().as_raw()).unwrap_or_default()
}

#[cfg(not(unix))]
fn parent_process_id() -> u32 {
    0
}

#[cfg(unix)]
struct SocketDirectoryGuard {
    files: [PathBuf; 2],
    directory: PathBuf,
}

#[cfg(unix)]
impl Drop for SocketDirectoryGuard {
    fn drop(&mut self) {
        for path in &self.files {
            if let Err(error) = std::fs::remove_file(path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::debug!(path = %path.display(), "Could not remove supervisor file: {error}");
            }
        }
        if let Err(error) = std::fs::remove_dir(&self.directory)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(path = %self.directory.display(), "Could not remove supervisor directory: {error}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use bssh::ssh::SessionRequest;

    /// Whoever can write the file chooses the settings of this run.
    #[test]
    fn results_of_match_exec_come_only_from_a_private_file() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let directory = tempfile::tempdir().unwrap();
        let worker = BackgroundWorker {
            socket_path: directory.path().join("s"),
            supervisor: Mutex::default(),
        };
        let path = directory.path().join(EXEC_RESULTS_FILE);
        let results = BTreeMap::from([("test 'a b' = c".to_string(), true)]);
        let content = serde_json::to_vec(&results).unwrap();
        let write = |path: &Path, mode| {
            std::fs::write(path, &content).unwrap();
            set_owner_only(path, mode).unwrap();
        };

        write(&path, 0o600);
        assert_eq!(worker.exec_results().unwrap(), results);
        // Nothing is left if one of the processes is killed.
        assert!(!path.exists());
        assert!(worker.exec_results().is_err());

        for mode in [0o620, 0o602, 0o640] {
            write(&path, mode);
            assert!(worker.exec_results().is_err(), "{mode:o}");
            std::fs::remove_file(&path).unwrap();
        }
        let other = directory.path().join("other");
        write(&other, 0o600);
        symlink(&other, &path).unwrap();
        assert!(worker.exec_results().is_err());
        std::fs::remove_file(&path).unwrap();
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(worker.exec_results().is_err());
        assert_eq!(
            std::fs::metadata(&other).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn socket_parent_avoids_long_platform_temp_paths() {
        let short = Path::new("/tmp");
        assert_eq!(socket_parent_for(short, "bssh-123-0123456789ab"), short);

        let long = PathBuf::from(format!("/{}", "x".repeat(120)));
        assert_eq!(
            socket_parent_for(&long, "bssh-123-0123456789ab"),
            Path::new("/tmp")
        );
    }

    #[tokio::test]
    async fn event_frame_round_trips_and_preserves_session_policy() {
        let (mut writer, mut reader) = UnixStream::pair().expect("unix stream pair");
        let event = BackgroundEvent::PersistentMaster {
            control_path: PathBuf::from("/tmp/control-test"),
            session_request: Box::new(
                SessionOpenRequest::new(
                    SessionPolicy {
                        environment: vec![("LANG".into(), "C".into())],
                        local_command: None,
                        identity_agent: Default::default(),
                        forward_agent: false,
                        request_pty: false,
                        pty_required: false,
                        stdin_null: true,
                        request: SessionRequest::Exec("true".into()),
                        escape_char: Default::default(),
                    },
                    None,
                )
                .expect("valid session request"),
            ),
            invoking_policy: SessionPolicy {
                environment: Vec::new(),
                local_command: Some("true".into()),
                identity_agent: Default::default(),
                forward_agent: false,
                request_pty: false,
                pty_required: false,
                stdin_null: false,
                request: SessionRequest::Exec("true".into()),
                escape_char: Default::default(),
            },
            time_limit: TimeLimit::new(Some(5), "host", 22),
        };
        let expected = event.clone();
        let write = tokio::spawn(async move { write_event(&mut writer, &event).await });
        assert_eq!(read_event(&mut reader).await.unwrap(), expected);
        write.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn worker_waits_for_authenticated_supervisor_acknowledgement() {
        let (mut supervisor, mut worker) = UnixStream::pair().expect("unix stream pair");
        let waiting = tokio::spawn(async move { wait_for_supervisor_ack(&mut worker).await });

        tokio::task::yield_now().await;
        assert!(
            !waiting.is_finished(),
            "worker must not detach before the supervisor authenticates it"
        );
        supervisor
            .write_u8(SUPERVISOR_ACK)
            .await
            .expect("write supervisor acknowledgement");
        waiting
            .await
            .expect("join acknowledgement waiter")
            .expect("accept authenticated supervisor acknowledgement");
    }

    #[tokio::test(start_paused = true)]
    async fn worker_supervisor_acknowledgement_wait_is_bounded() {
        let (_supervisor, mut worker) = UnixStream::pair().expect("unix stream pair");
        let waiting = tokio::spawn(async move { wait_for_supervisor_ack(&mut worker).await });

        tokio::time::advance(SUPERVISOR_ACK_TIMEOUT).await;

        let error = waiting
            .await
            .expect("join acknowledgement waiter")
            .expect_err("silent supervisor acknowledgement must time out");
        assert!(
            error
                .to_string()
                .contains("Timed out waiting for background supervisor authentication")
        );
    }
}
