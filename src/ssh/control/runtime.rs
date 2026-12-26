// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Live bssh control-master runtime.

use std::fmt;

/// Why a session did not start on the shared connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The server allows no more sessions on it.
    ByServer,
    /// The master has just ended.
    ByEndOfMaster,
    /// The master has to ask the user first, and cannot.
    WithoutQuestion,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ByServer => "The server refuses more sessions on the shared connection",
            Self::ByEndOfMaster => "The control master ended before the session started",
            Self::WithoutQuestion => {
                "The control master could not ask whether to allow the session"
            }
        })
    }
}

#[cfg(unix)]
mod unix {
    use std::collections::BTreeMap;
    use std::fmt;
    use std::io;
    use std::os::fd::AsFd as _;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use anyhow::{Context, Result};
    use tokio::io::{AsyncWrite, AsyncWriteExt as _};
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, mpsc, watch};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::AbortOnDropHandle;

    use crate::forwarding::ForwardedConnections;
    use crate::forwarding::{ForwardingDirective, ForwardingPlan};
    use crate::pty::{LocalScreen, LocalTerminal, PtyMessage, SessionInput};
    use crate::ssh::ssh_config::diagnostic::escape_field;
    use crate::ssh::tokio_client::exchange::{NO_TERMINAL, SessionOutput, StreamInput};
    use crate::ssh::tokio_client::login_prompt::{confirm, lock_auth_prompt};
    use crate::ssh::tokio_client::{
        AddressFamily, Client, CommandOutput, Error, TerminalRequest, process_stdin,
    };
    use crate::ssh::{LEFT_SESSION_STATUS, SessionPolicy, SessionRequest, TimeLimit};

    use super::super::{
        AttachPermission, CONTROL_PROTOCOL_VERSION, ControlCommand, ControlData, ControlDataStream,
        ControlMessage, ControlOperation, ControlPersist, ControlProtocolError, ControlRequest,
        ControlResponse, ControlResponseKind, SessionOpenRequest, WindowSize, bind_control_socket,
        connect_control_socket, read_control_message, verify_same_user, write_control_message,
    };
    use super::Refusal;

    const HELLO_REQUEST_ID: u64 = 0;
    const OPERATION_REQUEST_ID: u64 = 1;
    const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
    const CONTROL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_CONTROL_CLIENTS: usize = 128;
    /// How long a master waits after an error before it takes the next client.
    const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
    /// How often the master looks whether a client is gone whose input has ended.
    const CLIENT_CHECK_INTERVAL: Duration = Duration::from_millis(500);
    /// How long the end of a session may take after its client is gone.
    const CLIENT_END_LIMIT: Duration = Duration::from_secs(5);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttachOutcome {
        NoMaster,
        /// Nothing has started. LocalCommand has run.
        Refused(Refusal),
        ExitStatus(u32),
    }

    /// What [`prepare_attached_session`] has reached.
    pub enum PreparedSession {
        NoMaster,
        /// See [`AttachOutcome::Refused`].
        Refused(Refusal),
        Opened(AttachedSession),
    }

    /// The code of the error that a master sends for [`Refusal::ByServer`].
    const SESSION_REFUSED: &str = "session_refused";
    /// The error code if `ControlMaster ask` has nobody to ask.
    const CANNOT_ASK: &str = "cannot_ask";
    const PERMISSION_DENIED: &str = "permission_denied";

    /// The code of the error that a master sends for a session without an exit
    /// status.
    const SESSION_FAILED: &str = "session_failed";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MasterSignal {
        Exit,
        Stop,
    }

    pub struct RunningControlMaster {
        signal: mpsc::Sender<MasterSignal>,
        forwarded: ForwardedConnections,
        active_sessions: watch::Receiver<usize>,
        task: JoinHandle<Result<()>>,
    }

    impl RunningControlMaster {
        pub async fn shutdown_immediately(self) -> Result<()> {
            let _ = self.signal.send(MasterSignal::Exit).await;
            join_master(self.task).await
        }

        /// Apply ControlPersist after the initial invocation finishes.
        pub async fn finish_after_initial(
            mut self,
            persist: ControlPersist,
            initial_request_was_none: bool,
        ) -> Result<()> {
            if matches!(persist, ControlPersist::Disabled) && !initial_request_was_none {
                let _ = self.signal.send(MasterSignal::Stop).await;
                return join_master(self.task).await;
            }
            let Some(timeout) = persist.timeout() else {
                return join_master(self.task).await;
            };
            loop {
                if *self.active_sessions.borrow() != 0 {
                    tokio::select! {
                        result = &mut self.task => return flatten_master_join(result),
                        changed = self.active_sessions.changed() => {
                            if changed.is_err() {
                                return join_master(self.task).await;
                            }
                        }
                    }
                    continue;
                }
                let idle = self.forwarded.wait_for_pause(timeout);
                tokio::pin!(idle);
                tokio::select! {
                    result = &mut self.task => return flatten_master_join(result),
                    changed = self.active_sessions.changed() => {
                        if changed.is_err() {
                            return join_master(self.task).await;
                        }
                    }
                    () = &mut idle => {
                        let _ = self.signal.send(MasterSignal::Stop).await;
                        return join_master(self.task).await;
                    }
                }
            }
        }
    }

    async fn join_master(task: JoinHandle<Result<()>>) -> Result<()> {
        flatten_master_join(task.await)
    }

    fn flatten_master_join(result: Result<Result<()>, tokio::task::JoinError>) -> Result<()> {
        result.context("Control master task failed to join")?
    }

    pub fn start_control_master(
        path: &Path,
        client: Client,
        require_confirmation: bool,
    ) -> Result<RunningControlMaster> {
        start_control_master_with_bootstrap_session(path, client, require_confirmation, false)
    }

    /// Start a master and optionally let its own initial foreground passenger
    /// attach without an `ask` prompt. Subsequent shared sessions still honor
    /// `require_confirmation`.
    pub fn start_control_master_with_bootstrap_session(
        path: &Path,
        client: Client,
        require_confirmation: bool,
        allow_bootstrap_session: bool,
    ) -> Result<RunningControlMaster> {
        start_control_master_with_bootstrap_session_and_forwarding_policy(
            path,
            client,
            require_confirmation,
            allow_bootstrap_session,
            Vec::new(),
        )
    }

    /// Start a master with the destination's authoritative remote-open policy.
    ///
    /// Control passengers may add forwarding listeners, but must never widen
    /// the policy selected when the authenticated transport was created.
    pub fn start_control_master_with_bootstrap_session_and_forwarding_policy(
        path: &Path,
        client: Client,
        permission: impl Into<AttachPermission>,
        allow_bootstrap_session: bool,
        permit_remote_open: Vec<String>,
    ) -> Result<RunningControlMaster> {
        let permission = permission.into();
        let (listener, guard) = bind_control_socket(path)?;
        let (signal_tx, signal_rx) = mpsc::channel(8);
        let (active_tx, active_rx) = watch::channel(0usize);
        let task_signal = signal_tx.clone();
        let forwarded = client.forwarded_connections().clone();
        let task = tokio::spawn(async move {
            serve_control_master(
                listener,
                guard,
                client,
                permission,
                allow_bootstrap_session,
                permit_remote_open,
                signal_rx,
                task_signal,
                active_tx,
            )
            .await
        });
        Ok(RunningControlMaster {
            signal: signal_tx,
            forwarded,
            active_sessions: active_rx,
            task,
        })
    }

    pub async fn attach_session(
        path: &Path,
        session: SessionOpenRequest,
        invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<AttachOutcome> {
        attach_session_within(path, session, invoking_policy, None).await
    }

    /// The same with a limit for the session. At its end, the master ends the
    /// session on the server, and nothing else on the connection.
    pub async fn attach_session_within(
        path: &Path,
        session: SessionOpenRequest,
        invoking_policy: &crate::ssh::SessionPolicy,
        limit: Option<&TimeLimit>,
    ) -> Result<AttachOutcome> {
        let prepare = async |stream| match stream {
            Ok(stream) => AttachedSession::open(stream, session).await,
            Err(prepared) => Ok(prepared),
        };
        let stream = greet_and_run_local_command(path, invoking_policy).await?;
        let session = async {
            match prepare(stream).await? {
                PreparedSession::NoMaster => Ok(AttachOutcome::NoMaster),
                PreparedSession::Refused(refusal) => Ok(AttachOutcome::Refused(refusal)),
                PreparedSession::Opened(attached) => {
                    attached.finish().await.map(AttachOutcome::ExitStatus)
                }
            }
        };
        TimeLimit::apply(limit, session).await?
    }

    /// Complete the hello and OpenSession exchange without starting local I/O.
    /// Callers implementing `-f` may safely detach after this returns because
    /// the master has authenticated the control peer and accepted the session.
    pub async fn prepare_attached_session(
        path: &Path,
        session: SessionOpenRequest,
        invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<PreparedSession> {
        match greet_and_run_local_command(path, invoking_policy).await? {
            Ok(stream) => AttachedSession::open(stream, session).await,
            Err(prepared) => Ok(prepared),
        }
    }

    /// Connect to the master at `path` and run LocalCommand, which only counts if
    /// there is a master. The inner error is the result without a connection.
    async fn greet_and_run_local_command(
        path: &Path,
        policy: &SessionPolicy,
    ) -> Result<Result<UnixStream, PreparedSession>> {
        let Some(stream) = greet_master(path).await? else {
            return Ok(Err(PreparedSession::NoMaster));
        };
        let start = Instant::now();
        policy.run_local_command().await;
        if start.elapsed() < CONTROL_HANDSHAKE_TIMEOUT / 3 {
            return Ok(Ok(stream));
        }
        // The master does not wait for the request that long.
        drop(stream);
        Ok(greet_master(path)
            .await?
            .ok_or(PreparedSession::Refused(Refusal::ByEndOfMaster)))
    }

    /// Connect to the master at `path`. `None` if nothing usable answers there.
    async fn greet_master(path: &Path) -> Result<Option<UnixStream>> {
        let mut stream = match tokio::time::timeout(
            CONTROL_HANDSHAKE_TIMEOUT,
            connect_control_socket(path),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Err(_) => {
                tracing::debug!(path = %path.display(), "Control master connect timed out; falling back");
                return Ok(None);
            }
            Ok(Err(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        // The master ended in between.
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) || error.raw_os_error() == Some(libc::ENOTSOCK) =>
            {
                return Ok(None);
            }
            Ok(Err(error)) => {
                return Err(error).with_context(|| {
                    format!("Could not connect to control master '{}'", path.display())
                });
            }
        };
        match tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, perform_hello(&mut stream)).await {
            Ok(Ok(())) => Ok(Some(stream)),
            Ok(Err(error)) => {
                tracing::debug!(path = %path.display(), "Control master handshake failed; falling back: {error:#}");
                Ok(None)
            }
            Err(_) => {
                tracing::debug!(path = %path.display(), "Control master handshake timed out; falling back");
                Ok(None)
            }
        }
    }

    pub struct AttachedSession {
        stream: UnixStream,
        session_id: u64,
        policy: SessionPolicy,
        resizes: bool,
    }

    impl AttachedSession {
        async fn open(
            mut stream: UnixStream,
            mut session: SessionOpenRequest,
        ) -> Result<PreparedSession> {
            if session.policy.uses_local_terminal() {
                let (columns, rows) = crate::pty::get_terminal_size()?;
                session.size = Some(WindowSize { columns, rows });
            }
            let request = ControlMessage::Request(ControlRequest {
                request_id: OPERATION_REQUEST_ID,
                operation: ControlOperation::OpenSession(session.clone()),
            });
            let answer = async {
                write_control_message(&mut stream, &request).await?;
                read_control_message(&mut stream).await
            };
            let answer = match answer.await {
                // A master says that the session is open before it starts.
                Err(ControlProtocolError::Io(error)) => {
                    tracing::debug!("The control master does not answer: {error}");
                    return Ok(PreparedSession::Refused(Refusal::ByEndOfMaster));
                }
                answer => answer.map_err(shared_session_failed)?,
            };
            let opened = response_to(OPERATION_REQUEST_ID, answer)?;
            let (session_id, resizes) = match opened {
                ControlResponseKind::SessionOpened {
                    session_id,
                    resizes,
                    without_agent,
                } => {
                    if without_agent {
                        crate::diagnosticln!(
                            "Warning: the control master does not forward the agent. Start it with -A, or use another connection with -S none."
                        );
                    }
                    (session_id, resizes)
                }
                ControlResponseKind::Error { code, message } if code == SESSION_REFUSED => {
                    tracing::debug!("The shared connection takes no more sessions: {message}");
                    return Ok(PreparedSession::Refused(Refusal::ByServer));
                }
                ControlResponseKind::Error { code, message } if code == CANNOT_ASK => {
                    tracing::debug!("The control master gives no permission: {message}");
                    return Ok(PreparedSession::Refused(Refusal::WithoutQuestion));
                }
                ControlResponseKind::Error { code, message } => {
                    anyhow::bail!(shared_session_failed(format_args!(
                        "control master rejected session ({code}): {message}"
                    )))
                }
                response => {
                    anyhow::bail!("unexpected control response while opening session: {response:?}")
                }
            };
            Ok(PreparedSession::Opened(Self {
                stream,
                session_id,
                policy: session.policy,
                resizes,
            }))
        }

        pub async fn finish(self) -> Result<u32> {
            run_attached_session(self.stream, self.session_id, &self.policy, self.resizes).await
        }
    }

    pub async fn send_control_command(
        path: &Path,
        command: ControlCommand,
        forwards: Vec<crate::forwarding::ForwardingDirective>,
        address_family: crate::ssh::tokio_client::AddressFamily,
    ) -> Result<ControlResponseKind> {
        let mut stream =
            tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, connect_control_socket(path))
                .await
                .context("Timed out connecting to control master")?
                .with_context(|| format!("No control master is running at '{}'", path.display()))?;
        tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, perform_hello(&mut stream))
            .await
            .context("Timed out negotiating with control master")??;
        write_control_message(
            &mut stream,
            &ControlMessage::Request(ControlRequest {
                request_id: OPERATION_REQUEST_ID,
                operation: ControlOperation::Command {
                    command,
                    forwards,
                    address_family,
                },
            }),
        )
        .await?;
        let response = read_response(&mut stream, OPERATION_REQUEST_ID).await?;
        match response {
            ControlResponseKind::Error { code, message } => {
                anyhow::bail!("control command failed ({code}): {message}")
            }
            response => Ok(response),
        }
    }

    async fn run_attached_session(
        stream: UnixStream,
        session_id: u64,
        policy: &SessionPolicy,
        resizes: bool,
    ) -> Result<u32> {
        let (mut reader, writer) = stream.into_split();
        if policy.uses_local_terminal() {
            let mut terminal = LocalTerminal::open(policy)?;
            let mut screen = Screen::Terminal(&mut terminal.screen);
            let output = show_output(&mut reader, session_id, &mut screen);
            let input = &mut terminal.input;
            let result = relay_until_end(output, input, writer, session_id, resizes).await;
            terminal.close(matches!(result, Ok(Some(_))));
            return Ok(result?.unwrap_or(LEFT_SESSION_STATUS));
        }
        let mut screen = Screen::Streams {
            stdout: tokio::io::stdout(),
            stderr: Some(tokio::io::stderr()),
        };
        let output = show_output(&mut reader, session_id, &mut screen);
        let source: Box<dyn tokio::io::AsyncRead + Send + Unpin> = if policy.stdin_null {
            Box::new(tokio::io::empty())
        } else {
            process_stdin::open()?
        };
        let mut input = StreamInput::new(source);
        let status = relay_until_end(output, &mut input, writer, session_id, false).await?;
        Ok(status.unwrap_or(LEFT_SESSION_STATUS))
    }

    /// Returns the exit status, or `None` if the user left the session or reads
    /// nothing more. The master learns that from the end of the connection.
    async fn relay_until_end(
        output: impl Future<Output = Result<Option<u32>>>,
        input: &mut impl SessionInput,
        writer: OwnedWriteHalf,
        session_id: u64,
        resizes: bool,
    ) -> Result<Option<u32>> {
        tokio::pin!(output);
        let mut writer = writer;
        let input = send_input(input, &mut writer, session_id, resizes);
        tokio::pin!(input);
        tokio::select! {
            biased;
            status = &mut output => return status,
            result = &mut input => match result {
                Ok(()) => return Ok(None),
                // The answer of the master tells more.
                Err(InputFailure::Master(error)) => {
                    tracing::debug!("The control master takes no more input: {error}");
                }
                Err(InputFailure::Local(error)) => anyhow::bail!(error),
            },
        }
        output.await
    }

    enum InputFailure {
        Master(ControlProtocolError),
        Local(String),
    }

    impl From<ControlProtocolError> for InputFailure {
        fn from(error: ControlProtocolError) -> Self {
            Self::Master(error)
        }
    }

    /// Returns when the user leaves the session.
    async fn send_input(
        input: &mut impl SessionInput,
        writer: &mut OwnedWriteHalf,
        session_id: u64,
        resizes: bool,
    ) -> std::result::Result<(), InputFailure> {
        let mut sequence = 0u64;
        loop {
            let (payload, eof) = match input.next(true).await {
                PtyMessage::LocalInput(data) => (data.to_vec(), false),
                PtyMessage::InputEnd => (Vec::new(), true),
                PtyMessage::Resize { width, height } => {
                    if resizes {
                        let size = WindowSize {
                            columns: width,
                            rows: height,
                        };
                        write_control_message(writer, &ControlMessage::Resize(size)).await?;
                    }
                    continue;
                }
                PtyMessage::Terminate => return Ok(()),
                PtyMessage::Error(error) => return Err(InputFailure::Local(error)),
                PtyMessage::RemoteOutput(_) => continue,
            };
            let message = ControlMessage::Data(ControlData {
                session_id,
                stream: ControlDataStream::Stdin,
                sequence,
                payload,
                eof,
            });
            write_control_message(writer, &message).await?;
            sequence = sequence.saturating_add(1);
        }
    }

    enum Screen<'a> {
        Terminal(&'a mut LocalScreen),
        /// Nobody may read the messages, which does not end the session.
        Streams {
            stdout: tokio::io::Stdout,
            stderr: Option<tokio::io::Stderr>,
        },
    }

    impl Screen<'_> {
        /// The message for the user is part of the output.
        fn go_on_without_terminal(&mut self) {
            if let Self::Terminal(screen) = self {
                screen.leave_raw_mode();
            }
        }

        async fn show(&mut self, stream: ControlDataStream, payload: Vec<u8>) -> io::Result<()> {
            async fn write<W: AsyncWrite + Unpin>(
                target: &mut W,
                payload: &[u8],
            ) -> io::Result<()> {
                target.write_all(payload).await?;
                target.flush().await
            }
            match (self, stream) {
                (Self::Terminal(screen), ControlDataStream::Stdout) => {
                    screen.write(&CommandOutput::StdOut(payload.into()))
                }
                (Self::Terminal(screen), ControlDataStream::Stderr) => {
                    screen.write(&CommandOutput::StdErr(payload.into()))
                }
                (Self::Streams { stdout, .. }, ControlDataStream::Stdout) => {
                    write(stdout, &payload).await
                }
                (Self::Streams { stderr, .. }, ControlDataStream::Stderr) => {
                    if let Some(open) = stderr
                        && write(open, &payload).await.is_err()
                    {
                        *stderr = None;
                    }
                    Ok(())
                }
                (_, ControlDataStream::Stdin) => Ok(()),
            }
        }
    }

    /// Returns the exit status, or `None` if nobody reads the output anymore.
    async fn show_output(
        reader: &mut OwnedReadHalf,
        session_id: u64,
        screen: &mut Screen<'_>,
    ) -> Result<Option<u32>> {
        loop {
            let message = match read_control_message(reader).await {
                Err(ControlProtocolError::Io(error)) => {
                    tracing::debug!("The control master sends nothing more: {error}");
                    anyhow::bail!(shared_session_failed(
                        "The control master ended before the session did"
                    ));
                }
                message => message.map_err(shared_session_failed)?,
            };
            match message {
                ControlMessage::TerminalRefused => screen.go_on_without_terminal(),
                ControlMessage::Data(data) if data.session_id == session_id => {
                    match screen.show(data.stream, data.payload).await {
                        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                            return Ok(None);
                        }
                        result => {
                            result.map_err(crate::ssh::tokio_client::Error::OutputWrite)?;
                        }
                    }
                }
                ControlMessage::Response(ControlResponse {
                    request_id: OPERATION_REQUEST_ID,
                    kind:
                        ControlResponseKind::ExitStatus {
                            session_id: response_session,
                            status,
                        },
                }) if response_session == session_id => return Ok(Some(status)),
                ControlMessage::Response(ControlResponse {
                    request_id: OPERATION_REQUEST_ID,
                    kind: ControlResponseKind::Error { code, message },
                }) if code == SESSION_FAILED => anyhow::bail!(shared_session_failed(message)),
                ControlMessage::Response(ControlResponse {
                    request_id: OPERATION_REQUEST_ID,
                    kind: ControlResponseKind::Error { code, message },
                }) => anyhow::bail!(shared_session_failed(format_args!(
                    "control session failed ({code}): {message}"
                ))),
                message => anyhow::bail!(shared_session_failed(format_args!(
                    "unexpected control session message: {message:?}"
                ))),
            }
        }
    }

    async fn perform_hello(stream: &mut UnixStream) -> Result<()> {
        write_control_message(
            stream,
            &ControlMessage::Request(ControlRequest {
                request_id: HELLO_REQUEST_ID,
                operation: ControlOperation::Hello {
                    version: CONTROL_PROTOCOL_VERSION,
                },
            }),
        )
        .await?;
        match read_response(stream, HELLO_REQUEST_ID).await? {
            ControlResponseKind::Ok { .. } => Ok(()),
            ControlResponseKind::Error { code, message } => {
                anyhow::bail!("control protocol handshake failed ({code}): {message}")
            }
            response => anyhow::bail!("unexpected control handshake response: {response:?}"),
        }
    }

    async fn read_response(
        stream: &mut UnixStream,
        request_id: u64,
    ) -> Result<ControlResponseKind> {
        response_to(request_id, read_control_message(stream).await?)
    }

    fn response_to(request_id: u64, message: ControlMessage) -> Result<ControlResponseKind> {
        match message {
            ControlMessage::Response(response) if response.request_id == request_id => {
                Ok(response.kind)
            }
            message => anyhow::bail!("unexpected control response: {message:?}"),
        }
    }

    fn shared_session_failed(reason: impl fmt::Display) -> Error {
        Error::SharedSessionFailed(reason.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_control_master(
        listener: UnixListener,
        guard: super::super::ControlSocketGuard,
        client: Client,
        permission: AttachPermission,
        allow_bootstrap_session: bool,
        permit_remote_open: Vec<String>,
        mut signal_rx: mpsc::Receiver<MasterSignal>,
        signal_tx: mpsc::Sender<MasterSignal>,
        active_tx: watch::Sender<usize>,
    ) -> Result<()> {
        let next_session = Arc::new(AtomicU64::new(1));
        let active = Arc::new(AtomicUsize::new(0));
        let active_sessions = Arc::new(StdMutex::new(BTreeMap::new()));
        let bootstrap_session = Arc::new(AtomicBool::new(allow_bootstrap_session));
        let approved_forwards = ApprovedForwards::default();
        let handler_slots = Arc::new(Semaphore::new(MAX_CONTROL_CLIENTS));
        let mut handlers = JoinSet::new();
        let mut accepts_from = Instant::now();
        let immediate = loop {
            tokio::select! {
                signal = signal_rx.recv() => match signal {
                    Some(MasterSignal::Exit) => break true,
                    Some(MasterSignal::Stop) | None => break false,
                },
                accepted = async {
                    tokio::time::sleep_until(accepts_from).await;
                    listener.accept().await
                } => {
                    let stream = match accepted {
                        Ok((stream, _)) => stream,
                        // The client is gone, or there is no room for it. That is
                        // no reason to end the other sessions.
                        Err(error) => {
                            tracing::warn!("Could not accept a control client: {error}");
                            accepts_from = Instant::now() + ACCEPT_PAUSE;
                            continue;
                        }
                    };
                    match verify_same_user(&stream) {
                        Ok(()) => {}
                        // It has asked only whether there is a master, and is gone.
                        Err(error) if error.kind() == io::ErrorKind::NotConnected => {
                            tracing::debug!("A control client is gone: {error}");
                            continue;
                        }
                        Err(error) => {
                            tracing::warn!("Rejected control client: {error}");
                            continue;
                        }
                    }
                    let Ok(handler_slot) = Arc::clone(&handler_slots).try_acquire_owned() else {
                        tracing::warn!("Rejected control client: {MAX_CONTROL_CLIENTS} handlers are already active");
                        continue;
                    };
                    let handler_client = client.clone();
                    let handler_signal = signal_tx.clone();
                    let handler_active = Arc::clone(&active);
                    let handler_active_tx = active_tx.clone();
                    let handler_active_sessions = Arc::clone(&active_sessions);
                    let handler_next_session = Arc::clone(&next_session);
                    let handler_bootstrap_session = Arc::clone(&bootstrap_session);
                    let handler_permit_remote_open = permit_remote_open.clone();
                    let handler_permission = permission.clone();
                    let handler_approved_forwards = Arc::clone(&approved_forwards);
                    handlers.spawn(async move {
                        let _handler_slot = handler_slot;
                        if let Err(error) = handle_control_connection(
                            stream,
                            handler_client,
                            handler_permission,
                            handler_bootstrap_session,
                            handler_permit_remote_open,
                            handler_approved_forwards,
                            handler_signal,
                            handler_active,
                            handler_active_tx,
                            handler_active_sessions,
                            handler_next_session,
                        )
                        .await
                        {
                            tracing::debug!("Control client disconnected with error: {error:#}");
                        }
                    });
                }
                Some(joined) = handlers.join_next(), if !handlers.is_empty() => {
                    if let Err(error) = joined {
                        tracing::warn!("Control client task failed to join: {error}");
                    }
                }
                () = tokio::time::sleep(Duration::from_secs(1)) => {
                    if client.is_closed() {
                        break true;
                    }
                }
            }
        };
        drop(listener);
        drop(guard);
        if immediate {
            handlers.abort_all();
        }
        while let Some(result) = handlers.join_next().await {
            if !immediate && let Err(error) = result {
                tracing::warn!("Control client task failed while draining: {error}");
            }
        }
        if !immediate {
            client.wait_for_forwarded_connections().await;
        }
        // All sessions are over, also if the server has closed the connection first.
        if let Err(error) = client.disconnect().await {
            tracing::debug!("Could not disconnect control-master SSH transport: {error}");
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_control_connection(
        mut stream: UnixStream,
        client: Client,
        permission: AttachPermission,
        bootstrap_session: Arc<AtomicBool>,
        permit_remote_open: Vec<String>,
        approved_forwards: ApprovedForwards,
        signal: mpsc::Sender<MasterSignal>,
        active: Arc<AtomicUsize>,
        active_tx: watch::Sender<usize>,
        active_sessions: Arc<StdMutex<BTreeMap<u64, ActiveSession>>>,
        next_session: Arc<AtomicU64>,
    ) -> Result<()> {
        let hello = read_initial_control_message(&mut stream, "hello").await?;
        let request_id = match hello {
            ControlMessage::Request(ControlRequest {
                request_id,
                operation: ControlOperation::Hello { version },
            }) if version == CONTROL_PROTOCOL_VERSION => request_id,
            message => anyhow::bail!("expected protocol hello, received {message:?}"),
        };
        send_response(&mut stream, request_id, ControlResponseKind::OK).await?;
        let request = match read_initial_control_message(&mut stream, "request").await? {
            ControlMessage::Request(request) => request,
            message => anyhow::bail!("expected control request, received {message:?}"),
        };
        match request.operation {
            ControlOperation::Hello { .. } => {
                send_error(
                    &mut stream,
                    request.request_id,
                    "duplicate_hello",
                    "hello was already completed",
                )
                .await
            }
            ControlOperation::OpenSession(session) => {
                let is_bootstrap = bootstrap_session.swap(false, Ordering::AcqRel);
                if !is_bootstrap {
                    let answer = is_permitted(&permission, "Allow shared SSH session").await;
                    if let Some((code, message)) = denial(answer, "the shared session") {
                        return send_error(&mut stream, request.request_id, code, &message).await;
                    }
                }
                handle_remote_session(
                    stream,
                    request.request_id,
                    session,
                    client,
                    active,
                    active_tx,
                    active_sessions,
                    next_session.fetch_add(1, Ordering::Relaxed),
                )
                .await
            }
            ControlOperation::Command {
                command,
                forwards,
                address_family,
            } => {
                let end = |question| is_permitted(&permission, question);
                let denied = match command {
                    ControlCommand::Stop => {
                        denial(end("Stop sharing the SSH connection").await, "its end")
                    }
                    ControlCommand::Exit => {
                        denial(end("End the shared SSH connection").await, "its end")
                    }
                    ControlCommand::Forward => {
                        let answer = may_forward(&permission, &approved_forwards, &forwards).await;
                        denial(answer, "the forwardings")
                    }
                    _ => None,
                };
                if let Some((code, message)) = denied {
                    return send_error(&mut stream, request.request_id, code, &message).await;
                }
                if matches!(command, ControlCommand::Cancel) {
                    lock_approved(&approved_forwards).retain(|known| !forwards.contains(known));
                }
                let plan = control_forwarding_plan(forwards, address_family, &permit_remote_open);
                let mut allocated_ports = Vec::new();
                let result = match command {
                    ControlCommand::Check => {
                        return send_response(
                            &mut stream,
                            request.request_id,
                            ControlResponseKind::Alive {
                                pid: std::process::id(),
                            },
                        )
                        .await;
                    }
                    ControlCommand::Channels => {
                        let message = format_active_sessions(&active_sessions);
                        return send_response(
                            &mut stream,
                            request.request_id,
                            ControlResponseKind::Info { message },
                        )
                        .await;
                    }
                    ControlCommand::Forward => client
                        .add_control_forwardings(&plan)
                        .await
                        .map(|ports| allocated_ports = ports),
                    ControlCommand::Cancel => client.cancel_control_forwardings(&plan).await,
                    ControlCommand::Exit | ControlCommand::Stop => Ok(()),
                    ControlCommand::ConnectionInfo => {
                        let message = format_connection_info(&client);
                        return send_response(
                            &mut stream,
                            request.request_id,
                            ControlResponseKind::Info { message },
                        )
                        .await;
                    }
                    ControlCommand::Proxy => {
                        return send_error(
                            &mut stream,
                            request.request_id,
                            "invalid_operation",
                            "proxy requests open a session and are not control commands",
                        )
                        .await;
                    }
                };
                if let Err(error) = result {
                    return send_error(
                        &mut stream,
                        request.request_id,
                        "forwarding_failed",
                        &error.to_string(),
                    )
                    .await;
                }
                let answer = ControlResponseKind::Ok { allocated_ports };
                send_response(&mut stream, request.request_id, answer).await?;
                match command {
                    ControlCommand::Exit => {
                        let _ = signal.send(MasterSignal::Exit).await;
                    }
                    ControlCommand::Stop => {
                        let _ = signal.send(MasterSignal::Stop).await;
                    }
                    _ => {}
                }
                Ok(())
            }
        }
    }

    async fn read_initial_control_message(
        stream: &mut UnixStream,
        phase: &str,
    ) -> Result<ControlMessage> {
        tokio::time::timeout(CONTROL_HANDSHAKE_TIMEOUT, read_control_message(stream))
            .await
            .with_context(|| format!("Control client timed out during {phase}"))?
            .map_err(anyhow::Error::from)
    }

    /// The forwardings that the user has allowed. Clients with forwardings in
    /// ssh_config request the same ones for each session.
    type ApprovedForwards = Arc<StdMutex<Vec<ForwardingDirective>>>;

    fn lock_approved(
        approved: &ApprovedForwards,
    ) -> std::sync::MutexGuard<'_, Vec<ForwardingDirective>> {
        approved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn may_forward(
        permission: &AttachPermission,
        approved: &ApprovedForwards,
        requested: &[ForwardingDirective],
    ) -> Result<bool> {
        if matches!(permission, AttachPermission::Granted) {
            return Ok(true);
        }
        let new = {
            let approved = lock_approved(approved);
            let is_new = |forward: &&ForwardingDirective| !approved.contains(forward);
            requested.iter().filter(is_new).cloned().collect::<Vec<_>>()
        };
        if new.is_empty() {
            return Ok(true);
        }
        let names = new.iter().map(describe_forward).collect::<Vec<_>>();
        let question = format!("Open {} on the shared SSH connection", names.join(", "));
        let is_permitted = is_permitted(permission, &question).await?;
        if is_permitted {
            lock_approved(approved).extend(new);
        }
        Ok(is_permitted)
    }

    fn describe_forward(forward: &ForwardingDirective) -> String {
        let (option, value) = match forward {
            ForwardingDirective::Local(value) => ("-L", value),
            ForwardingDirective::Remote(value) => ("-R", value),
            ForwardingDirective::Dynamic(value) => ("-D", value),
        };
        format!("{option} {}", escape_field(value))
    }

    /// The error code and the message for a request that is not permitted.
    fn denial(is_permitted: Result<bool>, what: &str) -> Option<(&'static str, String)> {
        match is_permitted {
            Ok(true) => None,
            Ok(false) => Some((
                PERMISSION_DENIED,
                format!("control master did not approve {what}"),
            )),
            Err(error) => Some((CANNOT_ASK, format!("{error:#}"))),
        }
    }

    /// Asks `question` if the user wants to be asked. Takes the same turn as the
    /// questions of a login.
    async fn is_permitted(permission: &AttachPermission, question: &str) -> Result<bool> {
        let host = match permission {
            AttachPermission::Granted => return Ok(true),
            AttachPermission::Denied => return Ok(false),
            AttachPermission::Ask { host } => host.as_deref(),
        };
        let turn = lock_auth_prompt().await;
        // A dialog shows nothing else that tells one master from another.
        let question = match host {
            Some(host) => format!("{question} to {}?", escape_field(host)),
            None => format!("{question}?"),
        };
        confirm(turn, question, CONTROL_CONFIRM_TIMEOUT)
            .await
            .context("ControlMaster ask mode could not ask for confirmation")
    }

    struct ActiveSessionGuard {
        active: Arc<AtomicUsize>,
        updates: watch::Sender<usize>,
        session_id: u64,
        sessions: Arc<StdMutex<BTreeMap<u64, ActiveSession>>>,
    }

    impl ActiveSessionGuard {
        fn new(
            active: Arc<AtomicUsize>,
            updates: watch::Sender<usize>,
            session_id: u64,
            sessions: Arc<StdMutex<BTreeMap<u64, ActiveSession>>>,
            policy: &SessionPolicy,
        ) -> Self {
            let count = active.fetch_add(1, Ordering::AcqRel) + 1;
            updates.send_replace(count);
            sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(session_id, ActiveSession::from_policy(policy));
            Self {
                active,
                updates,
                session_id,
                sessions,
            }
        }
    }

    impl Drop for ActiveSessionGuard {
        fn drop(&mut self) {
            self.sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.session_id);
            let count = self.active.fetch_sub(1, Ordering::AcqRel) - 1;
            self.updates.send_replace(count);
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ActiveSession {
        request: String,
        pty: bool,
    }

    impl ActiveSession {
        fn from_policy(policy: &SessionPolicy) -> Self {
            let request = match &policy.request {
                SessionRequest::Exec(command) => format!("exec {}", compact_description(command)),
                SessionRequest::Shell => "shell".to_string(),
                SessionRequest::Subsystem(name) => {
                    format!("subsystem {}", compact_description(name))
                }
                SessionRequest::None => "no-session".to_string(),
            };
            Self {
                request,
                pty: policy.request_pty,
            }
        }
    }

    fn compact_description(value: &str) -> String {
        value
            .chars()
            .flat_map(char::escape_default)
            .take(300)
            .collect()
    }

    fn format_active_sessions(sessions: &StdMutex<BTreeMap<u64, ActiveSession>>) -> String {
        let sessions = sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut lines = vec!["The following connections are open:".to_string()];
        lines.extend(sessions.iter().map(|(id, session)| {
            format!(
                "  #{id} {} ({})",
                session.request,
                if session.pty { "pty" } else { "no-pty" }
            )
        }));
        format!("{}\r\n", lines.join("\r\n"))
    }

    fn format_connection_info(client: &Client) -> String {
        let info = client.connection_info();
        let mut lines = vec![format!(
            "Connection information for {} pid {}",
            whoami::hostname().unwrap_or_else(|_| "unknown".to_string()),
            std::process::id(),
        )];
        if let Some(local_address) = info.local_address {
            lines.push(format!("  tcp {local_address} -> {}", info.remote_address));
        } else if info.remote_address.ip().is_unspecified() {
            lines.push("  through ProxyCommand or a jump host".to_string());
        } else {
            lines.push(format!("  tcp -> {}", info.remote_address));
        }
        lines.push(format!(
            "  kexalgorithm {}",
            info.kex_algorithm.as_deref().unwrap_or("unavailable")
        ));
        lines.push(format!(
            "  hostkeyalgorithm {}",
            info.host_key_algorithm.as_deref().unwrap_or("unavailable")
        ));
        lines.push(format!(
            "  cipher {}",
            directional_names(
                info.cipher_client_to_server.as_deref(),
                info.cipher_server_to_client.as_deref(),
            )
        ));
        lines.push(format!(
            "  mac {}",
            directional_names(
                info.mac_client_to_server.as_deref(),
                info.mac_server_to_client.as_deref(),
            )
        ));
        let compression = directional_names(
            info.compression_client_to_server.as_deref(),
            info.compression_server_to_client.as_deref(),
        );
        lines.push(format!("  compression {compression}"));
        lines.push("  rekey unavailable".to_string());
        lines.push("  traffic unavailable in, unavailable out".to_string());
        if compression
            .split('/')
            .any(|algorithm| algorithm != "none" && algorithm != "unavailable")
        {
            lines.push("    compressed traffic statistics unavailable".to_string());
        }
        format!("{}\r\n", lines.join("\r\n"))
    }

    fn directional_names(client_to_server: Option<&str>, server_to_client: Option<&str>) -> String {
        match (client_to_server, server_to_client) {
            (Some(client), Some(server)) if client == server => client.to_string(),
            (Some(client), Some(server)) => format!("{client}/{server}"),
            (Some(client), None) => format!("{client}/unavailable"),
            (None, Some(server)) => format!("unavailable/{server}"),
            (None, None) => "unavailable".to_string(),
        }
    }

    fn control_forwarding_plan(
        directives: Vec<ForwardingDirective>,
        address_family: AddressFamily,
        permit_remote_open: &[String],
    ) -> ForwardingPlan {
        ForwardingPlan {
            directives,
            clear_all: false,
            exit_on_failure: true,
            address_family,
            permit_remote_open: permit_remote_open.to_vec(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_remote_session(
        mut stream: UnixStream,
        request_id: u64,
        session: SessionOpenRequest,
        client: Client,
        active: Arc<AtomicUsize>,
        active_tx: watch::Sender<usize>,
        active_sessions: Arc<StdMutex<BTreeMap<u64, ActiveSession>>>,
        session_id: u64,
    ) -> Result<()> {
        let _active = ActiveSessionGuard::new(
            active,
            active_tx,
            session_id,
            active_sessions,
            &session.policy,
        );
        // The client only sends its input, which nobody could give back, after
        // the server has accepted the session.
        let channel = if matches!(session.policy.request, SessionRequest::None) {
            None
        } else {
            match client.open_session_channel().await {
                Ok(channel) => Some(channel),
                Err(error) => {
                    let message = format!("{:#}", anyhow::Error::from(error));
                    return send_error(&mut stream, request_id, SESSION_REFUSED, &message).await;
                }
            }
        };
        let opened = ControlResponseKind::SessionOpened {
            session_id,
            resizes: true,
            without_agent: session.policy.forward_agent && !client.may_forward_agent(),
        };
        if let Err(error) = send_response(&mut stream, request_id, opened).await {
            // The client has left. The server would keep the channel for it.
            if let Some(channel) = channel {
                let _ = channel.close().await;
            }
            return Err(error);
        }
        let (reader, mut writer) = stream.into_split();
        let gone = CancellationToken::new();
        let (messages_tx, messages) = mpsc::channel(4);
        let _input = AbortOnDropHandle::new(tokio::spawn(read_input(
            reader,
            session_id,
            messages_tx,
            gone.clone(),
        )));
        let (output_tx, output_rx) = mpsc::channel(128);
        let mut output = ClientOutput {
            messages: Some(output_tx),
            has_terminal: session.size.is_some(),
        };
        let mut execution = tokio::spawn({
            let gone = gone.clone();
            async move {
                let mut input = ClientInput { messages, gone };
                let terminal = TerminalRequest {
                    name: session.terminal.as_deref(),
                    size: session.size.map(|size| (size.columns, size.rows)),
                };
                let Some(channel) = channel else {
                    return Ok(0);
                };
                client
                    .run_session_in_channel(
                        channel,
                        &session.policy,
                        terminal,
                        &mut output,
                        &mut input,
                    )
                    .await
            }
        });
        let relay = async {
            relay_output(output_rx, &mut writer, session_id).await?;
            (&mut execution)
                .await
                .context("Remote session task failed to join")?
                .map_err(anyhow::Error::from)
        };
        let result = tokio::select! {
            biased;
            result = relay => result,
            () = gone.cancelled() => Err(anyhow::anyhow!("the client is gone")),
        };
        match result {
            Ok(status) => {
                let kind = ControlResponseKind::ExitStatus { session_id, status };
                send_response(&mut writer, request_id, kind).await
            }
            Err(error) if execution.is_finished() && !gone.is_cancelled() => {
                let message = format!("{error:#}");
                send_error(&mut writer, request_id, SESSION_FAILED, &message).await?;
                Err(error)
            }
            Err(error) => {
                gone.cancel();
                // Without an answer of the server, it ends on its own later.
                if !execution.is_finished()
                    && tokio::time::timeout(CLIENT_END_LIMIT, &mut execution)
                        .await
                        .is_err()
                {
                    tracing::debug!("The server did not confirm the end of session {session_id}");
                }
                Err(error)
            }
        }
    }

    /// What the master passes on to a client.
    enum ForClient {
        Output(CommandOutput),
        TerminalRefused,
    }

    struct ClientOutput {
        /// `None` once nobody takes them, which is no failure of the session.
        messages: Option<mpsc::Sender<ForClient>>,
        has_terminal: bool,
    }

    impl ClientOutput {
        async fn send(&mut self, message: ForClient) {
            if let Some(messages) = &self.messages
                && messages.send(message).await.is_err()
            {
                self.messages = None;
            }
        }
    }

    impl SessionOutput for ClientOutput {
        async fn deliver(&mut self, output: CommandOutput) -> std::result::Result<(), Error> {
            for piece in output.into_pieces() {
                self.send(ForClient::Output(piece)).await;
            }
            Ok(())
        }

        async fn terminal_refused(&mut self) -> std::result::Result<(), Error> {
            if self.has_terminal {
                self.send(ForClient::TerminalRefused).await;
            }
            let message = format!("{NO_TERMINAL}\r\n").into();
            self.deliver(CommandOutput::StdErr(message)).await
        }
    }

    /// Returns when the session has no more output.
    async fn relay_output(
        mut output: mpsc::Receiver<ForClient>,
        writer: &mut OwnedWriteHalf,
        session_id: u64,
    ) -> Result<()> {
        let mut sequence = 0u64;
        while let Some(output) = output.recv().await {
            let (stream, payload) = match output {
                ForClient::Output(CommandOutput::StdOut(payload)) => {
                    (ControlDataStream::Stdout, payload)
                }
                ForClient::Output(CommandOutput::StdErr(payload)) => {
                    (ControlDataStream::Stderr, payload)
                }
                ForClient::Output(CommandOutput::ExitCode(_)) => continue,
                ForClient::TerminalRefused => {
                    write_control_message(writer, &ControlMessage::TerminalRefused).await?;
                    continue;
                }
            };
            let message = ControlMessage::Data(ControlData {
                session_id,
                stream,
                sequence,
                payload: payload.to_vec(),
                eof: false,
            });
            write_control_message(writer, &message).await?;
            sequence = sequence.saturating_add(1);
        }
        Ok(())
    }

    /// What a client sends for its session, until it is gone.
    struct ClientInput {
        messages: mpsc::Receiver<PtyMessage>,
        gone: CancellationToken,
    }

    impl SessionInput for ClientInput {
        async fn next(&mut self, takes_input: bool) -> PtyMessage {
            tokio::select! {
                biased;
                () = self.gone.cancelled() => PtyMessage::Terminate,
                Some(message) = self.messages.recv(), if takes_input => message,
                else => std::future::pending().await,
            }
        }
    }

    async fn read_input(
        mut reader: OwnedReadHalf,
        session_id: u64,
        messages: mpsc::Sender<PtyMessage>,
        gone: CancellationToken,
    ) {
        let mut has_ended = false;
        loop {
            let (first, second) = match read_control_message(&mut reader).await {
                Ok(ControlMessage::Data(data))
                    if data.session_id == session_id
                        && matches!(data.stream, ControlDataStream::Stdin)
                        && !has_ended =>
                {
                    has_ended = data.eof;
                    let input = PtyMessage::LocalInput(data.payload.as_slice().into());
                    (
                        (!data.payload.is_empty()).then_some(input),
                        data.eof.then_some(PtyMessage::InputEnd),
                    )
                }
                Ok(ControlMessage::Resize(size)) => {
                    let size = PtyMessage::Resize {
                        width: size.columns,
                        height: size.rows,
                    };
                    (Some(size), None)
                }
                // Clients of earlier versions close this direction after the end
                // of their input.
                Err(ControlProtocolError::Io(_)) if has_ended => {
                    end_of(reader.as_ref()).await;
                    gone.cancel();
                    return;
                }
                result => {
                    tracing::debug!("The input of session {session_id} is over: {result:?}");
                    gone.cancel();
                    return;
                }
            };
            for message in [first, second].into_iter().flatten() {
                // Input may wait until the session takes it, and an end of the
                // client must not wait behind it.
                tokio::select! {
                    biased;
                    result = messages.send(message) => {
                        if result.is_err() {
                            return;
                        }
                    }
                    () = end_of(reader.as_ref()) => {
                        gone.cancel();
                        return;
                    }
                }
            }
        }
    }

    /// Returns when the other end of `connection` is closed for both directions.
    async fn end_of(connection: &UnixStream) {
        while !is_closed_by_peer(connection) {
            tokio::time::sleep(CLIENT_CHECK_INTERVAL).await;
        }
    }

    fn is_closed_by_peer(connection: &UnixStream) -> bool {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

        let mut poll_fd = [PollFd::new(connection.as_fd(), PollFlags::POLLOUT)];
        poll(&mut poll_fd, PollTimeout::ZERO).is_ok_and(|count| count > 0)
            && poll_fd[0]
                .revents()
                .is_some_and(|events| events.intersects(PollFlags::POLLHUP | PollFlags::POLLERR))
    }

    async fn send_response<W>(
        writer: &mut W,
        request_id: u64,
        kind: ControlResponseKind,
    ) -> Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        write_control_message(
            writer,
            &ControlMessage::Response(ControlResponse { request_id, kind }),
        )
        .await?;
        Ok(())
    }

    async fn send_error<W>(writer: &mut W, request_id: u64, code: &str, message: &str) -> Result<()>
    where
        W: tokio::io::AsyncWrite + Unpin,
    {
        send_response(
            writer,
            request_id,
            ControlResponseKind::Error {
                code: code.to_string(),
                message: message.to_string(),
            },
        )
        .await
    }

    #[cfg(test)]
    mod tests {
        use tempfile::TempDir;

        use crate::ssh::{SessionPolicy, SessionRequest};

        use super::*;

        fn no_session_request() -> SessionOpenRequest {
            SessionOpenRequest::new(
                SessionPolicy {
                    environment: Vec::new(),
                    local_command: None,
                    identity_agent: Default::default(),
                    forward_agent: false,
                    request_pty: false,
                    pty_required: false,
                    stdin_null: true,
                    request: SessionRequest::None,
                    escape_char: Default::default(),
                },
                None,
            )
            .expect("valid session request")
        }

        #[tokio::test]
        async fn only_a_full_close_means_that_the_client_is_gone() {
            let (master, client) = UnixStream::pair().unwrap();
            assert!(!is_closed_by_peer(&master));
            let client = client.into_std().unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(!is_closed_by_peer(&master));
            drop(client);
            assert!(is_closed_by_peer(&master));
        }

        #[tokio::test(start_paused = true)]
        async fn silent_control_socket_falls_back_after_bounded_handshake() {
            let directory = TempDir::new().expect("temporary directory");
            let path = directory.path().join("silent-control");
            let (listener, _guard) = bind_control_socket(&path).expect("control listener");
            let silent = tokio::spawn(async move {
                let (_stream, _) = listener.accept().await.expect("accepted control client");
                std::future::pending::<()>().await;
            });

            let request = no_session_request();
            let outcome = attach_session(&path, request.clone(), &request.policy)
                .await
                .expect("silent master should fall back");
            assert_eq!(outcome, AttachOutcome::NoMaster);
            silent.abort();
            let _ = silent.await;
        }

        #[tokio::test]
        async fn master_dying_during_hello_falls_back_without_replaying_a_session() {
            let directory = TempDir::new().expect("temporary directory");
            let path = directory.path().join("dead-control");
            let (listener, _guard) = bind_control_socket(&path).expect("control listener");
            let dying = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.expect("accepted control client");
                drop(stream);
            });

            let request = no_session_request();
            let outcome = attach_session(&path, request.clone(), &request.policy)
                .await
                .expect("dead master should fall back");
            assert_eq!(outcome, AttachOutcome::NoMaster);
            dying.await.expect("dying listener task");
        }

        #[test]
        fn control_forwarding_uses_master_remote_open_policy() {
            let policy = vec!["none".to_string()];

            let plan = control_forwarding_plan(Vec::new(), AddressFamily::Any, &policy);

            assert_eq!(plan.permit_remote_open, policy);
        }
    }
}

#[cfg(unix)]
pub use unix::{
    AttachOutcome, AttachedSession, PreparedSession, RunningControlMaster, attach_session,
    attach_session_within, prepare_attached_session, send_control_command, start_control_master,
    start_control_master_with_bootstrap_session,
    start_control_master_with_bootstrap_session_and_forwarding_policy,
};

#[cfg(not(unix))]
mod unsupported {
    use std::path::Path;

    use anyhow::Result;

    use crate::forwarding::ForwardingDirective;
    use crate::ssh::tokio_client::{AddressFamily, Client};

    use super::super::{
        AttachPermission, ControlCommand, ControlPersist, ControlResponseKind, SessionOpenRequest,
    };
    use super::Refusal;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttachOutcome {
        NoMaster,
        Refused(Refusal),
        ExitStatus(u32),
    }

    pub struct RunningControlMaster;

    pub struct AttachedSession;

    pub enum PreparedSession {
        NoMaster,
        Refused(Refusal),
        Opened(AttachedSession),
    }

    impl AttachedSession {
        pub async fn finish(self) -> Result<u32> {
            anyhow::bail!("connection multiplexing requires Unix-domain sockets")
        }
    }

    impl RunningControlMaster {
        pub async fn shutdown_immediately(self) -> Result<()> {
            anyhow::bail!("connection multiplexing requires Unix-domain sockets")
        }

        pub async fn finish_after_initial(
            self,
            _persist: ControlPersist,
            _initial_request_was_none: bool,
        ) -> Result<()> {
            anyhow::bail!("connection multiplexing requires Unix-domain sockets")
        }
    }

    pub fn start_control_master(
        _path: &Path,
        _client: Client,
        _require_confirmation: bool,
    ) -> Result<RunningControlMaster> {
        anyhow::bail!("connection multiplexing requires Unix-domain sockets")
    }

    pub fn start_control_master_with_bootstrap_session(
        _path: &Path,
        _client: Client,
        _require_confirmation: bool,
        _allow_bootstrap_session: bool,
    ) -> Result<RunningControlMaster> {
        anyhow::bail!("connection multiplexing requires Unix-domain sockets")
    }

    pub fn start_control_master_with_bootstrap_session_and_forwarding_policy(
        _path: &Path,
        _client: Client,
        _permission: impl Into<AttachPermission>,
        _allow_bootstrap_session: bool,
        _permit_remote_open: Vec<String>,
    ) -> Result<RunningControlMaster> {
        anyhow::bail!("connection multiplexing requires Unix-domain sockets")
    }

    pub async fn attach_session(
        _path: &Path,
        _session: SessionOpenRequest,
        _invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<AttachOutcome> {
        Ok(AttachOutcome::NoMaster)
    }

    pub async fn attach_session_within(
        _path: &Path,
        _session: SessionOpenRequest,
        _invoking_policy: &crate::ssh::SessionPolicy,
        _limit: Option<&crate::ssh::TimeLimit>,
    ) -> Result<AttachOutcome> {
        Ok(AttachOutcome::NoMaster)
    }

    pub async fn prepare_attached_session(
        _path: &Path,
        _session: SessionOpenRequest,
        _invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<PreparedSession> {
        Ok(PreparedSession::NoMaster)
    }

    pub async fn send_control_command(
        _path: &Path,
        _command: ControlCommand,
        _forwards: Vec<ForwardingDirective>,
        _address_family: AddressFamily,
    ) -> Result<ControlResponseKind> {
        anyhow::bail!("connection multiplexing requires Unix-domain sockets")
    }
}

#[cfg(not(unix))]
pub use unsupported::{
    AttachOutcome, AttachedSession, PreparedSession, RunningControlMaster, attach_session,
    attach_session_within, prepare_attached_session, send_control_command, start_control_master,
    start_control_master_with_bootstrap_session,
    start_control_master_with_bootstrap_session_and_forwarding_policy,
};
