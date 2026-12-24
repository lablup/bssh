// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//! Live bssh control-master runtime.

#[cfg(unix)]
mod unix {
    use std::collections::BTreeMap;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use anyhow::{Context, Result};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, mpsc, watch};
    use tokio::task::{JoinHandle, JoinSet};

    use crate::forwarding::{ForwardingDirective, ForwardingPlan};
    use crate::ssh::ssh_config::diagnostic::escape_field;
    use crate::ssh::tokio_client::login_prompt::{confirm, lock_auth_prompt};
    use crate::ssh::tokio_client::{AddressFamily, Client, CommandOutput};
    use crate::ssh::{SessionPolicy, SessionRequest};

    use super::super::{
        AttachPermission, CONTROL_PROTOCOL_VERSION, ControlCommand, ControlData, ControlDataStream,
        ControlMessage, ControlOperation, ControlPersist, ControlRequest, ControlResponse,
        ControlResponseKind, MAX_CONTROL_DATA_BYTES, SessionOpenRequest, bind_control_socket,
        connect_control_socket, read_control_message, verify_same_user, write_control_message,
    };

    const HELLO_REQUEST_ID: u64 = 0;
    const OPERATION_REQUEST_ID: u64 = 1;
    const SESSION_PIPE_CAPACITY: usize = 256 * 1024;
    const CONTROL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
    const CONTROL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_CONTROL_CLIENTS: usize = 128;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttachOutcome {
        NoMaster,
        ExitStatus(u32),
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MasterSignal {
        Exit,
        Stop,
    }

    pub struct RunningControlMaster {
        signal: mpsc::Sender<MasterSignal>,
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
                let idle = tokio::time::sleep(timeout);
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
            active_sessions: active_rx,
            task,
        })
    }

    pub async fn attach_session(
        path: &Path,
        session: SessionOpenRequest,
        invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<AttachOutcome> {
        let Some(attached) = prepare_attached_session(path, session, invoking_policy).await? else {
            return Ok(AttachOutcome::NoMaster);
        };
        attached.finish().await.map(AttachOutcome::ExitStatus)
    }

    /// Complete the hello and OpenSession exchange without starting local I/O.
    /// Callers implementing `-f` may safely detach after this returns because
    /// the master has authenticated the control peer and accepted the session.
    pub async fn prepare_attached_session(
        path: &Path,
        session: SessionOpenRequest,
        invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<Option<AttachedSession>> {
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
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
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
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(path = %path.display(), "Control master handshake failed; falling back: {error:#}");
                return Ok(None);
            }
            Err(_) => {
                tracing::debug!(path = %path.display(), "Control master handshake timed out; falling back");
                return Ok(None);
            }
        }
        invoking_policy.run_local_command().await?;
        AttachedSession::open(stream, session).await.map(Some)
    }

    pub struct AttachedSession {
        stream: UnixStream,
        session_id: u64,
        stdin_null: bool,
    }

    impl AttachedSession {
        async fn open(mut stream: UnixStream, session: SessionOpenRequest) -> Result<Self> {
            write_control_message(
                &mut stream,
                &ControlMessage::Request(ControlRequest {
                    request_id: OPERATION_REQUEST_ID,
                    operation: ControlOperation::OpenSession(session.clone()),
                }),
            )
            .await?;
            let opened = read_response(&mut stream, OPERATION_REQUEST_ID).await?;
            let session_id = match opened {
                ControlResponseKind::SessionOpened { session_id } => session_id,
                ControlResponseKind::Error { code, message } => {
                    anyhow::bail!("control master rejected session ({code}): {message}")
                }
                response => {
                    anyhow::bail!("unexpected control response while opening session: {response:?}")
                }
            };
            Ok(Self {
                stream,
                session_id,
                stdin_null: session.policy.stdin_null,
            })
        }

        pub async fn finish(self) -> Result<u32> {
            run_attached_session(self.stream, self.session_id, self.stdin_null).await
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
        stdin_null: bool,
    ) -> Result<u32> {
        let (mut reader, mut writer) = stream.into_split();
        let input = tokio::spawn(async move {
            let mut sequence = 0u64;
            if !stdin_null {
                let mut stdin = tokio::io::stdin();
                let mut buffer = vec![0u8; MAX_CONTROL_DATA_BYTES];
                loop {
                    let count = stdin.read(&mut buffer).await?;
                    if count == 0 {
                        break;
                    }
                    write_control_message(
                        &mut writer,
                        &ControlMessage::Data(ControlData {
                            session_id,
                            stream: ControlDataStream::Stdin,
                            sequence,
                            payload: buffer[..count].to_vec(),
                            eof: false,
                        }),
                    )
                    .await
                    .map_err(io::Error::other)?;
                    sequence = sequence.saturating_add(1);
                }
            }
            write_control_message(
                &mut writer,
                &ControlMessage::Data(ControlData {
                    session_id,
                    stream: ControlDataStream::Stdin,
                    sequence,
                    payload: Vec::new(),
                    eof: true,
                }),
            )
            .await
            .map_err(io::Error::other)
        });

        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let mut stdout_open = true;
        let mut stderr_open = true;
        let status = loop {
            match read_control_message(&mut reader).await? {
                ControlMessage::Data(data) if data.session_id == session_id => match data.stream {
                    ControlDataStream::Stdout if stdout_open => {
                        if stdout.write_all(&data.payload).await.is_err() {
                            stdout_open = false;
                        } else {
                            stdout.flush().await.ok();
                        }
                    }
                    ControlDataStream::Stderr if stderr_open => {
                        if stderr.write_all(&data.payload).await.is_err() {
                            stderr_open = false;
                        } else {
                            stderr.flush().await.ok();
                        }
                    }
                    _ => {}
                },
                ControlMessage::Response(ControlResponse {
                    request_id: OPERATION_REQUEST_ID,
                    kind:
                        ControlResponseKind::ExitStatus {
                            session_id: response_session,
                            status,
                        },
                }) if response_session == session_id => break status,
                ControlMessage::Response(ControlResponse {
                    request_id: OPERATION_REQUEST_ID,
                    kind: ControlResponseKind::Error { code, message },
                }) => anyhow::bail!("control session failed ({code}): {message}"),
                message => anyhow::bail!("unexpected control session message: {message:?}"),
            }
        };
        input.abort();
        let _ = input.await;
        Ok(status)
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
            ControlResponseKind::Ok => Ok(()),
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
        match read_control_message(stream).await? {
            ControlMessage::Response(response) if response.request_id == request_id => {
                Ok(response.kind)
            }
            message => anyhow::bail!("unexpected control response: {message:?}"),
        }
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
        let immediate = loop {
            tokio::select! {
                signal = signal_rx.recv() => match signal {
                    Some(MasterSignal::Exit) => break true,
                    Some(MasterSignal::Stop) | None => break false,
                },
                accepted = listener.accept() => {
                    let (stream, _) = accepted.context("Control socket accept failed")?;
                    if let Err(error) = verify_same_user(&stream) {
                        tracing::warn!("Rejected control client: {error}");
                        continue;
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
        client
            .disconnect()
            .await
            .context("Could not disconnect control-master SSH transport")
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
        send_response(&mut stream, request_id, ControlResponseKind::Ok).await?;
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
                if !is_bootstrap && !is_permitted(&permission, "Allow shared SSH session").await? {
                    return send_error(
                        &mut stream,
                        request.request_id,
                        "permission_denied",
                        "control master did not approve the shared session",
                    )
                    .await;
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
                if matches!(command, ControlCommand::Forward)
                    && !may_forward(&permission, &approved_forwards, &forwards).await?
                {
                    return send_error(
                        &mut stream,
                        request.request_id,
                        "permission_denied",
                        "control master did not approve the forwardings",
                    )
                    .await;
                }
                if matches!(command, ControlCommand::Cancel) {
                    lock_approved(&approved_forwards).retain(|known| !forwards.contains(known));
                }
                let plan = control_forwarding_plan(forwards, address_family, &permit_remote_open);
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
                    ControlCommand::Forward => client.add_control_forwardings(&plan).await,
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
                send_response(&mut stream, request.request_id, ControlResponseKind::Ok).await?;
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
        send_response(
            &mut stream,
            request_id,
            ControlResponseKind::SessionOpened { session_id },
        )
        .await?;
        let (mut reader, mut writer) = stream.into_split();
        let (input_reader, mut input_writer) = tokio::io::duplex(SESSION_PIPE_CAPACITY);
        let input = tokio::spawn(async move {
            loop {
                match read_control_message(&mut reader).await? {
                    ControlMessage::Data(data)
                        if data.session_id == session_id
                            && matches!(data.stream, ControlDataStream::Stdin) =>
                    {
                        if !data.payload.is_empty() {
                            input_writer.write_all(&data.payload).await?;
                        }
                        if data.eof {
                            input_writer.shutdown().await?;
                            return Ok::<(), anyhow::Error>(());
                        }
                    }
                    message => anyhow::bail!("unexpected session input message: {message:?}"),
                }
            }
        });
        let (output_tx, mut output_rx) = mpsc::channel(128);
        let policy = session.policy;
        let terminal = session.terminal;
        let execution_client = client.clone();
        let mut execution = tokio::spawn(async move {
            execution_client
                .execute_session_streaming_with_input_and_terminal(
                    &policy,
                    terminal.as_deref(),
                    output_tx,
                    input_reader,
                )
                .await
        });
        let mut status = None;
        let mut execution_joined = false;
        let mut output_open = true;
        let mut sequence = 0u64;
        let relay_result = async {
            loop {
                if status.is_some() && !output_open {
                    break;
                }
                tokio::select! {
                    result = &mut execution, if !execution_joined => {
                        execution_joined = true;
                        status = Some(result.context("Remote session task failed to join")??);
                    }
                    output = output_rx.recv(), if output_open => match output {
                        Some(CommandOutput::StdOut(payload)) => {
                            write_control_message(
                                &mut writer,
                                &ControlMessage::Data(ControlData {
                                    session_id,
                                    stream: ControlDataStream::Stdout,
                                    sequence,
                                    payload: payload.to_vec(),
                                    eof: false,
                                }),
                            ).await?;
                            sequence = sequence.saturating_add(1);
                        }
                        Some(CommandOutput::StdErr(payload)) => {
                            write_control_message(
                                &mut writer,
                                &ControlMessage::Data(ControlData {
                                    session_id,
                                    stream: ControlDataStream::Stderr,
                                    sequence,
                                    payload: payload.to_vec(),
                                    eof: false,
                                }),
                            ).await?;
                            sequence = sequence.saturating_add(1);
                        }
                        Some(CommandOutput::ExitCode(_)) => {}
                        None => output_open = false,
                    }
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        input.abort();
        let _ = input.await;
        if !execution_joined {
            execution.abort();
            let _ = execution.await;
        }
        relay_result?;
        send_response(
            &mut writer,
            request_id,
            ControlResponseKind::ExitStatus {
                session_id,
                status: status.context("remote session ended without exit status")?,
            },
        )
        .await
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
                    forward_agent: false,
                    request_pty: false,
                    stdin_null: true,
                    request: SessionRequest::None,
                },
                None,
            )
            .expect("valid session request")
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
    AttachOutcome, AttachedSession, RunningControlMaster, attach_session, prepare_attached_session,
    send_control_command, start_control_master, start_control_master_with_bootstrap_session,
    start_control_master_with_bootstrap_session_and_forwarding_policy,
};

#[cfg(not(unix))]
mod unsupported {
    use std::path::Path;

    use anyhow::Result;

    use crate::forwarding::ForwardingDirective;
    use crate::ssh::tokio_client::{AddressFamily, Client};

    use super::super::{ControlCommand, ControlPersist, ControlResponseKind, SessionOpenRequest};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AttachOutcome {
        NoMaster,
        ExitStatus(u32),
    }

    pub struct RunningControlMaster;

    pub struct AttachedSession;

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

    pub async fn prepare_attached_session(
        _path: &Path,
        _session: SessionOpenRequest,
        _invoking_policy: &crate::ssh::SessionPolicy,
    ) -> Result<Option<AttachedSession>> {
        Ok(None)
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
    AttachOutcome, AttachedSession, RunningControlMaster, attach_session, prepare_attached_session,
    send_control_command, start_control_master, start_control_master_with_bootstrap_session,
    start_control_master_with_bootstrap_session_and_forwarding_policy,
};
