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

//! What a server sends in one channel.
//!
//! russh keeps it in a queue until bssh takes it. The window of the channel limits
//! the data in there, but the queue also has a number of places. Each message of
//! the server that it has taken input needs one, and so do the data after it. Once
//! all are taken, the next data stop the whole connection. A local program that
//! sends much before it reads the answers would get there. So [`ChannelOutput`]
//! empties the queue also while the program does not read. bssh-server does the
//! same, see `ClientInput`.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};

use bytes::{Bytes, BytesMut};
use russh::{ChannelMsg, ChannelReadHalf};
use tokio::sync::Notify;

/// The places in the queue of a channel. The memory for them is taken only as
/// messages arrive. russh has 100 by default, which some megabytes of input fill.
pub(super) const CHANNEL_MESSAGES: usize = 65_536;

/// The most to keep outside the queue in one channel. A server can be this far
/// ahead, and one window.
const MAX_KEPT: usize = 256 * 1024;

/// The most to keep outside the queues of all forwarded connections of a process
/// together. Each connection still has [`MAX_KEPT`] as its own limit.
const MAX_FORWARDED_KEPT: usize = 16 * 1024 * 1024;

/// A limit on kept bytes shared by several [`ChannelOutput`] instances.
pub(crate) struct KeptLimit {
    used: AtomicUsize,
    max: usize,
    room: Notify,
}

impl KeptLimit {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            max,
            room: Notify::new(),
        }
    }

    fn has_room(&self) -> bool {
        self.used.load(Ordering::Acquire) < self.max
    }

    fn add(&self, bytes: usize) {
        if bytes > 0 {
            self.used.fetch_add(bytes, Ordering::AcqRel);
        }
    }

    fn release(&self, bytes: usize) {
        if bytes > 0 {
            let before = self.used.fetch_sub(bytes, Ordering::AcqRel);
            if before >= self.max && before - bytes < self.max {
                self.room.notify_waiters();
            }
        }
    }

    #[cfg(test)]
    fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// The shared limit for all forwarded connections of this process.
fn forwarded_kept_limit() -> Arc<KeptLimit> {
    static LIMIT: LazyLock<Arc<KeptLimit>> =
        LazyLock::new(|| Arc::new(KeptLimit::new(MAX_FORWARDED_KEPT)));
    Arc::clone(&LIMIT)
}

/// What a message takes without its data.
const MESSAGE: usize = size_of::<Kept>();

enum Kept {
    /// Data that follow each other, and their kind.
    Data(Option<u32>, BytesMut),
    Other(ChannelMsg),
}

pub(crate) struct ChannelOutput {
    reader: ChannelReadHalf,
    /// Taken out of the queue before anybody wanted it.
    kept: VecDeque<Kept>,
    /// About the memory for `kept`.
    size: usize,
    shared: Option<Arc<KeptLimit>>,
    has_ended: bool,
}

impl ChannelOutput {
    pub(crate) fn new(reader: ChannelReadHalf) -> Self {
        Self {
            reader,
            kept: VecDeque::new(),
            size: 0,
            shared: None,
            has_ended: false,
        }
    }

    /// Like [`Self::new`], sharing one process-wide limit with all other forwarded
    /// connections.
    pub(crate) fn for_forwarding(reader: ChannelReadHalf) -> Self {
        Self::with_shared_limit(reader, forwarded_kept_limit())
    }

    pub(crate) fn with_shared_limit(reader: ChannelReadHalf, shared: Arc<KeptLimit>) -> Self {
        Self {
            reader,
            kept: VecDeque::new(),
            size: 0,
            shared: Some(shared),
            has_ended: false,
        }
    }

    fn add_size(&mut self, bytes: usize) {
        self.size += bytes;
        if let Some(shared) = &self.shared {
            shared.add(bytes);
        }
    }

    fn release_size(&mut self, bytes: usize) {
        let released = bytes.min(self.size);
        self.size -= released;
        if let Some(shared) = &self.shared {
            shared.release(released);
        }
    }

    fn clear_size(&mut self) {
        self.release_size(self.size);
    }

    /// The next message, or `None` at the end of the connection or after the end of
    /// the channel. Nothing gets lost if this is dropped before its end.
    pub(crate) async fn wait(&mut self) -> Option<ChannelMsg> {
        let Some(first) = self.kept.pop_front() else {
            return match self.has_ended {
                true => None,
                false => self.reader.wait().await,
            };
        };
        let (taken, message) = match first {
            Kept::Data(ext, data) => {
                let taken = MESSAGE + data.len();
                let data = data.freeze();
                let message = match ext {
                    None => ChannelMsg::Data { data },
                    Some(ext) => ChannelMsg::ExtendedData { data, ext },
                };
                (taken, message)
            }
            Kept::Other(message) => (MESSAGE, message),
        };
        self.release_size(taken);
        if self.kept.is_empty() {
            self.kept = VecDeque::new();
            self.clear_size();
        }
        Some(message)
    }

    /// Wait for `work`, for which nothing has to arrive in this channel.
    pub(crate) async fn during<T>(&mut self, work: impl Future<Output = T>) -> T {
        let mut work = pin!(work);
        loop {
            if self.has_ended || self.size >= MAX_KEPT {
                return work.await;
            }
            if let Some(shared) = &self.shared
                && !shared.has_room()
            {
                let mut room = pin!(shared.room.notified());
                room.as_mut().enable();
                if !shared.has_room() {
                    tokio::select! {
                        biased;
                        result = &mut work => return result,
                        () = &mut room => continue,
                    }
                }
            }
            tokio::select! {
                biased;
                result = &mut work => return result,
                message = self.reader.wait() => {
                    match message {
                        Some(message) => self.keep(message),
                        None => self.has_ended = true,
                    }
                }
            }
        }
    }

    /// Let `data` be the next message again.
    pub(crate) fn put_back(&mut self, data: Bytes) {
        if !data.is_empty() {
            self.add_size(MESSAGE + data.len());
            self.kept.push_front(Kept::Data(None, data.into()));
        }
    }

    fn keep(&mut self, message: ChannelMsg) {
        let (ext, data) = match message {
            ChannelMsg::Data { data } => (None, data),
            ChannelMsg::ExtendedData { data, ext } => (Some(ext), data),
            // russh has taken note of it already.
            ChannelMsg::WindowAdjusted { .. } => return,
            // Signals can come with long texts, which the connection limits.
            other => {
                self.add_size(MESSAGE);
                self.kept.push_back(Kept::Other(other));
                return;
            }
        };
        if let Some(Kept::Data(last_ext, last)) = self.kept.back_mut()
            && *last_ext == ext
        {
            last.extend_from_slice(&data);
            self.add_size(data.len());
            return;
        }
        self.add_size(MESSAGE + data.len());
        self.kept.push_back(Kept::Data(ext, data.into()));
    }
}

impl Drop for ChannelOutput {
    fn drop(&mut self) {
        self.clear_size();
    }
}

/// The bytes that came with the signals that end programs, for each channel. They take
/// no part of the window.
#[derive(Debug, Clone)]
pub(super) struct SignalTexts<C>(BTreeMap<C, usize>);

impl<C> Default for SignalTexts<C> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

impl<C: Ord> SignalTexts<C> {
    /// The most bytes in one channel.
    const MAX: usize = 1024 * 1024;

    /// Nothing tells when bssh has closed a channel before the server. Of so many, the
    /// first ones are over.
    const MAX_CHANNELS: usize = 4096;

    /// # Errors
    ///
    /// The channel has too many of them, and the connection has to end.
    pub(super) fn add(&mut self, channel: C, length: usize) -> io::Result<()> {
        if length == 0 {
            return Ok(());
        }
        let total = self.0.entry(channel).or_default();
        *total = total.saturating_add(length);
        if *total > Self::MAX {
            return Err(io::Error::other("the server sends too much about signals"));
        }
        if self.0.len() > Self::MAX_CHANNELS {
            self.0.pop_first();
        }
        Ok(())
    }

    pub(super) fn forget(&mut self, channel: C) {
        self.0.remove(&channel);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use russh::client::{self, Handle};
    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
    use russh::{Channel, ChannelWriteHalf};
    use tokio::io::AsyncReadExt as _;
    use tokio::time::timeout;

    use super::*;

    const LIMIT: Duration = Duration::from_secs(60);

    /// Runs this for each session.
    pub(crate) type Program =
        fn(Channel<Msg>, server::Handle) -> futures::future::BoxFuture<'static, ()>;

    struct Server(Program);

    impl server::Handler for Server {
        type Error = russh::Error;

        async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            tokio::spawn(self.0(channel, session.handle()));
            Ok(())
        }
    }

    pub(crate) struct AnyServer;

    impl client::Handler for AnyServer {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// A session with `program`, and a queue with this many places.
    pub(crate) async fn start(
        program: Program,
        places: usize,
    ) -> (Handle<AnyServer>, Channel<client::Msg>) {
        let key = russh::keys::Algorithm::Ed25519;
        let mut config = server::Config::default();
        config.keys = vec![russh::keys::PrivateKey::random(&mut rand::rng(), key).unwrap()];
        config.window_size = 10_000;
        let (near, far) = tokio::io::duplex(100_000);
        tokio::spawn(server::run_stream(Arc::new(config), far, Server(program)));
        let mut config = client::Config::default();
        config.channel_buffer_size = places;
        let connect = client::connect_stream(Arc::new(config), near, AnyServer);
        let mut client = connect.await.unwrap();
        assert!(client.authenticate_none("tester").await.unwrap().success());
        let channel = client.channel_open_session().await.unwrap();
        (client, channel)
    }

    async fn start_session(
        program: Program,
        places: usize,
    ) -> (
        Handle<AnyServer>,
        ChannelOutput,
        ChannelWriteHalf<client::Msg>,
    ) {
        let (client, channel) = start(program, places).await;
        let (reader, writer) = channel.split();
        (client, ChannelOutput::new(reader), writer)
    }

    /// The program that sends does not read. Before each answer, the server tells more
    /// often than the queue has places that it has taken something. An answer right
    /// after another one would need no place.
    #[tokio::test]
    async fn input_goes_on_while_its_answers_wait() {
        const PART: usize = 200_000;
        const PARTS: usize = 10;
        let (_client, mut output, writer) = start_session(
            |channel, _| {
                Box::pin(async move {
                    let mut stream = channel.into_stream();
                    let mut part = vec![0; PART];
                    for number in 0..PARTS {
                        stream.read_exact(&mut part).await.unwrap();
                        let answer = [number as u8];
                        tokio::io::AsyncWriteExt::write_all(&mut stream, &answer)
                            .await
                            .unwrap();
                    }
                })
            },
            10,
        )
        .await;
        let send = output.during(writer.data_bytes(vec![1; PART * PARTS]));
        timeout(LIMIT, send).await.expect("it stops").unwrap();
        let mut answers = Vec::new();
        while answers.len() < PARTS {
            if let Some(ChannelMsg::Data { data }) = timeout(LIMIT, output.wait()).await.unwrap() {
                answers.extend_from_slice(&data);
            }
        }
        let expected: Vec<_> = (0..PARTS).map(|number| number as u8).collect();
        assert_eq!(answers, expected);
    }

    #[tokio::test]
    async fn everything_stays_in_order() {
        let (_client, mut output, _writer) = start_session(
            |channel, handle| {
                Box::pin(async move {
                    let id = channel.id();
                    for number in 0..100_u32 {
                        channel.data_bytes(vec![number as u8; 100]).await.unwrap();
                        channel.data_bytes(vec![number as u8; 100]).await.unwrap();
                        let errors = channel.extended_data_bytes(1, vec![number as u8; 100]);
                        errors.await.unwrap();
                        handle.exit_status_request(id, number).await.unwrap();
                    }
                    handle.eof(id).await.unwrap();
                    handle.close(id).await.unwrap();
                })
            },
            1000,
        )
        .await;
        let mut received = Vec::new();
        loop {
            let message = timeout(LIMIT, output.wait()).await.unwrap();
            let (kind, value, count) = match message {
                Some(ChannelMsg::Data { data }) => ("output", data[0].into(), data.len()),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    ("errors", data[0].into(), data.len())
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => ("status", exit_status, 1),
                Some(ChannelMsg::Eof) => ("end", 0, 1),
                Some(ChannelMsg::Close) => ("close", 0, 1),
                Some(other) => panic!("{other:?}"),
                None => break,
            };
            match received.last_mut() {
                Some((last_kind, last_value, length))
                    if (*last_kind, *last_value) == (kind, value) =>
                {
                    *length += count;
                }
                _ => received.push((kind, value, count)),
            }
            // It takes some out of the queue, and leaves others there.
            output.during(tokio::task::yield_now()).await;
        }
        let mut expected = Vec::new();
        for number in 0..100 {
            expected.push(("output", number, 200));
            expected.push(("errors", number, 100));
            expected.push(("status", number, 1));
        }
        expected.extend([("end", 0, 1), ("close", 0, 1)]);
        assert_eq!(received, expected);
        assert!(output.wait().await.is_none());
    }

    /// What does not fit waits in the queue, and nothing gets lost.
    #[tokio::test]
    async fn only_so_much_is_kept() {
        const MESSAGES: u32 = 20_000;
        let (_client, mut output, _writer) = start_session(
            |channel, handle| {
                Box::pin(async move {
                    for number in 0..MESSAGES {
                        let status = handle.exit_status_request(channel.id(), number);
                        status.await.unwrap();
                    }
                    channel.data_bytes(&b"end"[..]).await.unwrap();
                })
            },
            MESSAGES as usize + 1,
        )
        .await;
        let full = async {
            while output.size < MAX_KEPT {
                output.during(tokio::task::yield_now()).await;
            }
        };
        timeout(LIMIT, full).await.unwrap();
        output
            .during(tokio::time::sleep(Duration::from_millis(50)))
            .await;
        assert!(output.size < MAX_KEPT + MESSAGE, "{}", output.size);
        for number in 0..MESSAGES {
            match timeout(LIMIT, output.wait()).await.unwrap() {
                Some(ChannelMsg::ExitStatus { exit_status }) => assert_eq!(exit_status, number),
                other => panic!("{number}: {other:?}"),
            }
        }
        assert_eq!(output.size, 0);
        let last = timeout(LIMIT, output.wait()).await.unwrap();
        assert!(matches!(last, Some(ChannelMsg::Data { data }) if data == b"end"[..]));
    }

    /// Several channels share one limit for kept bytes, wake when another frees
    /// room, and never lose messages.
    #[tokio::test]
    async fn shared_limit_bounds_multiple_channels_and_wakes_when_room_returns() {
        const MESSAGES: u32 = 2_000;
        const SHARED: usize = 32 * 1024;
        let program: Program = |channel, handle| {
            Box::pin(async move {
                for number in 0..MESSAGES {
                    let status = handle.exit_status_request(channel.id(), number);
                    status.await.unwrap();
                }
                channel.data_bytes(&b"end"[..]).await.unwrap();
            })
        };
        let shared = Arc::new(KeptLimit::new(SHARED));
        let (_client1, channel1) = start(program, MESSAGES as usize + 1).await;
        let (_client2, channel2) = start(program, MESSAGES as usize + 1).await;
        let (reader1, _writer1) = channel1.split();
        let (reader2, _writer2) = channel2.split();
        let mut output1 = ChannelOutput::with_shared_limit(reader1, Arc::clone(&shared));
        let mut output2 = ChannelOutput::with_shared_limit(reader2, Arc::clone(&shared));

        let fill = async {
            while shared.used() < SHARED {
                output1.during(tokio::task::yield_now()).await;
            }
        };
        timeout(LIMIT, fill).await.unwrap();
        assert!(shared.used() < SHARED + MESSAGE, "{}", shared.used());

        // With the shared limit full, the second channel keeps nothing.
        output2
            .during(tokio::time::sleep(Duration::from_millis(50)))
            .await;
        assert_eq!(output2.size, 0);

        // Once the first channel drops its kept messages, the second wakes inside
        // `during` and fills up without waiting for its work to finish.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let shared_for_check = Arc::clone(&shared);
        let fill_second = tokio::spawn(async move {
            output2
                .during(async {
                    while shared_for_check.used() < SHARED {
                        tokio::task::yield_now().await;
                    }
                    let _ = done_tx.send(());
                })
                .await;
            output2
        });
        drop(output1);
        timeout(LIMIT, done_rx).await.unwrap().unwrap();
        let mut output2 = timeout(LIMIT, fill_second).await.unwrap().unwrap();
        assert!(output2.size >= SHARED, "{}", output2.size);

        for number in 0..MESSAGES {
            match timeout(LIMIT, output2.wait()).await.unwrap() {
                Some(ChannelMsg::ExitStatus { exit_status }) => assert_eq!(exit_status, number),
                other => panic!("{number}: {other:?}"),
            }
        }
        let last = timeout(LIMIT, output2.wait()).await.unwrap();
        assert!(matches!(last, Some(ChannelMsg::Data { data }) if data == b"end"[..]));
        assert_eq!(output2.size, 0);
        assert_eq!(shared.used(), 0);
    }

    #[tokio::test]
    async fn dropping_channel_output_releases_shared_limit() {
        const MESSAGES: u32 = 1_000;
        let shared = Arc::new(KeptLimit::new(16 * 1024));
        let (_client, channel) = start(
            |channel, handle| {
                Box::pin(async move {
                    for number in 0..MESSAGES {
                        let status = handle.exit_status_request(channel.id(), number);
                        status.await.unwrap();
                    }
                })
            },
            MESSAGES as usize + 1,
        )
        .await;
        let (reader, _writer) = channel.split();
        let mut output = ChannelOutput::with_shared_limit(reader, Arc::clone(&shared));
        let fill = async {
            while shared.used() == 0 {
                output.during(tokio::task::yield_now()).await;
            }
        };
        timeout(LIMIT, fill).await.unwrap();
        assert!(shared.used() > 0);
        drop(output);
        assert_eq!(shared.used(), 0);
    }

    #[test]
    fn texts_of_signals_have_a_limit() {
        const MAX: usize = SignalTexts::<u32>::MAX;
        const CHANNELS: usize = SignalTexts::<u32>::MAX_CHANNELS;
        let mut texts = SignalTexts::default();
        for channel in 0..2 {
            texts.add(channel, 0).unwrap();
            assert!(texts.0.is_empty());
        }
        for channel in 0..2 {
            texts.add(channel, MAX).unwrap();
        }
        assert!(texts.add(0, 1).is_err());
        assert!(texts.add(1, usize::MAX).is_err());
        texts.forget(1);
        texts.add(1, MAX).unwrap();
        // The server closes none of them.
        for channel in 0..2 * CHANNELS {
            texts.add(channel as u32, 1).ok();
        }
        assert_eq!(texts.0.len(), CHANNELS);
        assert!(texts.add(2 * CHANNELS as u32 - 1, MAX).is_err());
    }
}
