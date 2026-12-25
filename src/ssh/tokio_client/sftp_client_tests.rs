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

//! Servers whose answers have no end.

use std::collections::HashMap;
use std::time::Duration;

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, SftpHandle, Status, StatusCode,
    Version,
};
use tokio::io::AsyncReadExt as _;
use tokio_util::io::InspectReader;

use super::*;

/// Every list of a directory goes on with these names, and every request for data
/// gets one byte.
struct Endless(&'static [&'static str]);

impl russh_sftp::server::Handler for Endless {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, Self::Error> {
        let file = |name: &&str| File::new(*name, FileAttributes::default());
        let files = self.0.iter().map(file).collect();
        Ok(Name { id, files })
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _flags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn fstat(&mut self, id: u32, _handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(1 << 40);
        Ok(Attrs { id, attrs })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _offset: u64,
        _length: u32,
    ) -> Result<Data, Self::Error> {
        let data = vec![0];
        Ok(Data { id, data })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        })
    }
}

async fn connect(names: &'static [&'static str]) -> SftpClient {
    let (client, server) = tokio::io::duplex(1 << 16);
    crate::server::sftp_loop::run(server, Endless(names)).await;
    SftpClient::new(client).await.unwrap()
}

/// Far more than this takes, for busy machines.
async fn within_limit<T>(work: impl Future<Output = T>) -> T {
    let limit = Duration::from_secs(60);
    let result = tokio::time::timeout(limit, work).await;
    result.expect("the client did not end")
}

#[tokio::test]
async fn a_directory_without_an_end_is_an_error() {
    for (names, is_ended) in [
        (&[][..], true),
        (&["file"], false),
        (&[".", ".."], false),
        (&["", "a/b"], false),
    ] {
        let sftp = connect(names).await;
        let entries = within_limit(sftp.read_dir("/directory")).await;
        match entries {
            Ok(entries) => assert!(is_ended && entries.is_empty(), "{names:?}"),
            Err(error) => {
                let error = error.to_string();
                assert!(!is_ended, "{names:?}: {error}");
                assert!(error.contains("too many entries"), "{names:?}: {error}");
            }
        }
    }
}

/// The parts after a gap wait in memory.
#[tokio::test]
async fn a_file_in_tiny_parts_does_not_fill_the_memory() {
    let sftp = connect(&[]).await;
    let mut file = sftp.open("/file").await.unwrap();
    let mut sink = tokio::io::sink();
    let read = within_limit(file.read_to_writer_pipelined(&mut sink, 64)).await;
    let error = read.unwrap_err().to_string();
    assert!(error.contains("many short ones"), "{error}");
}

/// Gives what it is asked for, and counts it. It never answers a write.
struct Counting(Arc<AtomicU64>);

impl russh_sftp::server::Handler for Counting {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _flags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn fstat(&mut self, id: u32, _handle: SftpHandle) -> Result<Attrs, Self::Error> {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(1 << 30);
        Ok(Attrs { id, attrs })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        _offset: u64,
        length: u32,
    ) -> Result<Data, Self::Error> {
        let data = vec![0; length as usize];
        self.0.fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        _id: u32,
        _handle: SftpHandle,
        _offset: u64,
        _data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        std::future::pending().await
    }
}

/// A disk that does not take anything.
struct Blocked;

impl AsyncWrite for Blocked {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
        _data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// Wait until `count` does not grow any more.
async fn settled(count: &AtomicU64) -> u64 {
    let mut last = 0;
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = count.load(Ordering::Relaxed);
        if now == last && now > 0 {
            return now;
        }
        last = now;
    }
}

/// Each of many hosts can have this much of its file in memory.
#[tokio::test]
async fn a_download_does_not_run_far_ahead_of_the_disk() {
    let sent = Arc::new(AtomicU64::new(0));
    let (client, server) = tokio::io::duplex(1 << 16);
    crate::server::sftp_loop::run(server, Counting(Arc::clone(&sent))).await;
    let sftp = SftpClient::new(client).await.unwrap();
    let mut file = sftp.open("/file").await.unwrap();
    let mut disk = Blocked;
    let read = file.read_to_writer_pipelined(&mut disk, 64);
    let sent = tokio::select! {
        _ = read => unreachable!("nothing can be written"),
        sent = within_limit(settled(&sent)) => sent,
    };
    assert!(sent <= MAX_AHEAD, "{sent}");
}

#[tokio::test]
async fn an_upload_does_not_run_far_ahead_of_the_server() {
    let (client, server) = tokio::io::duplex(1 << 16);
    crate::server::sftp_loop::run(server, Counting(Arc::default())).await;
    let sftp = SftpClient::new(client).await.unwrap();
    let mut file = sftp.open("/file").await.unwrap();
    let count = AtomicU64::new(0);
    let source = tokio::io::repeat(0).take(1 << 30);
    let mut source = InspectReader::new(source, |data| {
        count.fetch_add(data.len() as u64, Ordering::Relaxed);
    });
    let write = file.write_all_pipelined(&mut source, 64);
    let read = tokio::select! {
        _ = write => unreachable!("nothing is answered"),
        read = within_limit(settled(&count)) => read,
    };
    // One more part is ready.
    let most = MAX_AHEAD + u64::from(sftp.negotiated.max_packet_len);
    assert!(read <= most, "{read}");
}
