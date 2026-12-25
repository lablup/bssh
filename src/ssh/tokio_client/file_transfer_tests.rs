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

//! Uploads that something disturbs.

use super::*;
use crate::server::sftp::SftpHandler;
use crate::server::sftp_loop;
use crate::shared::auth_types::UserInfo;

use russh_sftp::protocol::{Attrs, Handle, SftpHandle, Status, StatusCode, Version};

async fn connect(handler: impl russh_sftp::server::Handler + Send + 'static) -> SftpClient {
    let (client, server) = tokio::io::duplex(1 << 16);
    sftp_loop::run(server, handler).await;
    SftpClient::new(client).await.unwrap()
}

/// A server that does not answer the first request, and may leave instead.
async fn connect_in_vain(is_leaving: bool) -> SftpClient {
    let (client, mut server) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        server.read_exact(&mut [0; 9]).await.unwrap();
        let version = [0, 0, 0, 5, 2, 0, 0, 0, 3];
        server.write_all(&version).await.unwrap();
        server.read_u8().await.unwrap();
        if !is_leaving {
            std::future::pending().await
        }
    });
    SftpClient::new(client).await.unwrap()
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Serves the files of `root`.
async fn serve(root: &Path) -> SftpClient {
    let user = UserInfo::new("user");
    connect(SftpHandler::new(
        user,
        Some(root.to_path_buf()),
        root.to_path_buf(),
    ))
    .await
}

/// The first connection has made the file, but was lost before the answer.
#[tokio::test]
async fn a_new_read_only_file_is_made_again_and_an_old_one_is_kept() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let sftp = serve(&root).await;
    let source = root.join("source");
    std::fs::write(&source, "text").unwrap();
    set_mode(&source, 0o440);
    let none = Opening::None;
    for (earlier, content, mode, is_repeated) in [
        (none, "", 0o440, false),
        (Opening::Lost, "", 0o440, true),
        (Opening::Lost, "old", 0o440, false),
        (Opening::Lost, "", 0o444, false),
        (Opening::Done, "te", 0o440, true),
        // This server has made it with other rights.
        (Opening::Done, "", 0o444, true),
    ] {
        let path = root.join("copy");
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, content).unwrap();
        set_mode(&path, mode);
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            // This user may write to everything.
            return;
        }
        let attempts = Attempts(Mutex::new(earlier));
        let result = upload_file_with(&sftp, &source, "/copy", &attempts).await;
        assert_eq!(
            result.is_ok(),
            is_repeated,
            "{content} {mode:o}: {result:?}"
        );
        let expected = if is_repeated { "text" } else { content };
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, mode);
    }
}

/// The directory is missing, and the first connection was lost before the answer.
#[tokio::test]
async fn a_repeated_upload_creates_the_directory() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let source = root.join("source");
    std::fs::write(&source, "text").unwrap();
    let attempts = Attempts::default();
    let lost = connect_in_vain(true).await;
    let upload = upload_file_with(&lost, &source, "/a/b/copy", &attempts).await;
    upload.unwrap_err();
    let sftp = serve(&root).await;
    let upload = upload_file_with(&sftp, &source, "/a/b/copy", &attempts);
    upload.await.unwrap();
    let copy = std::fs::read_to_string(root.join("a/b/copy"));
    assert_eq!(copy.unwrap(), "text");
}

/// A request that empties the file must not arrive after the content.
#[tokio::test]
async fn a_file_is_not_sent_again_if_the_server_may_still_empty_it() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let source = root.join("source");
    std::fs::write(&source, "text").unwrap();
    let attempts = Attempts::default();
    let silent = connect_in_vain(false).await;
    let upload = upload_file_with(&silent, &source, "/copy", &attempts);
    let limit = Duration::from_millis(100);
    assert!(tokio::time::timeout(limit, upload).await.is_err());
    std::fs::write(root.join("copy"), "old").unwrap();
    let sftp = serve(&root).await;
    let upload = upload_file_with(&sftp, &source, "/copy", &attempts).await;
    let error = upload.unwrap_err().to_string();
    assert!(error.contains("may still get the request"), "{error}");
    let copy = std::fs::read_to_string(root.join("copy"));
    assert_eq!(copy.unwrap(), "old");
}

/// Takes everything, and cuts the source at the first part.
struct Cutting(PathBuf);

impl russh_sftp::server::Handler for Cutting {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, StatusCode> {
        Ok(Version::new())
    }

    async fn stat(&mut self, id: u32, _path: String) -> Result<Attrs, StatusCode> {
        let attrs = FileAttributes::default();
        Ok(Attrs { id, attrs })
    }

    async fn open(
        &mut self,
        id: u32,
        path: String,
        _flags: OpenFlags,
        _attributes: FileAttributes,
    ) -> Result<Handle, StatusCode> {
        let handle = path.into();
        Ok(Handle { id, handle })
    }

    async fn write(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        _data: Vec<u8>,
    ) -> Result<Status, StatusCode> {
        if offset == 0 {
            let file = std::fs::OpenOptions::new().write(true).open(&self.0);
            file.and_then(|file| file.set_len(1)).unwrap();
        }
        self.close(id, "".into()).await
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, StatusCode> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        })
    }
}

#[tokio::test]
async fn a_source_that_becomes_shorter_is_no_success() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("source");
    let sftp = connect(Cutting(source.clone())).await;
    // More than what is read before the first answer.
    std::fs::File::create(&source)
        .unwrap()
        .set_len(256 << 20)
        .unwrap();
    let attempts = Attempts::default();
    let upload = upload_file_with(&sftp, &source, "/copy", &attempts).await;
    let error = upload.unwrap_err().to_string();
    assert!(error.contains("became shorter"), "{error}");
}

/// As a log that is emptied and written again.
#[tokio::test]
async fn a_source_that_was_shorter_for_a_time_is_no_success() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    std::fs::write(&path, "one two").unwrap();
    let mut file = tokio::fs::File::open(&path).await.unwrap();
    let mut text = String::new();
    std::fs::write(&path, "one").unwrap();
    let count = file.read_to_string(&mut text).await.unwrap() as u64;
    assert!(became_shorter(&mut file, count, 7).await.unwrap());
    // The size that a file of `/sys` could have.
    assert!(!became_shorter(&mut file, count, 3).await.unwrap());
    std::fs::write(&path, "one two three").unwrap();
    assert!(became_shorter(&mut file, count, 7).await.unwrap());
}

/// Has less content than its size.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_source_that_never_has_its_size_is_a_success() {
    let mut file = tokio::fs::File::open("/sys/kernel/mm/transparent_hugepage/enabled").await;
    let Ok(file) = &mut file else { return };
    let length = file.metadata().await.unwrap().len();
    let count = file.read_to_string(&mut String::new()).await.unwrap() as u64;
    assert!(count < length);
    assert!(!became_shorter(file, count, length).await.unwrap());
}
