//! Names that a server sends for the files of a directory.

use bssh::server::sftp_loop;
use bssh::ssh::tokio_client::sftp_client::SftpClient;
use russh_sftp::protocol::{
    File, FileAttributes, Handle, Name, SftpHandle, Status, StatusCode, Version,
};

/// Sends one file name for every directory.
struct Listing(Option<&'static str>);

impl russh_sftp::server::Handler for Listing {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: std::collections::HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        Ok(Handle {
            id,
            handle: path.into(),
        })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, Self::Error> {
        let name = self.0.take().ok_or(StatusCode::Eof)?;
        let files = vec![File::new(name, FileAttributes::default())];
        Ok(Name { id, files })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".to_owned(),
            language_tag: "en-US".to_owned(),
        })
    }
}

/// A recursive download joins the names to a local directory.
#[tokio::test]
async fn names_that_lead_out_of_the_directory_are_refused() {
    for (name, is_accepted) in [
        ("file..txt", true),
        ("../.bashrc", false),
        ("/etc/passwd", false),
        ("sub/file", false),
        ("", false),
    ] {
        let (client, server) = tokio::io::duplex(1 << 16);
        sftp_loop::run(server, Listing(Some(name))).await;
        let sftp = SftpClient::new(client).await.unwrap();
        let entries = sftp.read_dir("/directory").await;
        assert_eq!(entries.is_ok(), is_accepted, "{name}: {entries:?}");
    }
}
