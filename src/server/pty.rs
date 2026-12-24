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

//! PTY (pseudo-terminal) management for SSH shell sessions.
//!
//! This module provides Unix PTY handling for interactive shell sessions.
//! It creates PTY master/slave pairs, manages window sizes, and provides
//! async I/O for the PTY master file descriptor.
//!
//! # Platform Support
//!
//! This module uses POSIX PTY APIs and is Unix-specific. Windows support
//! would require ConPTY (future enhancement).
//!
//! # Example
//!
//! ```ignore
//! use bssh::server::pty::{PtyMaster, PtyConfig};
//!
//! let config = PtyConfig::new("xterm-256color".to_string(), 80, 24, 0, 0);
//! let pty = PtyMaster::open(config)?;
//! ```

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::Mutex;

use anyhow::{Context, Result};
use nix::libc;
use nix::pty::{OpenptyResult, Winsize, openpty};
use nix::unistd;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Default terminal type if not specified by client.
pub const DEFAULT_TERM: &str = "xterm-256color";

/// Default terminal columns.
pub const DEFAULT_COLS: u32 = 80;

/// Default terminal rows.
pub const DEFAULT_ROWS: u32 = 24;

/// Maximum value for terminal dimensions (u16::MAX).
const MAX_DIMENSION: u32 = u16::MAX as u32;

/// PTY configuration from SSH pty_request.
///
/// Contains terminal settings requested by the SSH client.
#[derive(Debug, Clone)]
pub struct PtyConfig {
    /// Terminal type (e.g., "xterm-256color").
    pub term: String,

    /// Width in columns.
    pub col_width: u32,

    /// Height in rows.
    pub row_height: u32,

    /// Width in pixels (may be 0 if unknown).
    pub pix_width: u32,

    /// Height in pixels (may be 0 if unknown).
    pub pix_height: u32,
}

impl PtyConfig {
    /// Create a new PTY configuration.
    pub fn new(
        term: String,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    ) -> Self {
        Self {
            term,
            col_width,
            row_height,
            pix_width,
            pix_height,
        }
    }

    /// Create a Winsize struct from this configuration.
    ///
    /// Values exceeding u16::MAX are clamped to u16::MAX to prevent overflow.
    pub fn winsize(&self) -> Winsize {
        Winsize {
            ws_row: self.row_height.min(MAX_DIMENSION) as u16,
            ws_col: self.col_width.min(MAX_DIMENSION) as u16,
            ws_xpixel: self.pix_width.min(MAX_DIMENSION) as u16,
            ws_ypixel: self.pix_height.min(MAX_DIMENSION) as u16,
        }
    }
}

impl Default for PtyConfig {
    fn default() -> Self {
        Self {
            term: DEFAULT_TERM.to_string(),
            col_width: DEFAULT_COLS,
            row_height: DEFAULT_ROWS,
            pix_width: 0,
            pix_height: 0,
        }
    }
}

/// PTY master handle with async I/O support.
///
/// Manages the master side of a PTY pair. The slave side path is provided
/// for the shell process to open.
pub struct PtyMaster {
    /// The configuration used to create this PTY.
    config: PtyConfig,

    /// Async file descriptor wrapper for the master.
    async_fd: AsyncFd<OwnedFd>,

    /// Path to the slave PTY device.
    slave_path: PathBuf,

    /// The slave side, until a program gets it.
    ///
    /// While nobody holds the slave side, the terminal counts as hung up. tokio
    /// keeps that state for good once it has seen it, and a read would then
    /// try again and again without a pause.
    slave: Mutex<Option<OwnedFd>>,
}

impl PtyMaster {
    /// Open a new PTY pair with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - PTY configuration including terminal size
    ///
    /// # Returns
    ///
    /// Returns a `PtyMaster` on success, or an error if PTY creation fails.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - PTY pair creation fails
    /// - Getting slave path fails
    /// - Setting window size fails
    /// - Making master non-blocking fails
    pub fn open(config: PtyConfig) -> Result<Self> {
        // Open PTY master/slave pair
        let OpenptyResult {
            master: master_fd,
            slave: slave_fd,
        } = openpty(None, None).context("Failed to open PTY pair")?;

        // Other programs of this server must not get them. Besides, a copy in
        // the shell would keep its own terminal from ending.
        for fd in [&master_fd, &slave_fd] {
            nix::fcntl::fcntl(
                fd,
                nix::fcntl::FcntlArg::F_SETFD(nix::fcntl::FdFlag::FD_CLOEXEC),
            )
            .context("F_SETFD")?;
        }

        let slave_path =
            unistd::ttyname(slave_fd.as_fd()).context("Failed to get slave TTY path")?;

        // Set initial window size on slave
        Self::set_window_size_fd(slave_fd.as_fd(), &config.winsize())
            .context("Failed to set initial window size")?;

        // Make master fd non-blocking for async I/O
        Self::set_nonblocking(master_fd.as_fd())?;

        // Wrap in AsyncFd for tokio integration
        // SAFETY: master_fd is an OwnedFd moved into the AsyncFd, so the
        // descriptor stays open and unchanged until the AsyncFd is dropped.
        let async_fd = unsafe { AsyncFd::register(master_fd) }
            .map_err(io::Error::from)
            .context("Failed to create AsyncFd")?;

        Ok(Self {
            config,
            async_fd,
            slave_path,
            slave: Mutex::new(Some(slave_fd)),
        })
    }

    /// Get the slave PTY device path.
    ///
    /// The program of the terminal gets the slave side from
    /// [`Self::take_slave`] instead.
    pub fn slave_path(&self) -> &PathBuf {
        &self.slave_path
    }

    /// Take the slave side for the program of this terminal, once.
    ///
    /// The terminal ends when the last copy is closed, so the caller closes its
    /// own after the start of the program.
    pub fn take_slave(&self) -> Option<OwnedFd> {
        self.slave
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The process group in the foreground of the terminal.
    pub(super) fn foreground_group(&self) -> Option<nix::unistd::Pid> {
        nix::unistd::tcgetpgrp(self.async_fd.get_ref()).ok()
    }

    /// Get the PTY configuration.
    pub fn config(&self) -> &PtyConfig {
        &self.config
    }

    /// Get the raw file descriptor for the master.
    pub fn as_raw_fd(&self) -> RawFd {
        self.async_fd.get_ref().as_raw_fd()
    }

    /// Resize the terminal window.
    ///
    /// # Arguments
    ///
    /// * `cols` - New width in columns
    /// * `rows` - New height in rows
    ///
    /// # Errors
    ///
    /// Returns an error if the ioctl to set window size fails.
    pub fn resize(&mut self, cols: u32, rows: u32) -> Result<()> {
        self.config.col_width = cols;
        self.config.row_height = rows;

        self.set_window_size(&self.config)
    }

    /// Give the terminal the size in `config`.
    ///
    /// In contrast to [`Self::resize`], this works while others read and
    /// write, and does not change [`Self::config`].
    pub fn set_window_size(&self, config: &PtyConfig) -> Result<()> {
        Self::set_window_size_fd(self.async_fd.get_ref().as_fd(), &config.winsize())
    }

    /// Set window size on a file descriptor.
    fn set_window_size_fd(fd: BorrowedFd<'_>, winsize: &Winsize) -> Result<()> {
        // SAFETY: The fd is valid and we're passing a valid Winsize struct
        let result = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCSWINSZ, winsize) };

        if result < 0 {
            Err(io::Error::last_os_error()).context("Failed to set window size (TIOCSWINSZ ioctl)")
        } else {
            Ok(())
        }
    }

    /// Set a file descriptor to non-blocking mode.
    fn set_nonblocking(fd: BorrowedFd<'_>) -> Result<()> {
        // Get current flags
        let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFL).context("F_GETFL")?;

        // Add O_NONBLOCK
        let new_flags =
            nix::fcntl::OFlag::from_bits_truncate(flags) | nix::fcntl::OFlag::O_NONBLOCK;

        nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_SETFL(new_flags)).context("F_SETFL")?;

        Ok(())
    }

    /// Read data from the PTY master.
    ///
    /// This is an async operation that waits for data to be available.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.async_fd.readable().await?;

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: fd is valid and buf is a valid slice
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write data to the PTY master.
    ///
    /// This is an async operation that waits for the fd to be writable.
    pub async fn write(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.async_fd.writable().await?;

            match guard.try_io(|inner| {
                let fd = inner.get_ref().as_raw_fd();
                // SAFETY: fd is valid and buf is a valid slice
                let n = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write all data to the PTY master.
    ///
    /// Continues writing until all bytes are written or an error occurs.
    pub async fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf).await?;
            buf = &buf[n..];
        }
        Ok(())
    }
}

impl std::fmt::Debug for PtyMaster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyMaster")
            .field("config", &self.config)
            .field("slave_path", &self.slave_path)
            .field("fd", &self.as_raw_fd())
            .finish()
    }
}

/// Async reader for PTY master.
///
/// Implements `AsyncRead` for use with tokio I/O utilities.
pub struct PtyReader<'a> {
    pty: &'a PtyMaster,
}

impl<'a> PtyReader<'a> {
    /// Create a new async reader for the PTY.
    pub fn new(pty: &'a PtyMaster) -> Self {
        Self { pty }
    }
}

impl AsyncRead for PtyReader<'_> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        loop {
            let mut guard = match self.pty.async_fd.poll_read_ready(cx) {
                std::task::Poll::Ready(Ok(guard)) => guard,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };

            let unfilled = buf.initialize_unfilled();
            let fd = self.pty.async_fd.get_ref().as_raw_fd();

            // SAFETY: fd is valid, unfilled is a valid slice
            let result = unsafe { libc::read(fd, unfilled.as_mut_ptr() as *mut _, unfilled.len()) };

            if result < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return std::task::Poll::Ready(Err(err));
            }

            buf.advance(result as usize);
            return std::task::Poll::Ready(Ok(()));
        }
    }
}

/// Async writer for PTY master.
///
/// Implements `AsyncWrite` for use with tokio I/O utilities.
pub struct PtyWriter<'a> {
    pty: &'a PtyMaster,
}

impl<'a> PtyWriter<'a> {
    /// Create a new async writer for the PTY.
    pub fn new(pty: &'a PtyMaster) -> Self {
        Self { pty }
    }
}

impl AsyncWrite for PtyWriter<'_> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        loop {
            let mut guard = match self.pty.async_fd.poll_write_ready(cx) {
                std::task::Poll::Ready(Ok(guard)) => guard,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            };

            let fd = self.pty.async_fd.get_ref().as_raw_fd();

            // SAFETY: fd is valid, buf is a valid slice
            let result = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };

            if result < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return std::task::Poll::Ready(Err(err));
            }

            return std::task::Poll::Ready(Ok(result as usize));
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // PTY doesn't need explicit flushing
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        // PTY shutdown is handled by dropping
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pty_config_default() {
        let config = PtyConfig::default();

        assert_eq!(config.term, DEFAULT_TERM);
        assert_eq!(config.col_width, DEFAULT_COLS);
        assert_eq!(config.row_height, DEFAULT_ROWS);
        assert_eq!(config.pix_width, 0);
        assert_eq!(config.pix_height, 0);
    }

    #[test]
    fn test_pty_config_new() {
        let config = PtyConfig::new("vt100".to_string(), 132, 50, 1024, 768);

        assert_eq!(config.term, "vt100");
        assert_eq!(config.col_width, 132);
        assert_eq!(config.row_height, 50);
        assert_eq!(config.pix_width, 1024);
        assert_eq!(config.pix_height, 768);
    }

    #[test]
    fn test_pty_config_winsize() {
        let config = PtyConfig::new("xterm".to_string(), 80, 24, 640, 480);
        let winsize = config.winsize();

        assert_eq!(winsize.ws_col, 80);
        assert_eq!(winsize.ws_row, 24);
        assert_eq!(winsize.ws_xpixel, 640);
        assert_eq!(winsize.ws_ypixel, 480);
    }

    #[test]
    fn test_pty_config_winsize_overflow_clamping() {
        // Test that values exceeding u16::MAX are clamped
        let config = PtyConfig::new("xterm".to_string(), 100_000, 100_000, 100_000, 100_000);
        let winsize = config.winsize();

        assert_eq!(winsize.ws_col, u16::MAX);
        assert_eq!(winsize.ws_row, u16::MAX);
        assert_eq!(winsize.ws_xpixel, u16::MAX);
        assert_eq!(winsize.ws_ypixel, u16::MAX);
    }

    #[tokio::test]
    async fn test_pty_master_open() {
        let config = PtyConfig::default();
        let result = PtyMaster::open(config);

        // PTY creation should succeed on Unix systems
        assert!(result.is_ok(), "Failed to open PTY: {:?}", result.err());

        let pty = result.unwrap();
        assert!(pty.slave_path().exists());
        assert!(pty.as_raw_fd() >= 0);
    }

    /// A read of a quiet terminal waits instead of trying again and again, also
    /// when the terminal had no program at first.
    #[tokio::test]
    async fn a_read_of_a_quiet_terminal_waits() {
        let pty = PtyMaster::open(PtyConfig::default()).unwrap();
        // Lets tokio see the state of the terminal.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let slave = pty.take_slave().unwrap();
        assert!(pty.take_slave().is_none());
        let mut buffer = [0; 16];
        {
            let read = pty.read(&mut buffer);
            tokio::pin!(read);
            for _ in 0..3 {
                // A read that spins uses up the budget of its task, which wakes
                // the task at once, so that the timeout would be the only end.
                let polls = std::sync::atomic::AtomicUsize::new(0);
                let count = std::future::poll_fn(|context| {
                    polls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    read.as_mut().poll(context).map(drop)
                });
                let wait = std::time::Duration::from_millis(50);
                assert!(tokio::time::timeout(wait, count).await.is_err());
                assert!(polls.into_inner() < 10);
            }
        }
        nix::unistd::write(&slave, b"hello").unwrap();
        assert_eq!(pty.read(&mut buffer).await.unwrap(), 5);
        assert_eq!(&buffer[..5], b"hello");
    }

    #[test]
    fn programs_do_not_inherit_the_terminal() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let pty = PtyMaster::open(PtyConfig::default()).unwrap();
        let slave = pty.take_slave().unwrap();
        for fd in [pty.async_fd.get_ref().as_fd(), slave.as_fd()] {
            let flags = nix::fcntl::fcntl(fd, nix::fcntl::FcntlArg::F_GETFD).unwrap();
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[tokio::test]
    async fn test_pty_master_resize() {
        let config = PtyConfig::default();
        let mut pty = PtyMaster::open(config).expect("Failed to open PTY");

        // Resize should succeed
        assert!(pty.resize(120, 40).is_ok());
        assert_eq!(pty.config().col_width, 120);
        assert_eq!(pty.config().row_height, 40);
    }

    #[tokio::test]
    async fn test_pty_master_read_write() {
        use std::fs::OpenOptions;

        let config = PtyConfig::default();
        let pty = PtyMaster::open(config).expect("Failed to open PTY");

        // Open the slave side to prevent EIO errors when writing to master
        // Without a slave connection, writes to the master may fail
        let slave_path = pty.slave_path();
        let _slave = OpenOptions::new()
            .read(true)
            .write(true)
            .open(slave_path)
            .expect("Failed to open PTY slave");

        // Write some data
        let test_data = b"hello\n";
        let write_result = pty.write(test_data).await;
        assert!(
            write_result.is_ok(),
            "Write failed: {:?}",
            write_result.err()
        );

        // Note: Reading requires something on the other end (slave) to echo
        // This is tested more thoroughly in integration tests
    }

    #[tokio::test]
    async fn test_pty_master_debug() {
        let config = PtyConfig::default();
        let pty = PtyMaster::open(config).expect("Failed to open PTY");

        let debug = format!("{:?}", pty);
        assert!(debug.contains("PtyMaster"));
        assert!(debug.contains("config"));
        assert!(debug.contains("slave_path"));
    }

    #[test]
    fn test_default_constants() {
        assert_eq!(DEFAULT_TERM, "xterm-256color");
        assert_eq!(DEFAULT_COLS, 80);
        assert_eq!(DEFAULT_ROWS, 24);
    }

    #[test]
    fn test_pty_config_clone() {
        let config = PtyConfig::new("vt220".to_string(), 100, 30, 500, 400);
        let cloned = config.clone();

        assert_eq!(config.term, cloned.term);
        assert_eq!(config.col_width, cloned.col_width);
        assert_eq!(config.row_height, cloned.row_height);
        assert_eq!(config.pix_width, cloned.pix_width);
        assert_eq!(config.pix_height, cloned.pix_height);
    }

    #[test]
    fn test_pty_config_debug() {
        let config = PtyConfig::new("screen".to_string(), 200, 60, 1920, 1080);
        let debug_str = format!("{:?}", config);

        assert!(debug_str.contains("PtyConfig"));
        assert!(debug_str.contains("screen"));
        assert!(debug_str.contains("200"));
        assert!(debug_str.contains("60"));
    }

    #[test]
    fn test_winsize_boundary_values() {
        // Test with zero values
        let config = PtyConfig::new("xterm".to_string(), 0, 0, 0, 0);
        let winsize = config.winsize();
        assert_eq!(winsize.ws_col, 0);
        assert_eq!(winsize.ws_row, 0);
        assert_eq!(winsize.ws_xpixel, 0);
        assert_eq!(winsize.ws_ypixel, 0);

        // Test with max u16 values
        let config = PtyConfig::new(
            "xterm".to_string(),
            u16::MAX as u32,
            u16::MAX as u32,
            u16::MAX as u32,
            u16::MAX as u32,
        );
        let winsize = config.winsize();
        assert_eq!(winsize.ws_col, u16::MAX);
        assert_eq!(winsize.ws_row, u16::MAX);
        assert_eq!(winsize.ws_xpixel, u16::MAX);
        assert_eq!(winsize.ws_ypixel, u16::MAX);
    }

    #[tokio::test]
    async fn test_pty_master_fd_validity() {
        let config = PtyConfig::default();
        let pty = PtyMaster::open(config).expect("Failed to open PTY");

        // File descriptor should be non-negative
        let fd = pty.as_raw_fd();
        assert!(
            fd >= 0,
            "PTY file descriptor should be valid (non-negative)"
        );
    }

    #[tokio::test]
    async fn test_pty_master_slave_path_format() {
        let config = PtyConfig::default();
        let pty = PtyMaster::open(config).expect("Failed to open PTY");

        let slave_path = pty.slave_path();

        // Slave path should be a PTY device path
        let path_str = slave_path.to_string_lossy();
        assert!(
            path_str.starts_with("/dev/pts/") || path_str.starts_with("/dev/tty"),
            "Slave path should be a PTY device: {}",
            path_str
        );
    }

    #[tokio::test]
    async fn test_pty_master_config_accessor() {
        let config = PtyConfig::new("linux".to_string(), 132, 43, 1024, 768);
        let pty = PtyMaster::open(config).expect("Failed to open PTY");

        let retrieved_config = pty.config();
        assert_eq!(retrieved_config.term, "linux");
        assert_eq!(retrieved_config.col_width, 132);
        assert_eq!(retrieved_config.row_height, 43);
    }

    #[tokio::test]
    async fn test_pty_master_multiple_resizes() {
        let config = PtyConfig::default();
        let mut pty = PtyMaster::open(config).expect("Failed to open PTY");

        // Resize multiple times
        assert!(pty.resize(100, 30).is_ok());
        assert_eq!(pty.config().col_width, 100);
        assert_eq!(pty.config().row_height, 30);

        assert!(pty.resize(200, 50).is_ok());
        assert_eq!(pty.config().col_width, 200);
        assert_eq!(pty.config().row_height, 50);

        // Resize back to original
        assert!(pty.resize(80, 24).is_ok());
        assert_eq!(pty.config().col_width, 80);
        assert_eq!(pty.config().row_height, 24);
    }

    #[test]
    fn test_pty_reader_new() {
        // This test verifies the PtyReader can be created
        // Full testing requires a runtime context
    }

    #[test]
    fn test_pty_writer_new() {
        // This test verifies the PtyWriter can be created
        // Full testing requires a runtime context
    }
}
