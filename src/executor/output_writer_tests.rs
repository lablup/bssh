//! The writer with injected readers. `tests/output_test.rs` checks it with
//! pipes and the real program.

use std::io::{self, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use super::*;

const LIMIT: Duration = Duration::from_secs(10);

/// What was written to it, in order, with a mark for each kind of stream.
#[derive(Clone, Default)]
pub(in crate::executor) struct Recorder(Arc<Mutex<Vec<u8>>>);

impl Recorder {
    pub(in crate::executor) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Recorder {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fails with an error for each entry, and then records.
struct Failing(Vec<io::ErrorKind>, Recorder);

impl Write for Failing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self.0.pop() {
            Some(kind) => Err(kind.into()),
            None => self.1.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(in crate::executor) fn closed() -> impl Write + Send + 'static {
    Failing(vec![io::ErrorKind::BrokenPipe; 100], Recorder::default())
}

/// Blocks until the sender is dropped.
pub(in crate::executor) struct Blocked(pub(in crate::executor) mpsc::Receiver<()>);

impl Write for Blocked {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.0.recv();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn within_limit<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work)
        .await
        .expect("waits without end")
}

#[tokio::test]
async fn both_streams_are_written_in_order() {
    let sink = Recorder::default();
    let output = OutputWriter::with_sinks(WhenClosed::End, sink.clone(), sink.clone()).unwrap();
    let mut expected = String::new();
    for index in 0..200 {
        let text = format!("{index} ").repeat(50 * index);
        expected += &text;
        let written = async {
            if index % 2 == 0 {
                output.stdout(text).await
            } else {
                output.stderr(text).await
            }
        };
        within_limit(written).await.unwrap();
    }
    within_limit(output.finish()).await.unwrap();
    assert!(sink.text() == expected);
    assert!(!output.has_failed());
}

#[tokio::test]
async fn a_reader_that_pauses_stops_the_sender_and_not_the_runtime() {
    let (resume, paused) = mpsc::channel();
    let output =
        OutputWriter::with_sinks(WhenClosed::End, Blocked(paused), Recorder::default()).unwrap();
    // One piece is being written, and the rest of this is more than the queue.
    let data = vec![0; MAX_PIECE * (MAX_PIECES + 2)];
    let mut send = std::pin::pin!(output.stdout(data));
    let blocked = tokio::time::timeout(Duration::from_millis(200), &mut send).await;
    assert!(blocked.is_err());
    drop(resume);
    within_limit(send).await.unwrap();
    within_limit(output.finish()).await.unwrap();
}

#[tokio::test]
async fn a_closed_stdout_ends_the_thread_and_wakes_a_waiting_sender() {
    /// Closed by the reader while a write blocks.
    struct Closing(Blocked);
    impl Write for Closing {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)?;
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let (close, open) = mpsc::channel();
    let sink = Closing(Blocked(open));
    let output = OutputWriter::with_sinks(WhenClosed::End, sink, Recorder::default()).unwrap();
    let data = vec![0; MAX_PIECE * (MAX_PIECES * 2)];
    let close_later = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(close);
    };
    let (sent, ()) = within_limit(async { tokio::join!(output.stdout(data), close_later) }).await;
    assert!(sent.unwrap_err().is::<StdoutClosed>());
    let finished = within_limit(output.finish()).await;
    assert!(finished.unwrap_err().is::<StdoutClosed>());
    assert!(output.check().unwrap_err().is::<StdoutClosed>());
    assert!(!output.has_failed());
}

#[tokio::test]
async fn a_run_with_other_results_goes_on_without_stdout() {
    let stderr = Recorder::default();
    let output = OutputWriter::with_sinks(WhenClosed::GoOn, closed(), stderr.clone()).unwrap();
    for _ in 0..200 {
        within_limit(output.stdout("lost")).await.unwrap();
    }
    within_limit(output.stderr("kept")).await.unwrap();
    let finished = within_limit(output.finish()).await;
    assert!(finished.unwrap_err().is::<StdoutClosed>());
    assert!(output.check().is_ok());
    assert_eq!(stderr.text(), "kept");
}

#[tokio::test]
async fn a_closed_stderr_ends_nothing() {
    let stdout = Recorder::default();
    let output = OutputWriter::with_sinks(WhenClosed::End, stdout.clone(), closed()).unwrap();
    within_limit(output.stderr("lost")).await.unwrap();
    within_limit(output.stdout("kept")).await.unwrap();
    within_limit(output.finish()).await.unwrap();
    assert_eq!(stdout.text(), "kept");
    assert!(!output.has_failed());
}

#[tokio::test]
async fn another_write_error_is_noted_and_the_run_goes_on() {
    let written = Recorder::default();
    let failing = Failing(vec![io::ErrorKind::StorageFull], written.clone());
    let output = OutputWriter::with_sinks(WhenClosed::End, failing, Recorder::default()).unwrap();
    within_limit(output.stdout("lost")).await.unwrap();
    within_limit(output.stdout("kept")).await.unwrap();
    within_limit(output.finish()).await.unwrap();
    assert_eq!(written.text(), "kept");
    assert!(output.has_failed());
}

#[tokio::test]
async fn a_defect_of_the_thread_is_an_error_and_not_a_closed_stdout() {
    struct Defective;
    impl Write for Defective {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            // Without the panic hook, which would write to the terminal.
            std::panic::resume_unwind(Box::new("a defect"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let output = OutputWriter::with_sinks(WhenClosed::End, Defective, Recorder::default()).unwrap();
    let _ = within_limit(output.stdout("text")).await;
    let error = within_limit(output.finish()).await.unwrap_err();
    assert!(!error.is::<StdoutClosed>());
}

/// Another process may have made a shared pipe non-blocking.
#[test]
fn a_full_non_blocking_pipe_loses_nothing() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;

    let (mut reader, writer) = io::pipe().unwrap();
    // SAFETY: the descriptor belongs to `writer`.
    unsafe {
        let flags = libc::fcntl(writer.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let data: Vec<u8> = (0..1_000_000_u32).map(|index| index as u8).collect();
    let expected = data.clone();
    let write = std::thread::spawn(move || {
        Descriptor(writer.as_raw_fd()).write_all(&data).unwrap();
        // Ends the reader.
        drop(writer);
    });
    std::thread::sleep(Duration::from_millis(100));
    let mut received = Vec::new();
    reader.read_to_end(&mut received).unwrap();
    write.join().unwrap();
    assert!(received == expected);
}

/// The thread may end between the moment `finish` gets its place in the queue
/// and the moment it uses it. Nothing answers or drops that piece.
#[tokio::test(flavor = "multi_thread")]
async fn finish_returns_when_the_thread_ends_at_the_same_time() {
    let rounds = async {
        for _ in 0..20_000 {
            let writer = OutputWriter::with_sinks(WhenClosed::End, closed(), std::io::sink());
            let writer = writer.unwrap();
            let _ = writer.stdout("text").await;
            assert!(writer.finish().await.unwrap_err().is::<StdoutClosed>());
        }
    };
    tokio::time::timeout(Duration::from_secs(60), rounds)
        .await
        .expect("finish did not return");
}
