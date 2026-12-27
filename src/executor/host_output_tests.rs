use super::*;

const PIECE: usize = 32 * 1024;

/// A file for two hosts.
fn in_directory(limit: u64) -> (tempfile::TempDir, Arc<TempFile>) {
    let directory = tempfile::tempdir().unwrap();
    let file = Arc::new(TempFile::new(directory.path().to_path_buf(), limit, 2));
    (directory, file)
}

/// A piece of output that differs from all others.
fn piece(number: usize) -> Vec<u8> {
    let mut piece = format!("{number:>9}\n").into_bytes().repeat(PIECE / 10);
    piece.truncate(PIECE - number % 7);
    piece
}

async fn read(output: &mut HostOutput, is_error: bool) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let part = match is_error {
            false => output.next_stdout().await.unwrap(),
            true => output.next_stderr().await.unwrap(),
        };
        match part {
            Some(part) => all.extend_from_slice(&part),
            None => return all,
        }
    }
}

fn is_created(file: &TempFile) -> bool {
    file.state().file.is_some()
}

#[tokio::test]
async fn a_large_output_of_several_hosts_is_kept_in_its_order() {
    const PIECES: usize = 100;
    let (directory, file) = in_directory(100);
    let hosts = (0..4).map(|host| {
        let mut output = HostOutput::new(Some(Arc::clone(&file)));
        async move {
            for number in 0..PIECES {
                let data = Bytes::from(piece(host * PIECES + number));
                let part = match number % 3 {
                    0 => CommandOutput::StdErr(data),
                    _ => CommandOutput::StdOut(data),
                };
                output.add(part).await.unwrap();
                assert!(output.stdout.held.len() <= MAX_HELD);
                assert!(output.stderr.held.len() <= MAX_HELD);
            }
            output.finish().await.unwrap();
            output
        }
    });
    for (host, mut output) in futures::future::join_all(hosts)
        .await
        .into_iter()
        .enumerate()
    {
        for is_error in [false, true] {
            let expected: Vec<_> = (0..PIECES)
                .filter(|number| (number % 3 == 0) == is_error)
                .flat_map(|number| piece(host * PIECES + number))
                .collect();
            assert!(read(&mut output, is_error).await == expected, "{host}");
        }
    }
    assert!(is_created(&file));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn an_output_that_fits_into_the_memory_needs_no_file() {
    let (_directory, file) = in_directory(100);
    let mut output = HostOutput::new(Some(Arc::clone(&file)));
    let text = vec![b'x'; MAX_HELD];
    let part = CommandOutput::StdOut(text.clone().into());
    output.add(part.clone()).await.unwrap();
    output.finish().await.unwrap();
    assert!(!is_created(&file));
    assert!(!output.has_stderr());
    assert!(read(&mut output, false).await == text);

    // Also without a file at all, as for users of the library.
    let mut output = HostOutput::new(None);
    output.add(part.clone()).await.unwrap();
    output.add(part).await.unwrap();
    assert_eq!(output.into_buffers().0.len(), 2 * MAX_HELD);
}

/// What arrived before the error is still shown.
#[tokio::test]
async fn nothing_is_lost_when_the_output_cannot_be_stored() {
    let (directory, full) = in_directory(1);
    let missing = directory.path().join("missing");
    let missing = Arc::new(TempFile::new(missing, 100, 1));
    for (file, reasons) in [
        (
            full,
            ["may have 1 MB for all", "raise BSSH_MAX_TEMP_OUTPUT_MB"],
        ),
        (missing, ["/missing. Use", "or set TMPDIR"]),
    ] {
        let mut output = HostOutput::new(Some(file));
        let mut expected = Vec::new();
        let error = loop {
            let data = piece(expected.len());
            expected.extend_from_slice(&data);
            if let Err(error) = output.add(CommandOutput::StdOut(data.into())).await {
                break error.to_string();
            }
            assert!(expected.len() < 3 * 1024 * 1024);
        };
        for reason in reasons {
            assert!(error.contains(reason), "{error}");
        }
        assert!(error.contains("--stream or --output-dir"), "{error}");
        let _ = output.finish().await;
        assert!(read(&mut output, false).await == expected);
    }
}

/// Store at most `most` bytes, and return how many could be stored.
async fn fill(output: &mut HostOutput, most: usize) -> usize {
    let mut length = 0;
    while length < most {
        let data = Bytes::from(vec![b'x'; PIECE]);
        // Both count.
        let part = match length / PIECE % 2 {
            0 => CommandOutput::StdOut(data),
            _ => CommandOutput::StdErr(data),
        };
        if output.add(part).await.is_err() {
            break;
        }
        length += PIECE;
    }
    // The buffers are not in the file.
    length
}

/// A command that prints without end on one of them must not make the others fail.
#[tokio::test]
async fn a_host_leaves_room_for_the_others() {
    const MB: usize = 1024 * 1024;
    let directory = tempfile::tempdir().unwrap();
    let new = |hosts| Arc::new(TempFile::new(directory.path().to_path_buf(), 20, hosts));

    let file = new(3);
    let mut endless = HostOutput::new(Some(Arc::clone(&file)));
    let length = fill(&mut endless, 100 * MB).await;
    assert!((9 * MB..=11 * MB).contains(&length), "{length}");
    let mut others = [(); 2].map(|()| HostOutput::new(Some(Arc::clone(&file))));
    for other in &mut others {
        assert_eq!(fill(other, 3 * MB).await, 3 * MB);
        other.finish().await.unwrap();
    }

    let mut only_one = HostOutput::new(Some(new(1)));
    let length = fill(&mut only_one, 100 * MB).await;
    assert!((19 * MB..=21 * MB).contains(&length), "{length}");
}

/// The disk may be smaller than the limit. Without room on it, all of them would fail.
#[tokio::test]
async fn a_host_leaves_room_on_the_disk_for_the_others() {
    const MB: usize = 1024 * 1024;
    const DISK: u64 = 20 * MB as u64;
    let directory = tempfile::tempdir().unwrap();
    let new = |hosts| {
        let mut file = TempFile::new(directory.path().to_path_buf(), 1000, hosts);
        // Nobody else writes to it.
        file.free_space = |file| Some(DISK.saturating_sub(file.metadata().unwrap().len()));
        HostOutput::new(Some(Arc::new(file)))
    };
    let mut endless = new(3);
    let length = fill(&mut endless, 100 * MB).await;
    // What is being written does not count yet.
    assert!((9 * MB..=13 * MB).contains(&length), "{length}");
    let data = Bytes::from(vec![b'x'; 3 * MAX_HELD]);
    // This may already tell about the write before.
    let error = match endless.add(CommandOutput::StdOut(data)).await {
        Err(error) => error,
        Ok(()) => endless.finish().await.unwrap_err(),
    };
    let error = error.to_string();
    assert!(error.contains("half of the free space"), "{error}");
    assert!(error.contains("TMPDIR"), "{error}");
    let mut other = HostOutput::new(endless.file.clone());
    assert_eq!(fill(&mut other, 3 * MB).await, 3 * MB);
    other.finish().await.unwrap();

    // The only one may take everything.
    assert_eq!(fill(&mut new(1), 30 * MB).await, 30 * MB);
}

#[test]
fn the_free_space_of_a_disk_is_known() {
    let file = tempfile::tempfile().unwrap();
    let free = free_space(&file).unwrap();
    assert!(free > 1024 * 1024, "{free}");
}

/// The connections may have taken all others.
#[test]
fn there_is_always_a_descriptor_for_the_file() {
    const NAME: &str = "executor::host_output::tests::there_is_always_a_descriptor_for_the_file";
    const VARIABLE: &str = "BSSH_TEST_OWN_PROCESS";
    if std::env::var_os(VARIABLE).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME])
            .env(VARIABLE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
        return;
    }
    let (_directory, file) = in_directory(1);
    let limit = libc::rlimit {
        rlim_cur: 64,
        rlim_max: 64,
    };
    // SAFETY: the call only reads the structure.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
    let mut others = Vec::new();
    while let Ok(other) = File::open("/dev/null") {
        others.push(other);
    }
    assert_eq!(file.append(b"text", 4).unwrap(), 0);
}

/// The user or a time limit may end it at any time.
#[tokio::test]
async fn nothing_is_lost_when_storing_is_given_up() {
    let (_directory, file) = in_directory(100);
    let mut output = HostOutput::new(Some(file));
    let mut expected = Vec::new();
    for number in 0..100 {
        let data = piece(number);
        expected.extend_from_slice(&data);
        // Polls it only once.
        let add = output.add(CommandOutput::StdOut(data.into()));
        let _ = futures::FutureExt::now_or_never(add);
    }
    output.finish().await.unwrap();
    assert!(read(&mut output, false).await == expected);
}

#[cfg(unix)]
#[test]
fn nobody_else_can_open_the_file() {
    use std::os::unix::fs::MetadataExt as _;
    let directory = tempfile::tempdir().unwrap();
    let file = create_without_name(directory.path()).unwrap();
    let metadata = file.metadata().unwrap();
    assert_eq!((metadata.mode() & 0o777, metadata.nlink()), (0o600, 0));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}
