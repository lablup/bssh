use std::os::fd::AsRawFd as _;

use super::*;

const NAMES: [&str; 4] = ["a", "b", "c", "d"];

async fn create(files: &mut OpenFiles, directory: &Path) -> Vec<GrowingFile> {
    let mut created = Vec::new();
    for name in NAMES {
        let content = Bytes::from(format!("{name}0\n"));
        let file = files.create(directory.join(name), content).await;
        created.push(file.unwrap());
    }
    created
}

/// Whether this is the process of its own that the test `name` needs. If not, this
/// runs it in one.
fn is_own_process(name: &str) -> bool {
    const VARIABLE: &str = "BSSH_TEST_OWN_PROCESS";
    if std::env::var_os(VARIABLE).is_some() {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &format!("utils::open_files::tests::{name}")])
        .env(VARIABLE, "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("1 passed"), "{text}");
    false
}

fn run(test: impl Future) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(test);
}

#[tokio::test]
async fn files_have_everything_however_many_are_open() {
    for most in [0, 1, 3, 100] {
        let directory = tempfile::tempdir().unwrap();
        let mut files = OpenFiles::new(most);
        let mut created = create(&mut files, directory.path()).await;
        for round in 1..4 {
            for (name, file) in NAMES.iter().zip(&mut created) {
                let line = format!("{name}{round}\n");
                files.append(file, line.into_bytes()).await.unwrap();
                assert!(files.open.len() <= most.max(1), "{most}");
            }
        }
        for (name, file) in NAMES.iter().zip(&created) {
            let start = |file: &File| file.write_all_at(b"X", 0);
            files.change(file, start).await.unwrap();
            files.close(file).await.unwrap();
            let content = std::fs::read_to_string(&file.path).unwrap();
            assert_eq!(content, format!("X0\n{name}1\n{name}2\n{name}3\n"));
        }
        assert!(files.open.is_empty());
    }
}

#[tokio::test]
async fn nothing_is_written_to_another_file_in_the_same_place() {
    let directory = tempfile::tempdir().unwrap();
    let other = directory.path().join("other");
    std::fs::write(&other, "text").unwrap();
    let mut files = OpenFiles::new(1);
    let mut created = create(&mut files, directory.path()).await;
    // The last one is still open.
    let replaced = &mut created[..3];
    for file in &*replaced {
        std::fs::remove_file(&file.path).unwrap();
    }
    std::os::unix::fs::symlink(&other, &replaced[0].path).unwrap();
    std::fs::hard_link(&other, &replaced[1].path).unwrap();
    nix::unistd::mkfifo(&replaced[2].path, nix::sys::stat::Mode::S_IRWXU).unwrap();
    for file in replaced {
        let appended = files.append(file, b"more".to_vec());
        let appended = tokio::time::timeout(Duration::from_secs(30), appended).await;
        assert!(appended.unwrap().is_err(), "{:?}", file.path);
    }
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "text");
}

/// Sockets may take all that the limit of the process allows.
#[test]
fn files_give_their_descriptors_to_others() {
    if !is_own_process("files_give_their_descriptors_to_others") {
        return;
    }
    run(async {
        let directory = tempfile::tempdir().unwrap();
        let mut files = OpenFiles::new(1000);
        let mut created = create(&mut files, directory.path()).await;
        let limit = libc::rlimit {
            rlim_cur: 64,
            rlim_max: 64,
        };
        // SAFETY: the call only reads the structure.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        // The reader of the names needs one as well.
        let mut others = Vec::new();
        while let Ok(other) = File::open("/dev/null") {
            others.push(other);
        }
        let more = directory.path().join("more");
        files.create(more, Bytes::new()).await.unwrap();
        for file in &mut created {
            files.append(file, b"more".to_vec()).await.unwrap();
        }
        others.clear();
        for (name, file) in NAMES.iter().zip(&created) {
            files.close(file).await.unwrap();
            let content = std::fs::read_to_string(&file.path).unwrap();
            assert_eq!(content, format!("{name}0\nmore"));
        }
    });
}

/// As with a network file system, which tells only at the end that a write has
/// failed.
#[test]
fn a_close_that_fails_is_reported() {
    // Another test could get the number of the descriptor.
    if !is_own_process("a_close_that_fails_is_reported") {
        return;
    }
    run(async {
        let directory = tempfile::tempdir().unwrap();
        for is_closed_for_others in [false, true] {
            let mut files = OpenFiles::new(1);
            let path = directory.path().join(format!("{is_closed_for_others}"));
            let file = files.create(path, Bytes::new()).await.unwrap();
            let open = files.open.peek(&file.number).unwrap().as_raw_fd();
            nix::unistd::close(open).unwrap();
            if is_closed_for_others {
                let path = directory.path().join("other");
                files.create(path, Bytes::new()).await.unwrap();
            }
            assert!(files.close(&file).await.is_err());
        }
    });
}
