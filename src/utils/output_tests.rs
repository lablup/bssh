use super::*;
use crate::node::Node;

fn result(host: &str, port: u16, result: Result<(u32, &str, &str)>) -> ExecutionResult {
    ExecutionResult {
        node: Node::new(host.to_string(), port, "user".to_string()),
        result: result.map(|(exit_status, stdout, stderr)| CommandResult {
            host: host.to_string(),
            output: stdout.into(),
            stderr: stderr.into(),
            exit_status,
        }),
        is_main_rank: false,
    }
}

/// The files without the time in their names, and their content.
fn files(directory: &Path) -> Vec<(String, String)> {
    let mut files: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let (stem, kind) = name.rsplit_once('.').unwrap();
            let name = format!("{}.{kind}", &stem[..stem.len() - "_20260101_000000".len()]);
            (name, std::fs::read_to_string(&path).unwrap_or_default())
        })
        .collect();
    files.sort();
    files
}

#[tokio::test]
async fn every_command_that_ended_gets_the_same_files() {
    let directory = tempfile::tempdir().unwrap();
    let results = [
        result("a", 22, Ok((42, "out\n", "err\n"))),
        result("b", 22, Ok((42, "", ""))),
        result("c", 22, Err(anyhow::anyhow!("unreachable"))),
        result("d", 22, Ok((0, "out\n", ""))),
    ];
    let saved = save_outputs(&results, &[], directory.path(), "run").await;
    assert!(saved.errors.is_empty());
    let files = files(directory.path());
    let names: Vec<_> = files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "a.stderr",
            "a.stdout",
            "b.empty",
            "c.error",
            "d.stdout",
            "summary.txt"
        ]
    );
    for (name, content) in &files[..3] {
        assert!(content.contains("# Exit Status: 42\n"), "{name}: {content}");
    }
    assert!(
        files[1]
            .1
            .starts_with("# Command: run\n# Host: a\n# User: user\n")
    );
    assert!(files[1].1.ends_with("\n\nout\n"));
    assert!(files[3].1.ends_with("\n\nError: unreachable\n"));
    let summary = &files[5].1;
    assert_eq!(summary.matches("Exit Status: 42 ✗").count(), 2, "{summary}");
    assert!(summary.contains("Summary: 1 successful, 3 failed"));
}

/// They used to replace each other.
#[tokio::test]
async fn hosts_with_the_same_name_have_their_own_files() {
    let directory = tempfile::tempdir().unwrap();
    let results = [
        result("a", 1, Ok((0, "1", ""))),
        result("a", 2, Ok((0, "2", ""))),
        result("a", 2, Ok((0, "3", ""))),
        result("a_1", 22, Ok((0, "4", ""))),
    ];
    save_outputs(&results, &[], directory.path(), "run").await;
    let content: Vec<_> = files(directory.path())
        .into_iter()
        .filter(|(name, _)| name != "summary.txt")
        .map(|(name, content)| (name, content.chars().last().unwrap()))
        .collect();
    let expected = [
        ("a_1.stdout", '4'),
        ("a_1_2.stdout", '1'),
        ("user@a_2.stdout", '2'),
        ("user@a_2_2.stdout", '3'),
    ];
    assert_eq!(
        content,
        expected.map(|(name, last)| (name.to_string(), last))
    );
}

fn node(host: &str, port: u16, user: &str) -> Node {
    Node::new(host.to_string(), port, user.to_string())
}

/// The names that `hosts` get.
fn names(hosts: &[&str]) -> Vec<String> {
    let nodes: Vec<_> = hosts.iter().map(|host| node(host, 22, "user")).collect();
    local_names(&nodes, &[""]).concat()
}

#[test]
fn a_name_has_the_port_and_the_user_only_if_they_are_needed() {
    let nodes = [
        node("a", 22, "u"),
        node("b", 1, "u"),
        node("b", 2, "u"),
        node("b", 2, "v"),
        node("::1", 22, "u"),
    ];
    let expected = ["a_f", "b_1_f", "u@b_2_f", "v@b_2_f", "__1_f"];
    assert_eq!(local_names(&nodes, &["f"]).concat(), expected);
}

#[test]
fn a_number_stands_before_the_file() {
    let nodes = [node("a", 1, "u"), node("a", 1, "u"), node("A", 1, "U")];
    let expected = [
        ["u@a_1_f", "u@a_1_g"],
        ["u@a_1_2_f", "u@a_1_2_g"],
        ["U@A_1_3_f", "U@A_1_3_g"],
    ];
    assert_eq!(local_names(&nodes, &["f", "g"]), expected);
    let expected = ["u@a:1", "u@a:1_2", "U@A:1_3"];
    assert_eq!(local_directories(&nodes), expected);

    // The same name from different parts
    let nodes = [node("a", 22, "u"), node("a_b", 22, "u")];
    let expected = [["a_b_c", "a_C"], ["a_b_b_c", "a_b_2_C"]];
    assert_eq!(local_names(&nodes, &["b_c", "C"]), expected);
}

#[test]
fn file_names_are_valid_and_differ_also_without_case() {
    assert_eq!(names(&["Host", "host"]), ["user@Host_22", "user@host_22_2"]);
    assert_eq!(names(&["::1", "a/../b", ".."]), ["__1", "a_.._b", ".."]);
    assert_eq!(names(&["a\n\u{1b}\0b"]), ["a___b"]);
    assert_eq!(names(&["a\nb", "a_b"]), ["user@a_b_22", "user@a_b_22_2"]);

    // Cut to the same start, and not through a character.
    let long = "\u{d55c}".repeat(100);
    let cut = &long[..198];
    let shorter = &long[..195];
    let first = format!("{long}1");
    let second = format!("{long}2");
    assert_eq!(names(&[&first]), [cut]);
    assert_eq!(
        names(&[&first, &second]),
        [format!("user@{shorter}_22"), format!("user@{shorter}_22_2")]
    );
}

/// Put links to `other` under the first `numbers` names that a run which ends
/// within the next seconds could give to the output of `host`.
fn plant_links(directory: &Path, host: &str, numbers: usize, other: &Path) {
    let now = jiff::ZonedDateTime::now();
    for second in 0..5 {
        let time = (&now + jiff::SignedDuration::from_secs(second))
            .strftime("%Y%m%d_%H%M%S")
            .to_string();
        for number in 1..=numbers {
            let name = match number {
                1 => format!("{host}_{time}.stdout"),
                _ => format!("{host}_{time}_{number}.stdout"),
            };
            std::os::unix::fs::symlink(other, directory.join(name)).unwrap();
        }
    }
}

#[tokio::test]
async fn files_and_links_that_exist_are_left_alone() {
    let directory = tempfile::tempdir().unwrap();
    let other = directory.path().join("other");
    std::fs::write(&other, "text").unwrap();
    let output = directory.path().join("output");
    std::fs::create_dir(&output).unwrap();
    plant_links(&output, "a", 2, &other);
    plant_links(&output, "b", MAX_NUMBER, &other);
    let results = [
        result("a", 22, Ok((0, "out", ""))),
        result("b", 22, Ok((0, "out", ""))),
        // Too long for a file system without being cut.
        result(&"c".repeat(300), 22, Ok((0, "out", ""))),
    ];
    let saved = save_outputs(&results, &[], &output, "run").await;
    let lines: Vec<_> = saved.report.lines().collect();
    let line = |text: &str| lines.iter().find(|line| line.contains(text));
    assert!(line("stdout for user@a").unwrap().ends_with("_3.stdout\""));
    // A file without a free name does not keep the others back.
    assert_eq!(saved.errors.len(), 1);
    assert!(line("stdout for user@b").is_none());
    assert!(line("stdout for user@c").is_some());
    assert!(line("Saved execution summary").is_some());
    let result = save_outputs_to_files(&results, &output, "run").await;
    assert!(result.unwrap_err().to_string().contains("Failed to write"));
    assert_eq!(std::fs::read_to_string(other).unwrap(), "text");
}

/// Also several that end within the same second.
#[tokio::test]
async fn every_run_has_its_own_files() {
    const RUNS: usize = 20;
    let directory = tempfile::tempdir().unwrap();
    let runs: Vec<_> = (0..RUNS)
        .map(|run| [result("a", 22, Ok((run as u32, "out", "err")))])
        .collect();
    let saves = runs
        .iter()
        .map(|results| save_outputs(results, &[], directory.path(), "run"));
    for saved in futures::future::join_all(saves).await {
        assert!(saved.errors.is_empty(), "{:?}", saved.errors);
    }

    let mut suffixes = std::collections::HashMap::<_, Vec<_>>::new();
    for entry in std::fs::read_dir(directory.path()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap();
        let (_, suffix) = name.split_once('_').unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        let (_, status) = content.split_once("Exit Status: ").unwrap();
        let status = status.split_whitespace().next().unwrap().to_string();
        suffixes.entry(suffix.to_string()).or_default().push(status);
    }
    assert_eq!(suffixes.len(), RUNS);
    for (suffix, statuses) in suffixes {
        assert_eq!(statuses.len(), 3, "{suffix}");
        assert!(statuses.iter().all(|status| *status == statuses[0]));
    }
}

/// The reason of a failure may contain text of the server.
#[tokio::test]
async fn a_server_can_forge_no_result_and_control_no_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let cause = anyhow::anyhow!("\u{1b}[2Jno\n  user@b:22 - Exit Status: 0 ✓");
    let results = [result("a", 22, Err(cause.context("connection failed")))];
    save_outputs(&results, &[], directory.path(), "run").await;
    let files = files(directory.path());
    let reason = "connection failed: \\u{1b}[2Jno\n";
    assert!(files[0].1.contains(reason), "{}", files[0].1);
    assert!(files[1].1.contains(reason), "{}", files[1].1);
    assert!(!files[1].1.contains("\n  user@b"), "{}", files[1].1);
}

/// It may be the only trace of why the command took too long.
#[tokio::test]
async fn what_a_host_printed_before_it_failed_is_kept() {
    let directory = tempfile::tempdir().unwrap();
    let results = [
        result("a", 22, Ok((0, "out", ""))),
        result("b", 22, Err(anyhow::anyhow!("timed out"))),
    ];
    let partial = [
        PartialOutput::default(),
        PartialOutput {
            stdout: b"some\n".to_vec(),
            stderr: Vec::new(),
        },
    ];
    let saved = save_outputs(&results, &partial, directory.path(), "run").await;
    assert!(saved.errors.is_empty());
    let files = files(directory.path());
    let names: Vec<_> = files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["a.stdout", "b.error", "b.stdout", "summary.txt"]);
    assert!(files[2].1.ends_with("\n\nsome\n"));
    assert!(!files[2].1.contains("Exit Status"));
}
