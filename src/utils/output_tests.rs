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
        ("a_2.stdout", '2'),
        ("a_2_2.stdout", '3'),
    ];
    assert_eq!(
        content,
        expected.map(|(name, last)| (name.to_string(), last))
    );
}

#[tokio::test]
async fn a_file_that_cannot_be_written_does_not_keep_the_others_back() {
    let directory = tempfile::tempdir().unwrap();
    let results = [
        // Longer than a file name may be.
        result(&"a".repeat(300), 22, Ok((0, "out", ""))),
        result("b", 22, Ok((0, "out", ""))),
    ];
    let saved = save_outputs(&results, &[], directory.path(), "run").await;
    assert_eq!(saved.errors.len(), 1);
    let names: Vec<_> = files(directory.path())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(names, ["b.stdout", "summary.txt"]);
    let result = save_outputs_to_files(&results, directory.path(), "run").await;
    assert!(result.unwrap_err().to_string().contains("Failed to write"));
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
