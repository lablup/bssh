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

//! Tests for [`super`]. The behavior of a connection is tested in
//! `tests/known_hosts_matching_test.rs`.

use super::*;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::certificate::{Builder, CertType};
use tempfile::TempDir;

const HOST: &str = "node.example";

fn new_key() -> PublicKey {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    key.public_key().clone()
}

fn text(key: &PublicKey) -> String {
    PublicKey::new(key.key_data().clone(), "")
        .to_openssh()
        .unwrap()
        .trim_end()
        .to_string()
}

struct Folder(TempDir);

impl Folder {
    fn new() -> Self {
        Self(TempDir::new().unwrap())
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) -> String {
        let path = self.0.path().join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    }
}

/// Make a file older, so that its time tells whether it changed.
fn make_old(path: &str) {
    let file = File::options().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(3600))
        .unwrap();
}

/// Add a line to a file that no other program changes.
fn add(path: &str, line: &str) {
    let since = stamp(Path::new(path)).unwrap();
    assert!(append_lines(path, line.as_bytes(), since.as_ref()).unwrap());
}

fn reads(path: &str) -> usize {
    slot(Path::new(path)).read().unwrap().reads
}

/// A host certificate for `key`, as in a file with public keys.
fn certificate(key: &PublicKey) -> String {
    let authority = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let mut builder = Builder::new_with_random_nonce(&mut rand::rng(), key, 0, u64::MAX).unwrap();
    builder.cert_type(CertType::Host).unwrap();
    builder.valid_principal(HOST).unwrap();
    builder.sign(&authority).unwrap().to_openssh().unwrap()
}

/// The result for `key` as a word and the number of the line.
fn result(output: &[u8], host: &HostName, files: &[String], key: &PublicKey) -> (String, usize) {
    let lookup = look_up(host, files, Some(output), Purpose::Key, Unreadable::IsError).unwrap();
    let (word, line) = match lookup.check(key) {
        KeyResult::Revoked(line) => ("revoked", line.line),
        KeyResult::Found {
            line,
            without_port: false,
        } => ("found", line.line),
        KeyResult::Found { line, .. } => ("found without port", line.line),
        KeyResult::Changed(line) => ("changed", line.line),
        KeyResult::Unusable(line) => ("unusable", line.line),
        KeyResult::New => ("new", 0),
    };
    (word.to_string(), line)
}

#[test]
fn lines_are_recognized_in_all_their_forms() {
    let (key, other) = (new_key(), new_key());
    let blob = text(&key).split(' ').nth(1).unwrap().to_string();
    let hash = |name: &str| hash_host_name(name).unwrap();
    let certificates = [certificate(&key), certificate(&other)];
    let folder = Folder::new();
    // KEY is the offered key, and OTHER another one. CERTIFICATE is for KEY, and
    // FOREIGN for OTHER.
    let port_22: &[(String, &str, usize)] = &[
        ("node.example KEY".into(), "found", 1),
        ("node.example KEY comment with words".into(), "found", 1),
        ("node.example OTHER".into(), "changed", 1),
        ("NODE.Example OTHER".into(), "changed", 1),
        ("node.example\tOTHER".into(), "changed", 1),
        (" \t node.example \t OTHER".into(), "changed", 1),
        ("node.example OTHER\r".into(), "changed", 1),
        ("node.example KEY\r comment\r".into(), "found", 1),
        ("a,b,node.example,c OTHER".into(), "changed", 1),
        ("*.example OTHER".into(), "changed", 1),
        ("node.exampl? OTHER".into(), "changed", 1),
        ("x,N?DE.* OTHER".into(), "changed", 1),
        ("* OTHER".into(), "changed", 1),
        ("*.example,!node.example OTHER".into(), "new", 0),
        ("!node.example,*.example OTHER".into(), "new", 0),
        ("*.example,!other.example OTHER".into(), "changed", 1),
        ("!other.example OTHER".into(), "new", 0),
        (format!("{} OTHER", hash(HOST)), "changed", 1),
        (format!("{} OTHER", hash("other.example")), "new", 0),
        (format!("{},b OTHER", hash(HOST)), "changed", 1),
        ("#node.example OTHER".into(), "new", 0),
        ("  # node.example OTHER".into(), "new", 0),
        ("node.example".into(), "new", 0),
        ("node.example # OTHER".into(), "new", 0),
        ("[node.example]:2222 OTHER".into(), "new", 0),
        ("[node.example]:22 OTHER".into(), "new", 0),
        ("node.example OTHER\nnode.example KEY".into(), "found", 2),
        ("node.example KEY\n*.example OTHER".into(), "found", 1),
        (
            "# a\n\nnode.example OTHER\n*.example OTHER\nx OTHER".into(),
            "changed",
            4,
        ),
        // Markers.
        ("@revoked node.example KEY".into(), "revoked", 1),
        ("\t@revoked\tnode.example\tKEY".into(), "revoked", 1),
        ("@revoked\tnode.example KEY".into(), "revoked", 1),
        ("@revoked * KEY\nnode.example KEY".into(), "revoked", 1),
        ("@revoked *,!node.example KEY".into(), "revoked", 1),
        ("@revoked node.example OTHER".into(), "new", 0),
        ("@revoked x.example KEY".into(), "new", 0),
        ("@cert-authority * KEY".into(), "new", 0),
        ("@cert-authority * OTHER".into(), "new", 0),
        ("@unknown node.example OTHER".into(), "new", 0),
        ("@revoked @revoked node.example KEY".into(), "new", 0),
        ("@revoked node.example KEY\r comment".into(), "revoked", 1),
        // A certificate counts for its key, but only in this place.
        ("@revoked node.example CERTIFICATE".into(), "revoked", 1),
        ("@revoked * FOREIGN".into(), "new", 0),
        ("node.example CERTIFICATE".into(), "unusable", 1),
        // Keys that cannot be read.
        ("node.example ssh-ed25519".into(), "unusable", 1),
        ("node.example ssh-ed25519 AAAA".into(), "unusable", 1),
        ("node.example ssh-ed25519 ?".into(), "unusable", 1),
        (format!("node.example ssh-rsa {blob}"), "unusable", 1),
        (format!("node.example ssh-new {blob}"), "unusable", 1),
        ("node.example x x\nnode.example KEY".into(), "found", 2),
        ("node.example OTHER\nnode.example x x".into(), "changed", 1),
        ("x.example x x".into(), "new", 0),
    ];
    let port_2222: &[(String, &str, usize)] = &[
        ("[node.example]:2222 KEY".into(), "found", 1),
        ("[NODE.example]:2222 OTHER".into(), "changed", 1),
        ("[*.example]:2222 OTHER".into(), "changed", 1),
        ("[node.example]:* OTHER".into(), "changed", 1),
        ("[node.example]:2223 OTHER".into(), "new", 0),
        (
            format!("{} OTHER", hash("[node.example]:2222")),
            "changed",
            1,
        ),
        ("@revoked [node.example]:2222 KEY".into(), "revoked", 1),
        ("@revoked node.example KEY".into(), "revoked", 1),
        ("* OTHER".into(), "changed", 1),
        // A line without the port counts only if it has the key.
        ("node.example KEY".into(), "found without port", 1),
        ("node.example OTHER".into(), "new", 0),
        ("node.example ssh-ed25519 AAAA".into(), "new", 0),
        (
            "node.example KEY\n[node.example]:2222 OTHER".into(),
            "changed",
            2,
        ),
    ];
    for (port, lines) in [(22, port_22), (2222, port_2222)] {
        for (index, (line, word, number)) in lines.iter().enumerate() {
            // The long names come last, because the text of a certificate can have
            // the short ones in it by chance.
            let content = line
                .replace("KEY", &text(&key))
                .replace("OTHER", &text(&other))
                .replace("CERTIFICATE", &certificates[0])
                .replace("FOREIGN", &certificates[1]);
            let host = HostName::new("Node.Example", Some(port));
            let expected = (word.to_string(), *number);
            for end in ["", "\n", "\n\n", "\n\u{0}\n"] {
                let path = folder.write(&format!("{port}-{index}"), format!("{content}{end}"));
                let actual = result(b"", &host, &[path], &key);
                assert_eq!(actual, expected, "port {port}, {line:?}, {end:?}");
            }
            // The output of the command is read the same way, but it needs the
            // port.
            let expected = match *word {
                "found without port" => ("new".to_string(), 0),
                _ => expected,
            };
            let actual = result(content.as_bytes(), &host, &[], &key);
            assert_eq!(actual, expected, "command, port {port}, {line:?}");
        }
    }
}

/// bssh asks first for a type of a key for the name without the port, but a server
/// chooses among its keys. Whatever type it sends, only the stored key itself is
/// known, and every other key is new.
#[test]
fn the_type_of_a_key_does_not_change_the_result_without_a_port() {
    let ecdsa = Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP256,
    };
    let ecdsa = || {
        let key = PrivateKey::random(&mut rand::rng(), ecdsa.clone()).unwrap();
        key.public_key().clone()
    };
    let stored = [new_key(), ecdsa()];
    let lines = stored
        .each_ref()
        .map(|key| format!("{HOST} {}\n", text(key)));
    let host = HostName::new(HOST, Some(2222));
    let folder = Folder::new();
    for content in [lines[0].clone(), lines[1].clone(), lines.concat()] {
        let files = [folder.write("known_hosts", &content)];
        for key in [new_key(), ecdsa()] {
            assert_eq!(result(b"", &host, &files, &key).0, "new", "{content}");
        }
        for key in &stored {
            let is_stored = content.contains(&text(key));
            let expected = if is_stored {
                "found without port"
            } else {
                "new"
            };
            assert_eq!(result(b"", &host, &files, key).0, expected, "{content}");
        }
    }
}

#[test]
fn an_alias_has_no_port() {
    let key = new_key();
    let output = format!("alias {}\n", text(&key));
    for port in [None, Some(22)] {
        let host = HostName::new("ALIAS", port);
        assert_eq!(host.as_str(), "alias");
        assert_eq!(result(output.as_bytes(), &host, &[], &key).0, "found");
    }
}

#[test]
fn bytes_that_are_no_text_only_matter_for_their_own_line() {
    let key = new_key();
    let folder = Folder::new();
    let mut content = b"other\xff\xfe ssh-ed25519 \xff\n# \xc3\x28\n".to_vec();
    content.extend_from_slice(format!("node.example {} \u{e9}", text(&key)).as_bytes());
    content.extend_from_slice(b"\xff\n");
    let path = folder.write("known_hosts", content);
    let host = HostName::new(HOST, None);
    let actual = result(b"", &host, &[path], &key);
    assert_eq!(actual, ("found".to_string(), 3));
}

#[test]
fn all_files_and_the_command_count() {
    let (key, other) = (new_key(), new_key());
    let folder = Folder::new();
    let good = folder.write("good", format!("node.example {}\n", text(&key)));
    let bad = folder.write("bad", format!("*.example {}\n", text(&other)));
    let revoking = folder.write("revoking", format!("@revoked * {}\n", text(&key)));
    let missing = folder.0.path().join("missing").display().to_string();
    let host = HostName::new(HOST, None);
    let check = |output: &str, files: &[&String]| {
        let files: Vec<_> = files.iter().map(ToString::to_string).collect();
        result(output.as_bytes(), &host, &files, &key).0
    };
    let output = format!("node.example {}\n", text(&key));
    assert_eq!(check("", &[&missing]), "new");
    assert_eq!(check("", &[&missing, &good]), "found");
    assert_eq!(check("", &[&bad, &good]), "found");
    assert_eq!(check("", &[&good, &bad]), "found");
    assert_eq!(check("", &[&good, &bad, &revoking]), "revoked");
    assert_eq!(check(&output, &[&bad]), "found");
    assert_eq!(check(&output, &[&revoking]), "revoked");

    let files = [missing, bad, good.clone()];
    let lookup = look_up(
        &host,
        &files,
        Some(output.as_bytes()),
        Purpose::Key,
        Unreadable::IsError,
    )
    .unwrap();
    match lookup.check(&key) {
        KeyResult::Found { line, .. } => {
            assert_eq!((line.file, &*line.path), (Some(2), good.as_str()));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_shared_line_is_known_as_such() {
    let (key, other) = (text(&new_key()), new_key());
    let hashed = hash_host_name(HOST).unwrap();
    for (names, is_shared) in [
        ("node.example", false),
        (hashed.as_str(), false),
        ("node.example,192.0.2.1", true),
        ("*.example", true),
        ("*.example,!x.example", true),
    ] {
        let output = format!("{names} {key}\n");
        let host = HostName::new(HOST, None);
        let lookup = look_up(
            &host,
            &[],
            Some(output.as_bytes()),
            Purpose::Key,
            Unreadable::IsError,
        )
        .unwrap();
        match lookup.check(&other) {
            KeyResult::Changed(line) => assert_eq!(line.is_shared, is_shared, "{names}"),
            other => panic!("{names}: {other:?}"),
        }
    }
}

#[test]
fn a_type_counts_by_its_first_key_unless_that_is_revoked() {
    let ecdsa = Algorithm::Ecdsa {
        curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
    };
    let other = PrivateKey::random(&mut rand::rng(), ecdsa.clone()).unwrap();
    let (first, second) = (text(&new_key()), text(&new_key()));
    let other = text(other.public_key());
    for (lines, types) in [
        ("h FIRST\nh OTHER", vec![Algorithm::Ed25519, ecdsa.clone()]),
        ("h OTHER\nh FIRST\n@revoked h FIRST", vec![ecdsa.clone()]),
        ("h FIRST\nh SECOND\n@revoked * FIRST", vec![]),
        (
            "h FIRST\nh SECOND\n@revoked * SECOND",
            vec![Algorithm::Ed25519],
        ),
        ("h FIRST\n@revoked x FIRST", vec![Algorithm::Ed25519]),
        ("h x x\n@cert-authority h FIRST", vec![]),
    ] {
        let output = lines
            .replace("FIRST", &first)
            .replace("SECOND", &second)
            .replace("OTHER", &other);
        let host = HostName::new("h", None);
        let lookup = look_up(
            &host,
            &[],
            Some(output.as_bytes()),
            Purpose::Key,
            Unreadable::IsError,
        )
        .unwrap();
        assert_eq!(lookup.key_types(), types, "{lines}");
    }
}

// ------------------------------------------------------------ with OpenSSH

/// Compare the lines that match a name with those that `ssh-keygen -F` finds.
/// It uses the same function as `ssh`, but does not look at the keys.
#[cfg(unix)]
#[test]
fn the_same_lines_match_as_in_openssh() {
    let names = [
        "node.example",
        "a.example",
        "b.a.example",
        "node.example.org",
        "192.0.2.1",
        "2001:db8::1",
        "[node.example]:2222",
        "[a.example]:2222",
        "[192.0.2.1]:2222",
        "[2001:db8::1]:2222",
        "n",
    ];
    let mut fields: Vec<String> = [
        "node.example,a.example",
        "Node.EXAMPLE",
        "*",
        "?",
        "*.example",
        "?.example",
        "*.*.example",
        "n*",
        "n*e",
        "**",
        "node.example*",
        "*e*x*",
        "*.example,!a.example",
        "!a.example,*.example",
        "!*.a.example,*.example",
        "!A.example,*",
        "!node.example",
        "!node.example,node.example",
        "192.0.2.*",
        "192.0.2.?",
        "192.0.2.0/24",
        "2001:db8::*",
        "2001:DB8::1",
        "[*]:2222",
        "[*.example]:2222",
        "[node.example]:*",
        "[node.example]:22",
        "[node.example]:22,node.example",
        "[node.example]",
        ",node.example",
        "node.example,",
        "a.example,,node.example",
        "@node.example",
        "#node.example",
        "x#node.example",
        "|1|",
        "|1|AAAA|AAAA",
        "|2|AAAA|AAAA",
        "\"node.example\"",
        "\\node.example",
    ]
    .map(String::from)
    .to_vec();
    fields.extend(names.map(String::from));
    fields.extend(names.map(|name| hash_host_name(name).unwrap()));

    let key = text(&new_key());
    let mut lines = Vec::new();
    for field in &fields {
        for (before, marker, between) in [
            ("", "", " "),
            ("", "", "\t"),
            (" \t ", "", " \t "),
            ("", "@cert-authority ", " "),
            ("\t", "@revoked  ", "\t"),
            ("", "@Revoked ", " "),
        ] {
            for end in ["", " comment", "\r"] {
                lines.push(format!("{before}{marker}{field}{between}{key}{end}"));
            }
        }
        lines.push(format!("#{field} {key}"));
        lines.push(String::new());
    }
    assert!(lines.len() > 1000);
    let content = lines.join("\n");
    let folder = Folder::new();
    let path = folder.write("known_hosts", &content);
    let file = KnownHostsFile::parse(content.into_bytes());

    for name in names {
        let output = std::process::Command::new("ssh-keygen")
            .args(["-F", name, "-f", &path])
            .output();
        let output = match output {
            Ok(output) => String::from_utf8(output.stdout).unwrap(),
            Err(error) => {
                eprintln!("skipped, because ssh-keygen cannot be started: {error}");
                return;
            }
        };
        let openssh: HashSet<usize> = output
            .lines()
            .filter_map(|line| line.strip_prefix("# Host ")?.split_once("found: line "))
            .map(|(_, rest)| rest.split(' ').next().unwrap().parse().unwrap())
            .collect();
        let bssh: HashSet<usize> = [false, true]
            .into_iter()
            .flat_map(|revoked| file.matching(name, revoked))
            .map(|line| line.number)
            .collect();
        assert!(!openssh.is_empty(), "{name}: {output}");
        for (index, line) in lines.iter().enumerate() {
            let number = index + 1;
            // This is stricter here.
            if line.contains("@revoked") && line.contains('!') {
                assert!(bssh.contains(&number) || !openssh.contains(&number));
                continue;
            }
            let (bssh, openssh) = (bssh.contains(&number), openssh.contains(&number));
            assert_eq!(bssh, openssh, "{name} in {line:?}");
        }
    }
}

// --------------------------------------------------------------- the copy

/// `count` lines for `host-0`, `host-1` and so on.
fn many_lines(count: usize, key: &PublicKey) -> String {
    let key = text(key);
    (0..count)
        .map(|index| format!("host-{index} {key}\n"))
        .collect()
}

#[test]
fn many_lookups_read_a_file_once() {
    let key = new_key();
    let folder = Folder::new();
    let path = folder.write("known_hosts", many_lines(10_000, &key));
    make_old(&path);
    let files = [path.clone()];
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (files, key) = (&files, &key);
            scope.spawn(move || {
                for index in (thread..1000).step_by(4) {
                    let host = HostName::new(&format!("host-{index}"), None);
                    let (word, line) = result(b"", &host, files, key);
                    assert_eq!((word.as_str(), line), ("found", index + 1));
                }
            });
        }
    });
    assert_eq!(reads(&path), 1);
}

#[test]
fn a_change_by_another_process_is_seen() {
    let (key, other) = (new_key(), new_key());
    let folder = Folder::new();
    let line = |key: &PublicKey| format!("node.example {}\n", text(key));
    let path = folder.write("known_hosts", line(&key));
    let files = [path.clone()];
    let host = HostName::new(HOST, None);
    let check = |expected: &str| assert_eq!(result(b"", &host, &files, &key).0, expected);
    check("found");
    // The same length, and possibly the same time.
    folder.write("known_hosts", line(&other));
    check("changed");
    make_old(&path);
    check("changed");
    let new = folder.write("new", line(&key));
    make_old(&new);
    std::fs::rename(new, &path).unwrap();
    check("found");
    std::fs::remove_file(&path).unwrap();
    check("new");
    folder.write("known_hosts", line(&other));
    check("changed");
}

#[test]
fn a_time_in_whole_seconds_is_uncertain_for_longer() {
    let folder = Folder::new();
    let path = folder.write("known_hosts", "a b c\n");
    let mut stamp = Stamp::new(&std::fs::metadata(&path).unwrap());
    let whole = |age: u64| {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        SystemTime::UNIX_EPOCH + Duration::from_secs(now.unwrap().as_secs() - age)
    };
    for (modified, is_recent) in [
        (whole(1), true),
        (whole(3600), false),
        (whole(1) + Duration::from_nanos(1), false),
        (SystemTime::now(), true),
    ] {
        stamp.modified = Some(modified);
        assert_eq!(stamp.is_recent(), is_recent, "{modified:?}");
    }
}

#[test]
fn many_new_hosts_do_not_read_the_file_again() {
    let key = new_key();
    let folder = Folder::new();
    let path = folder.write("known_hosts", many_lines(10_000, &key).trim_end());
    make_old(&path);
    let files = [path.clone()];
    for index in 0..1000 {
        let name = format!("new-{index}");
        let host = HostName::new(&name, None);
        assert_eq!(result(b"", &host, &files, &key).0, "new");
        let line = format!("{name} {}\n", text(&key));
        add(&path, &line);
        let expected = ("found".to_string(), 10_001 + index);
        assert_eq!(result(b"", &host, &files, &key), expected);
    }
    assert_eq!(reads(&path), 1);
    let content = std::fs::read(&path).unwrap();
    assert_eq!(
        content.iter().filter(|byte| **byte == b'\n').count(),
        11_000
    );
}

#[cfg(unix)]
#[test]
fn lines_are_added_behind_a_symbolic_link() {
    use std::os::unix::fs::PermissionsExt as _;

    let key = new_key();
    let folder = Folder::new();
    let target = folder.write("target", "# comment \u{e9}");
    let mode = std::fs::Permissions::from_mode(0o640);
    std::fs::set_permissions(&target, mode).unwrap();
    let link = folder.0.path().join("link");
    std::os::unix::fs::symlink("target", &link).unwrap();
    let line = format!("node.example {}\n", text(&key));
    add(link.to_str().unwrap(), &line);
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
    let content = std::fs::read_to_string(&target).unwrap();
    assert_eq!(content, format!("# comment \u{e9}\n{line}"));
    let mode = std::fs::metadata(&target).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o640);
}

/// So all names of the file stay the same, and its access rights, which can be
/// more than a mode. A read-only directory does not matter, but a read-only file
/// does.
#[cfg(unix)]
#[test]
fn lines_are_added_to_the_same_file() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let folder = Folder::new();
    let path = folder.write("known_hosts", "other.example KEY");
    let second = folder.0.path().join("second");
    std::fs::hard_link(&path, &second).unwrap();
    let set_mode = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let inode = std::fs::metadata(&path).unwrap().ino();
    set_mode(folder.0.path(), 0o500);
    add(&path, "node.example KEY\n");
    set_mode(folder.0.path(), 0o700);
    let expected = "other.example KEY\nnode.example KEY\n";
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    assert_eq!(std::fs::read_to_string(&second).unwrap(), expected);

    set_mode(Path::new(&path), 0o400);
    if File::options().append(true).open(&path).is_ok() {
        return; // root
    }
    let since = stamp(Path::new(&path)).unwrap();
    let error = append_lines(&path, b"new\n", since.as_ref()).unwrap_err();
    assert!(error.starts_with("cannot write"), "{error}");
    assert_eq!(std::fs::read_to_string(&second).unwrap(), expected);
}

/// `ssh` and other runs of bssh can write a line in two steps.
#[test]
fn a_line_is_not_read_while_it_is_written() {
    let folder = Folder::new();
    let path = folder.write("known_hosts", "");
    // The time is one that a file system without fractions of a second has. It is
    // recent for seconds, however busy the machine is.
    let write = |content: &str| {
        std::fs::write(&path, content).unwrap();
        let since_epoch = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let next_second = Duration::from_secs(since_epoch.unwrap().as_secs() + 1);
        let file = File::options().append(true).open(&path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + next_second)
            .unwrap();
    };
    let read = |changes: &[Option<&str>]| {
        let changes = std::cell::RefCell::new(changes.iter());
        let first = open(Path::new(&path)).unwrap().unwrap();
        let result = read_whole_lines(first, || {
            match changes.borrow_mut().next() {
                Some(Some(content)) => write(content),
                Some(None) => std::fs::remove_file(&path).unwrap(),
                None => {}
            }
            open(Path::new(&path))
        });
        result
            .unwrap()
            .map(|(bytes, _)| String::from_utf8(bytes).unwrap())
    };
    let whole = "node.example KEY\n";
    write("node.exa");
    let read_later = read(&[Some("node.example K"), Some(whole)]);
    assert_eq!(read_later.as_deref(), Some(whole));
    // A file can also end like this, which only costs a moment.
    write("node.example KEY");
    assert_eq!(read(&[]).as_deref(), Some("node.example KEY"));
    assert_eq!(read(&[None]), None);
}

/// `ssh` adds lines without the lock of bssh. They must not get lost, and a line
/// that they make wrong must not be added.
#[test]
fn a_change_since_the_check_stops_the_writing() {
    let folder = Folder::new();
    let (old, new) = ("other.example KEY\n", "node.example KEY\n");
    let path = folder.write("known_hosts", old);
    let checked = stamp(Path::new(&path)).unwrap();
    let lines = [old, "node.example ANOTHER\n"].concat();
    std::fs::write(&path, &lines).unwrap();
    let add = |path: &str| append_lines(path, new.as_bytes(), checked.as_ref()).unwrap();
    assert!(!add(&path));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), lines);

    // The file is gone, or there is one that was not there.
    std::fs::remove_file(&path).unwrap();
    assert!(!add(&path));
    assert!(!Path::new(&path).exists());
    std::fs::write(&path, &lines).unwrap();
    assert!(!append_lines(&path, new.as_bytes(), None).unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), lines);

    let content = || b"content\n".to_vec();
    replace_content(&path, Some(old.as_bytes()), content()).unwrap_err();
    replace_content(&path, None, content()).unwrap_err();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), lines);
    replace_content(&path, Some(lines.as_bytes()), content()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), content());
}

/// The last look at the file is right before it is replaced.
#[test]
fn a_change_while_the_new_file_is_written_stops_the_writing() {
    let folder = Folder::new();
    let path = folder.write("known_hosts", "old\n");
    let written =
        super::super::hostkey_rotation::atomic_replace(Path::new(&path), b"new\n", || {
            std::fs::write(&path, "changed\n").unwrap();
            false
        });
    assert_eq!(written.unwrap(), None);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "changed\n");
    assert_eq!(std::fs::read_dir(folder.0.path()).unwrap().count(), 1);
}

/// The file has no content on the disk, so its size alone must stop bssh.
#[cfg(unix)]
#[test]
fn a_file_without_an_end_is_an_error() {
    let folder = Folder::new();
    let path = folder.write("known_hosts", "");
    let file = File::options().write(true).open(&path).unwrap();
    let sizes = [1 << 62, 1 << 43, 1 << 40, MAX_FILE_SIZE + 1];
    let is_possible = |size: &&u64| file.set_len(**size).is_ok();
    assert!(sizes.iter().find(is_possible).is_some());
    let host = HostName::new(HOST, None);
    let error = look_up(
        &host,
        std::slice::from_ref(&path),
        None,
        Purpose::Key,
        Unreadable::IsError,
    )
    .unwrap_err();
    assert!(error.error.to_string().contains("larger than 256 MiB"));
    append_lines(&path, b"line\n", None).unwrap_err();

    file.set_len(0).unwrap();
    assert!(look_up(&host, &[path], None, Purpose::Key, Unreadable::IsError).is_ok());
}

/// Another program can put a named pipe in the place of a file at any time.
#[cfg(unix)]
#[test]
fn a_named_pipe_does_not_block() {
    let folder = Folder::new();
    let path = folder.write("known_hosts", "node.example KEY\n");
    stamp(Path::new(&path)).unwrap().unwrap();
    std::fs::remove_file(&path).unwrap();
    let pipe = std::ffi::CString::new(path.as_str()).unwrap();
    // SAFETY: the path is a valid string that lives until the call returns.
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    let host = HostName::new(HOST, None);
    look_up(&host, &[path], None, Purpose::Key, Unreadable::IsError).unwrap_err();
}

#[cfg(unix)]
#[test]
fn a_file_that_is_no_file_is_an_error() {
    let folder = Folder::new();
    let path = folder.0.path().join("link");
    std::os::unix::fs::symlink("missing", &path).unwrap();
    let missing = folder.0.path().join("missing").display().to_string();
    let host = HostName::new(HOST, None);
    for bad in [&path, folder.0.path(), Path::new("/dev/null")] {
        let files = [missing.clone(), bad.display().to_string()];
        let error = look_up(&host, &files, None, Purpose::Key, Unreadable::IsError).unwrap_err();
        assert_eq!(error.index, 1, "{bad:?}");
        assert!(ensure_readable(&files[1]).is_err());
    }
    assert!(!ensure_readable(&missing).unwrap());
}

// --------------------------------------------------------- UpdateHostKeys

/// The new content of the files, or the reason why nothing is changed.
fn update(files: &[String], names: &[&str], wanted: &[&PublicKey]) -> Result<Vec<String>, String> {
    let names: Vec<_> = names.iter().map(|name| HostName::new(name, None)).collect();
    let wanted: Vec<_> = wanted.iter().map(|key| (*key).clone()).collect();
    let new_line = |names: &[&HostName], key: &PublicKey| {
        let names: Vec<_> = names.iter().map(|name| name.as_str()).collect();
        Ok(format!("{} {}\n", names.join(","), text(key)))
    };
    let updates = plan_key_update(files, &names, &wanted, new_line)?;
    Ok(updates
        .into_iter()
        .map(|update| String::from_utf8(update.rewritten).unwrap())
        .collect())
}

#[test]
fn an_update_keeps_valid_lines_byte_for_byte() {
    let (old, kept, new) = (new_key(), new_key(), new_key());
    let folder = Folder::new();
    let [old_text, kept_text, new_text] = [&old, &kept, &new].map(text);
    let kept_lines = format!(
        "# comment\r\n\n \tNODE.example \t{kept_text}  my  comment \r\n*.org {}\n",
        text(&new_key())
    );
    let path = folder.write(
        "known_hosts",
        format!("{kept_lines}node.example {old_text}\n\tNode.Example\t{old_text}"),
    );
    let second = folder.write("second", format!("node.example {old_text}\n# end"));
    let actual = update(&[path, second], &[HOST], &[&kept, &new]).unwrap();
    let expected = [
        format!("{kept_lines}node.example {new_text}\n"),
        "# end".to_string(),
    ];
    assert_eq!(actual, expected);
}

#[test]
fn an_update_does_not_touch_lines_for_other_hosts() {
    let (old, kept, new) = (new_key(), new_key(), new_key());
    let [old_text, kept_text, new_text] = [&old, &kept, &new].map(text);
    let folder = Folder::new();
    let own = format!("node.example {kept_text}\n");
    for (index, line) in [
        format!("*.example {old_text}"),
        format!("node.example,b {old_text}"),
        format!("node.example {old_text}\nb {old_text}"),
        format!("b {new_text}"),
        format!("@revoked node.example {old_text}"),
        format!("@cert-authority * {old_text}"),
        "node.example ssh-ed25519 AAAA".to_string(),
    ]
    .into_iter()
    .enumerate()
    {
        let path = folder.write(&index.to_string(), format!("{own}{line}\n"));
        let error = update(&[path], &[HOST], &[&kept, &new]).unwrap_err();
        assert!(error.starts_with("refusing host-key update"), "{line}");
    }
}

// ---------------------------------------------------------- arbitrary content

/// Numbers that are the same in every run (xorshift64).
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % limit as u64).unwrap()
    }

    fn pick<'a>(&mut self, parts: &'a [Vec<u8>]) -> &'a [u8] {
        &parts[self.below(parts.len())]
    }
}

/// Lines of parts that are valid alone, some of them with changed bytes.
fn arbitrary_content(numbers: &mut Numbers, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut content = Vec::new();
    for _ in 0..numbers.below(6) {
        let start = content.len();
        for _ in 0..numbers.below(8) {
            content.extend_from_slice(numbers.pick(parts));
            if numbers.below(4) > 0 {
                content.extend_from_slice([&b" "[..], b"\t", b" \t "][numbers.below(3)]);
            }
        }
        for _ in 0..numbers.below(12).saturating_sub(8) {
            if content.len() > start {
                let position = start + numbers.below(content.len() - start);
                match numbers.below(4) {
                    0 => content[position] = numbers.below(256) as u8,
                    1 => content.truncate(position),
                    2 => content.insert(position, numbers.below(256) as u8),
                    _ => drop(content.remove(position)),
                }
            }
        }
        content.extend_from_slice([&b"\n"[..], b"\r\n", b"\n\n", b""][numbers.below(4)]);
    }
    content
}

/// No content leads to a panic, and every way to read it has the same result.
#[test]
fn arbitrary_content_has_a_result() {
    const CASES: usize = 3000;

    let (key, other) = (new_key(), new_key());
    let ecdsa = Algorithm::Ecdsa {
        curve: russh::keys::EcdsaCurve::NistP256,
    };
    let ecdsa = PrivateKey::random(&mut rand::rng(), ecdsa).unwrap();
    let mut parts: Vec<Vec<u8>> = [
        "node.example",
        "[node.example]:2222",
        "192.0.2.1",
        "*",
        "?",
        "*.example",
        "!",
        "!node.example",
        ",",
        "[",
        "]:",
        "[*]:2222",
        "@revoked",
        "@cert-authority",
        "@",
        "#",
        "|1|",
        "|",
        "=",
        "\0",
        "\r",
        "\u{e9}",
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ssh-ed25519-cert-v01@openssh.com",
        "AAAA",
        "AAAAC3NzaC1lZDI1NTE5AAAAIA==",
    ]
    .iter()
    .map(|part| part.as_bytes().to_vec())
    .collect();
    parts.push(b"*a".repeat(300));
    parts.push(hash_host_name(HOST).unwrap().into());
    parts.push(hash_host_name("[node.example]:2222").unwrap().into());
    for key in [&key, &other, ecdsa.public_key()] {
        let line = text(key);
        parts.push(line.split(' ').nth(1).unwrap().into());
        parts.push(line.into());
        parts.push(certificate(key).into());
    }
    let hosts = [None, Some(2222)].map(|port| HostName::new(HOST, port));
    let wanted = [key.clone(), other];
    let new_line = |names: &[&HostName], key: &PublicKey| {
        let names: Vec<_> = names.iter().map(|name| name.as_str()).collect();
        Ok(format!("{} {}\n", names.join(","), text(key)))
    };

    let folder = Folder::new();
    let path = folder.write("known_hosts", "");
    let mut numbers = Numbers(0x2545_f491_4f6c_dd1d);
    for case in 0..CASES {
        let content = arbitrary_content(&mut numbers, &parts);
        let shown = String::from_utf8_lossy(&content);
        let file = KnownHostsFile::parse(content.clone());
        for line in content.split(|byte| *byte == b'\n') {
            // A line of `RevokedHostKeys`.
            let (key_type, encoded) = fields(line);
            let _ = read_revoked_key(key_type, encoded);
        }
        for host in &hosts {
            let from_output =
                look_up(host, &[], Some(&content), Purpose::Key, Unreadable::IsError).unwrap();
            from_output.check(&key);
            from_output.revocation(&key);
            from_output.authority(&key);
            from_output.key_types();
            for revoked in [false, true] {
                let found = file.matching(&host.name, revoked).map(|line| line.number);
                let expected = file.lines.iter().enumerate().filter(|(position, line)| {
                    (line.marker == Some(Marker::Revoked)) == revoked
                        && file.line_matches(*position, &host.name)
                });
                let expected: Vec<_> = expected.map(|(_, line)| line.number).collect();
                assert_eq!(found.collect::<Vec<_>>(), expected, "case {case}: {shown}");
            }
        }

        // Lines that are added one after the other are read like the whole file.
        let mut added = KnownHostsFile::default();
        for line in content.split_inclusive(|byte| *byte == b'\n') {
            added.append(line);
        }
        let numbers_of = |file: &KnownHostsFile| {
            let numbers = file.lines.iter().map(|line| line.number);
            numbers.collect::<Vec<_>>()
        };
        assert_eq!(
            numbers_of(&added),
            numbers_of(&file),
            "case {case}: {shown}"
        );
        assert_eq!(added.bytes, content);

        if case % 10 == 0 {
            std::fs::write(&path, &content).unwrap();
            make_old(&path);
            let files = [path.clone()];
            let Ok(updates) = plan_key_update(&files, &hosts, &wanted, new_line) else {
                continue;
            };
            // Both names have both keys now, and a second update has nothing to do.
            std::fs::write(&path, &updates[0].rewritten).unwrap();
            let again = plan_key_update(&files, &hosts, &wanted, new_line);
            let again = again.unwrap_or_else(|error| panic!("case {case}: {error}: {shown}"));
            assert_eq!(
                again[0].rewritten, updates[0].rewritten,
                "case {case}: {shown}"
            );
        }
    }
}
