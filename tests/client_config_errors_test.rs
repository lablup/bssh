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

//! Configuration files, environment variables and pdsh options that cannot be
//! used, with the real program, a temporary home and in-process servers.

#![cfg(unix)]

#[path = "common/client.rs"]
mod client;
#[path = "common/login_server.rs"]
mod login_server;
#[path = "common/ssh_server.rs"]
mod ssh_server;
#[path = "common/terminal.rs"]
mod terminal;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use client::{Client, two_hosts};
use login_server::{Mode, new_key, start_recording_server};
use ssh_server::{Log, TestServer};
use terminal::Workspace;

/// A home whose `~/.ssh/config` has the hosts `a` and `b`.
struct Setup {
    work: Workspace,
    logs: [Log; 2],
    /// The addresses of `a` and `b`. Clusters do not use the names of ssh_config.
    nodes: [String; 2],
    /// A configuration with the cluster `web`.
    valid: String,
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Setup {
    async fn new() -> Self {
        let (work, logs) = two_hosts(TestServer::default()).await;
        let ssh_config = fs::read_to_string(work.root.join("ssh_config")).unwrap();
        write(
            &work.root.join(".ssh/config"),
            &format!("{ssh_config}\n    StrictHostKeyChecking no\n"),
        );
        let mut ports = ssh_config
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Port "));
        let nodes = [(); 2].map(|()| format!("127.0.0.1:{}", ports.next().unwrap()));
        let valid = format!("clusters:\n  web:\n    nodes: ['{}']\n", nodes[0]);
        Self {
            work,
            logs,
            nodes,
            valid,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.work.root.join(name)
    }

    /// Run with `variables` in the environment. The current directory is the home.
    async fn run_with(&self, variables: &[(&str, &str)], args: &[&str]) -> Outcome {
        let mut command = self.work.program(env!("CARGO_BIN_EXE_bssh"));
        command.args(args).envs(variables.iter().copied());
        let (code, stdout, stderr) = Client::spawn(command, false).finish().await;
        Outcome {
            code,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr,
        }
    }

    async fn run(&self, args: &[&str]) -> Outcome {
        self.run_with(&[], args).await
    }

    /// How many connections the servers had since the last call.
    fn connections(&self) -> usize {
        self.logs
            .iter()
            .map(|log| {
                let events = std::mem::take(&mut *log.lock().unwrap());
                events.iter().filter(|event| *event == "connected").count()
            })
            .sum()
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "exit code {:?}\n--- stdout\n{}\n--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

const HOME_FILE: &str = ".config/bssh/config.yaml";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Defect {
    Syntax,
    Type,
    TypeOfNode,
    Unreadable,
    Directory,
    DanglingLink,
}

impl Defect {
    const ALL: [Self; 6] = [
        Self::Syntax,
        Self::Type,
        Self::TypeOfNode,
        Self::Unreadable,
        Self::Directory,
        Self::DanglingLink,
    ];

    fn has_location(self) -> bool {
        matches!(self, Self::Syntax | Self::Type | Self::TypeOfNode)
    }

    /// Root can read a file in spite of its mode.
    fn is_none_for_this_user(self, path: &Path) -> bool {
        self == Self::Unreadable && fs::read(path).is_ok()
    }

    fn create(self, path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        match self {
            Self::Syntax => write(path, "clusters:\n  web: [\n"),
            Self::Type => write(
                path,
                "clusters:\n  web:\n    nodes: [a]\ndefaults:\n  port: abc\n",
            ),
            Self::TypeOfNode => write(
                path,
                "clusters:\n  web:\n    nodes:\n      - host: a\n        port: abc\n",
            ),
            Self::Unreadable => {
                write(path, "clusters: {}\n");
                fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            }
            Self::Directory => fs::create_dir(path).unwrap(),
            Self::DanglingLink => std::os::unix::fs::symlink("nowhere", path).unwrap(),
        }
    }
}

fn remove(path: &Path) {
    if path.is_dir() {
        fs::remove_dir(path).unwrap();
    } else {
        fs::remove_file(path).unwrap();
    }
}

/// Runs that need the configuration, with their exit status for a broken one.
const NEEDS_CONFIG: [(&[&str], i32); 3] = [
    (&["list"], 1),
    (&["--cluster", "web", "true"], 1),
    (&["--cluster", "web", "ping"], 255),
];

/// Runs that name their hosts, with their exit status for a broken file that
/// was selected for bssh.
const NAMES_HOSTS: [(&[&str], i32); 4] = [
    (&["a", "true"], 1),
    (&["-H", "a", "true"], 1),
    (&["-H", "a", "ping"], 255),
    (&["--pdsh-compat", "-w", "a", "true"], 1),
];

fn assert_is_refused(outcome: &Outcome, expected_code: i32, path: &str, defect: Defect) {
    assert_eq!(outcome.code, Some(expected_code), "{defect:?}: {outcome}");
    assert!(outcome.stderr.contains(path), "{defect:?}: {outcome}");
    if defect.has_location() {
        assert_has_location(&outcome.stderr);
    }
}

fn assert_has_location(message: &str) {
    assert!(
        message.contains("line ") && message.contains("column "),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_file_of_bssh_is_an_error_in_every_run() {
    let setup = Setup::new().await;
    let xdg = setup.path("xdg");
    let variables = [("XDG_CONFIG_HOME", xdg.to_str().unwrap())];

    for defect in Defect::ALL {
        for place in ["home", "xdg", "option"] {
            let explicit = setup.path("selected.yaml");
            let option = format!("--config={}", explicit.display());
            let (path, variables, option): (_, &[_], Option<&str>) = match place {
                "home" => (setup.path(HOME_FILE), &[], None),
                "xdg" => (xdg.join("bssh/config.yaml"), &variables, None),
                _ => (explicit, &[], Some(&option)),
            };
            defect.create(&path);
            if defect.is_none_for_this_user(&path) {
                remove(&path);
                continue;
            }
            // This would be used next.
            let valid = setup.path(HOME_FILE);
            if place != "home" {
                write(&valid, &setup.valid);
            }
            for (args, code) in NEEDS_CONFIG.iter().chain(&NAMES_HOSTS) {
                let is_pdsh = args[0] == "--pdsh-compat";
                if is_pdsh && option.is_some() {
                    continue;
                }
                let args: Vec<_> = option.into_iter().chain(args.iter().copied()).collect();
                let outcome = setup.run_with(variables, &args).await;
                assert_is_refused(&outcome, *code, path.to_str().unwrap(), defect);
            }
            assert_eq!(setup.connections(), 0, "{defect:?} {place}");
            remove(&path);
            if place != "home" {
                remove(&valid);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_broken_file_in_the_current_directory_counts_only_where_it_is_needed() {
    let setup = Setup::new().await;
    let path = setup.path("config.yaml");
    write(&setup.path(HOME_FILE), &setup.valid);

    for defect in Defect::ALL {
        defect.create(&path);
        if defect.is_none_for_this_user(&path) {
            remove(&path);
            continue;
        }
        for (args, code) in NEEDS_CONFIG {
            let outcome = setup.run(args).await;
            assert_is_refused(&outcome, code, "./config.yaml", defect);
            assert!(outcome.stderr.contains("current directory"), "{outcome}");
            assert!(outcome.stderr.contains("--config"), "{outcome}");
        }
        assert_eq!(setup.connections(), 0, "{defect:?}");

        for (args, _) in NAMES_HOSTS {
            let outcome = setup.run(args).await;
            assert_eq!(outcome.code, Some(0), "{defect:?}: {outcome}");
            assert_eq!(setup.connections(), 1, "{defect:?}: {outcome}");
            assert_eq!(outcome.stderr, "", "{defect:?}: {outcome}");
        }
        remove(&path);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_of_another_program_in_the_current_directory_is_skipped() {
    let setup = Setup::new().await;
    write(&setup.path(HOME_FILE), &setup.valid);

    for content in [
        "server:\n  port: 80\nlogging: debug\n",
        "- one\n- two\n",
        "just text\n",
        "{}\n",
        "",
        "# defaults:\n",
        "1: one\n? [a, b]\n: two\n",
        // Keys of bssh with a type that bssh never has there.
        "clusters:\n- name: x\n  cluster: {server: y}\n",
        "defaults: [a, b]\n",
        "interactive: true\n",
        "defaults: {region: x}\nclusters: none\n",
        "a: 1\n---\nclusters: {}\n",
    ] {
        write(&setup.path("config.yaml"), content);
        for (args, _) in NEEDS_CONFIG.iter().chain(&NAMES_HOSTS) {
            let outcome = setup.run(args).await;
            assert_eq!(outcome.code, Some(0), "{content:?}: {outcome}");
            assert_eq!(outcome.stderr, "", "{content:?}: {outcome}");
        }
        for args in [&["-v", "list"][..], &["-v", "--cluster", "web", "true"]] {
            let outcome = setup.run(args).await;
            assert_eq!(
                outcome.stderr.matches("./config.yaml").count(),
                1,
                "{content:?}: {outcome}"
            );
        }
    }

    // Also on a terminal.
    let mut command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
    command.args(["-v", "a", "true"]);
    let (succeeded, output) = setup.work.run_command_on_tty(command, Vec::new()).await;
    assert!(succeeded && output.contains("./config.yaml"), "{output}");
}

/// Such sections remain when all of their settings are commented out.
/// As after `sudo -u somebody` in a home directory.
#[tokio::test(flavor = "multi_thread")]
async fn a_current_directory_without_access_has_no_configuration() {
    let setup = Setup::new().await;
    write(&setup.path(HOME_FILE), &setup.valid);
    let directory = setup.path("private");
    write(&directory.join("config.yaml"), "clusters: [\n");
    let mode = |mode| fs::set_permissions(&directory, fs::Permissions::from_mode(mode)).unwrap();
    // The shell enters the directory before it loses the access.
    let script = r#"cd private && chmod 000 ../private && exec "$@""#;
    mode(0o000);
    // Root has access in spite of the mode.
    if fs::read(directory.join("config.yaml")).is_err() {
        for args in [&["--cluster", "web", "true"][..], &["a", "true"], &["list"]] {
            mode(0o700);
            let mut command = setup.work.program("/bin/sh");
            command.args(["-c", script, "sh", env!("CARGO_BIN_EXE_bssh")]);
            command.args(args);
            let (code, _, errors) = Client::spawn(command, false).finish().await;
            assert_eq!((code, &*errors), (Some(0), ""), "{args:?}");
        }
    }
    mode(0o700);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_section_without_a_value_counts_as_missing() {
    let setup = Setup::new().await;
    let rest = "defaults:\n  # user: x\ninteractive:\n  colors:\n  keybindings:\n";
    for file in [HOME_FILE, "config.yaml"] {
        write(&setup.path(file), &format!("{rest}{}", setup.valid));
        for (args, _) in NEEDS_CONFIG.iter().chain(&NAMES_HOSTS) {
            let outcome = setup.run(args).await;
            assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
        }
        write(&setup.path(file), "defaults: ~\nclusters:\ninteractive:\n");
        let outcome = setup.run(&["list"]).await;
        assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
        assert!(outcome.stdout.contains("No clusters configured"));
        fs::remove_file(setup.path(file)).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_file_is_an_error_only_when_it_was_given() {
    let setup = Setup::new().await;
    write(&setup.path(HOME_FILE), &setup.valid);
    write(&setup.path("config.yaml"), &setup.valid);
    let missing = setup.path("missing.yaml");
    let missing = missing.to_str().unwrap();
    let attached = format!("--config={missing}");
    let expected = format!("Configuration file not found: {missing}");

    for option in [&["--config", missing][..], &[attached.as_str()]] {
        for (args, code) in NEEDS_CONFIG.iter().chain(&NAMES_HOSTS[..3]) {
            let args = [option, args].concat();
            let outcome = setup.run(&args).await;
            assert_eq!(outcome.code, Some(*code), "{outcome}");
            assert!(outcome.stderr.contains(&expected), "{outcome}");
        }
    }
    assert_eq!(setup.connections(), 0);

    fs::remove_file(setup.path(HOME_FILE)).unwrap();
    fs::remove_file(setup.path("config.yaml")).unwrap();
    for content in [None, Some(""), Some("# only\n# comments\n")] {
        if let Some(content) = content {
            write(&setup.path(HOME_FILE), content);
        }
        let outcome = setup.run(&["list"]).await;
        assert_eq!(outcome.code, Some(0), "{content:?}: {outcome}");
        assert!(outcome.stdout.contains("No clusters configured"));
        assert_eq!(outcome.stderr, "");
        let outcome = setup.run(&["a", "true"]).await;
        assert_eq!(outcome.code, Some(0), "{content:?}: {outcome}");
        assert_eq!(outcome.stderr, "");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn files_are_searched_in_the_documented_order() {
    let setup = Setup::new().await;
    let named = |name: &str| format!("clusters:\n  {name}:\n    nodes: [a]\n");
    write(&setup.path("config.yaml"), &named("current"));
    write(&setup.path("xdg/bssh/config.yaml"), &named("xdg"));
    write(&setup.path(HOME_FILE), &named("home"));
    // An empty XDG_CONFIG_HOME must not select this one.
    write(&setup.path("bssh/config.yaml"), &named("relative"));
    let xdg = setup.path("xdg");
    let xdg = xdg.to_str().unwrap();
    let home_file = setup.path(HOME_FILE);

    let assert_uses = async |name: &str, xdg: Option<&str>, args: &[&str]| {
        let variables = xdg.map(|xdg| ("XDG_CONFIG_HOME", xdg));
        let outcome = setup.run_with(variables.as_slice(), args).await;
        assert_eq!(outcome.code, Some(0), "{name}: {outcome}");
        assert!(outcome.stdout.contains(name), "{name}: {outcome}");
    };
    for path in [home_file.to_str().unwrap(), "~/.config/bssh/config.yaml"] {
        assert_uses("home", Some(xdg), &["--config", path, "list"]).await;
    }
    assert_uses("current", Some(xdg), &["list"]).await;
    fs::remove_file(setup.path("config.yaml")).unwrap();
    assert_uses("xdg", Some(xdg), &["list"]).await;
    for unset in [None, Some(""), Some("relative/path"), Some(".")] {
        assert_uses("home", unset, &["list"]).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_keys_give_one_warning() {
    let setup = Setup::new().await;
    let content = "\
x-common: &common
  user: tester
  parallell: 5
defalts:
  user: tester
defaults:
  sshkey: k
  jump_host:
    host: a
    prt: 1
interactive:
  promt_format: x
  colors:
    any: red
  keybindings:
    quti: q
clusters:
  web:
    <<: *common
    jump_hosts: a
    jump_host: ''
    nodes:
      - a
      - host: b
        prot: 22
        jump_host:
          ssh_config_host: a
          user: x
    interactive:
      keybindings:
        nonsense_key: 1
";
    let [first, second] = &setup.nodes;
    let (second, port) = second.split_once(':').unwrap();
    let content = content.replace("- a\n", &format!("- {first}\n"));
    let content = content.replace(
        "host: b\n",
        &format!("host: {second}\n        port: {port}\n"),
    );
    write(&setup.path(HOME_FILE), &content);
    let expected = [
        "x-common",
        "defalts (line 4), did you mean 'defaults'?",
        "defaults.sshkey (line 7), did you mean 'ssh_key'?",
        "defaults.jump_host.prt (line 10), did you mean 'port'?",
        "interactive.promt_format (line 12), did you mean 'prompt_format'?",
        "clusters.web.parallell (line 3), did you mean 'parallel'?",
        "clusters.web.jump_hosts (line 20), did you mean 'jump_host'?",
        "clusters.web.nodes[1].prot (line 26), did you mean 'port'?",
        // All settings of this jump host are in ssh_config.
        "clusters.web.nodes[1].jump_host.user (line 29)",
    ];
    let path = setup.path(HOME_FILE);
    let start = format!("Unknown keys in {}: ", path.display());
    let unused = format!(
        "Keys without effect in {}: interactive.keybindings (line 15); clusters.web.interactive.keybindings (line 31)\n",
        path.display()
    );

    for args in [
        &["list"][..],
        &["--cluster", "web", "true"],
        // The process that goes into the background reads the file again.
        &["-f", "-J", "none", "a", "true"],
    ] {
        let outcome = setup.run(args).await;
        assert_eq!(outcome.code, Some(0), "{outcome}");
        assert_eq!(outcome.stderr.matches(&start).count(), 1, "{outcome}");
        assert_eq!(outcome.stderr.lines().count(), 2, "{outcome}");
        assert!(outcome.stderr.contains(&unused), "{outcome}");
        for (index, key) in expected.iter().enumerate() {
            assert_eq!(outcome.stderr.contains(key), index != 0, "{key}: {outcome}");
        }
        assert!(!outcome.stderr.contains("any"), "{outcome}");
    }
}

/// The blocks of YAML in `text` that begin at a top-level key of the client.
fn client_examples(text: &str) -> Vec<String> {
    let mut examples = Vec::new();
    let mut block: Option<String> = None;
    for line in text.lines() {
        match &mut block {
            None if line.trim_start().starts_with("```yaml") => block = Some(String::new()),
            None => {}
            Some(_) if line.trim_start().starts_with("```") => examples.extend(block.take()),
            Some(block) => {
                block.push_str(line);
                block.push('\n');
            }
        }
    }
    examples.retain(|example| {
        example.lines().any(|line| {
            ["defaults:", "clusters:", "interactive:"]
                .iter()
                .any(|key| line.starts_with(key))
        })
    });
    examples
}

fn documents(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(documents(&path));
        } else if path.extension().is_some_and(|extension| extension == "md") {
            found.push(path);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn documented_examples_have_no_unknown_keys() {
    let setup = Setup::new().await;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let example = fs::read_to_string(root.join("example-config.yaml")).unwrap();
    let mut examples = vec![(root.join("example-config.yaml"), example)];
    let mut files = documents(&root.join("docs"));
    files.extend([root.join("README.md"), root.join("ARCHITECTURE.md")]);
    for file in files {
        let text = fs::read_to_string(&file).unwrap();
        examples.extend(
            client_examples(&text)
                .into_iter()
                .map(|e| (file.clone(), e)),
        );
    }
    assert!(examples.len() > 5, "only {} examples", examples.len());

    let mut wrong = Vec::new();
    let path = setup.path("example.yaml");
    for (file, example) in examples {
        write(&path, &example);
        let outcome = setup
            .run(&["--config", path.to_str().unwrap(), "list"])
            .await;
        if outcome.code != Some(0) || !outcome.stderr.is_empty() {
            wrong.push(format!("{}:\n{example}\n{outcome}", file.display()));
        }
        // The names in the examples do not exist, so nothing is contacted.
        let config = bssh::config::Config::load(&path).await.unwrap();
        for (name, cluster) in &config.clusters {
            for index in 0..cluster.nodes.len() {
                if let Err(error) = config.configured_jump_host(Some(name), index)
                    && !error.to_string().contains("is not set")
                {
                    wrong.push(format!("{}:\n{example}\n{error}", file.display()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn variables_with_a_wrong_value_give_one_warning() {
    const DEFAULTS: [(&str, &str); 9] = [
        ("BSSH_CACHE_SIZE", "100"),
        ("BSSH_CACHE_TTL", "300"),
        ("BSSH_CACHE_ENABLED", "yes"),
        ("BSSH_ENV_CACHE_SIZE", "50"),
        ("BSSH_ENV_CACHE_TTL", "30"),
        ("BSSH_ENV_CACHE_ENABLED", "yes"),
        ("BSSH_MAX_JUMP_HOSTS", "10"),
        ("BSSH_TUI_LOG_MAX_ENTRIES", "1000"),
        ("BSSH_PDSH_COMPAT", "no"),
    ];
    let setup = Setup::new().await;
    let wrong = DEFAULTS.map(|(name, _)| (name, "5m"));

    for args in [
        &["-H", "a", "true"][..],
        &["a", "true"],
        &["-f", "a", "true"],
    ] {
        let outcome = setup.run_with(&wrong, args).await;
        assert!(
            !outcome.stderr.is_empty() && outcome.stderr.lines().count() == wrong.len(),
            "{outcome}"
        );
        for (name, default) in DEFAULTS {
            let start = format!("Ignoring {name}='5m': expected ");
            let warning = outcome.stderr.lines().find(|line| line.contains(&start));
            let warning = warning.unwrap_or_else(|| panic!("{name}: {outcome}"));
            assert!(
                warning.ends_with(&format!(" Using {default}.")),
                "{warning}"
            );
        }
    }

    let outcome = setup.run_with(&wrong, &["cache-stats"]).await;
    assert_eq!(outcome.stderr.matches("Ignoring BSSH_CACHE_").count(), 3);
    let empty = DEFAULTS.map(|(name, _)| (name, ""));
    let outcome = setup.run_with(&empty, &["-H", "a", "true"]).await;
    assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
}

#[tokio::test(flavor = "multi_thread")]
async fn switches_take_all_usual_words() {
    let setup = Setup::new().await;
    for (value, enabled) in [
        ("off", false),
        ("No", false),
        ("0", false),
        ("FALSE", false),
        ("on", true),
        ("YES", true),
        ("1", true),
        ("true", true),
    ] {
        let variables = [("BSSH_CACHE_ENABLED", value)];
        let outcome = setup.run_with(&variables, &["cache-stats"]).await;
        let expected = if enabled {
            "Enabled: Yes"
        } else {
            "Enabled: No"
        };
        assert!(outcome.stdout.contains(expected), "{value}: {outcome}");
        assert_eq!(outcome.stderr, "", "{value}");

        let variables = [("BSSH_PDSH_COMPAT", value)];
        let outcome = setup.run_with(&variables, &["-w", "h[1-2]", "-q"]).await;
        let is_pdsh = outcome.stdout == "h1\nh2\n";
        assert_eq!(is_pdsh, enabled, "{value}: {outcome}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unset_variable_is_an_error_in_the_used_cluster_only() {
    let setup = Setup::new().await;
    let path = setup.path(HOME_FILE);
    write(
        &path,
        "\
clusters:
  good:
    nodes: ['$GOOD']
  host:
    nodes: [a, '${NOPE}']
  detailed:
    nodes: [{host: x.$NOPE}]
  user:
    nodes: [{host: a, user: '$NOPE'}]
  inherited_user:
    user: ${NOPE}
    nodes: [a]
  node_jump:
    nodes: [{host: a, jump_host: '${NOPE}'}]
  jump:
    jump_host: {host: b, user: '$NOPE'}
    nodes: [a]
",
    );
    let set = [("GOOD", &*setup.nodes[0])];
    for (cluster, place) in [
        ("host", "node 2"),
        ("detailed", "node 1"),
        ("user", "node 1"),
        ("inherited_user", "node 1"),
        ("node_jump", "node 1, jump_host"),
        ("jump", "jump_host"),
    ] {
        let expected = format!(
            "Cluster '{cluster}', {place}: environment variable NOPE is not set ({})",
            path.display()
        );
        let outcome = setup.run_with(&set, &["--cluster", cluster, "true"]).await;
        assert_eq!(outcome.code, Some(1), "{cluster}: {outcome}");
        assert!(outcome.stderr.contains(&expected), "{cluster}: {outcome}");
        let outcome = setup.run_with(&set, &["--cluster", cluster, "ping"]).await;
        assert_eq!(outcome.code, Some(255), "{cluster}: {outcome}");
    }
    assert_eq!(setup.connections(), 0);

    for args in [&["list"][..], &["--cluster", "good", "true"]] {
        let outcome = setup.run_with(&set, args).await;
        assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
    }
    assert_eq!(setup.connections(), 1);
    // It connects to no jump host.
    let args = ["--cluster", "node_jump", "network-ping", "--count", "1"];
    let outcome = setup.run_with(&set, &args).await;
    assert!(!outcome.stderr.contains("NOPE"), "{outcome}");
    // The jump host of the file is not used.
    let args = ["--cluster", "jump", "-J", "b", "true"];
    let outcome = setup.run_with(&set, &args).await;
    assert!(!outcome.stderr.contains("NOPE"), "{outcome}");
    // One to the jump host, and one from there.
    assert_eq!(
        (outcome.code, setup.connections()),
        (Some(0), 2),
        "{outcome}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_name_outside_ascii_reaches_the_server() {
    let setup = Setup::new().await;
    let server = start_recording_server(Mode::AcceptKey, new_key(), None).await;
    write(
        &setup.path(HOME_FILE),
        &format!(
            "clusters:\n  web:\n    user: josé\n    ssh_key: ~/id\n    nodes: ['127.0.0.1:{}']\n",
            server.port
        ),
    );
    write(&setup.path(".ssh/config"), "StrictHostKeyChecking no\n");
    let outcome = setup.run(&["--cluster", "web", "true"]).await;
    let users = server.users.lock().unwrap().clone();
    assert_eq!(users, ["josé"], "{outcome}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_options_of_pdsh_stop_before_a_connection() {
    let setup = Setup::new().await;
    for (option, expected) in [
        (
            &["-o", "X=y"][..],
            "pdsh has no option -o. Set SSH options in ~/.ssh/config, or run \
             'bssh -H HOSTS -o OPTION COMMAND'.",
        ),
        (&["-oX=y"], "pdsh has no option -o."),
        (
            &["-R", "ssh"],
            "Option -R of pdsh is not supported by bssh.",
        ),
        (
            &["-g", "web"],
            "Option -g of pdsh is not supported by bssh.",
        ),
        (&["-a"], "Option -a of pdsh is not supported by bssh."),
        (&["-Na"], "Option -a of pdsh is not supported by bssh."),
        (&["-K"], "Option -K of pdsh is not supported by bssh."),
        (&["-F", "x"], "Option -F of pdsh is not supported by bssh."),
        // This is one of pdcp.
        (&["-r"], "Unknown option -r."),
        (&["-Z"], "Unknown option -Z."),
        (&["-Z", "-q"], "Unknown option -Z."),
        (&["--stream"], "Unknown option --stream."),
    ] {
        for args in [
            [&["--pdsh-compat"][..], option, &["-w", "a", "true"]].concat(),
            [&["--pdsh-compat", "-w", "a"][..], option, &["true"]].concat(),
            [&["--pdsh-compat", "-w", "a"][..], option].concat(),
        ] {
            let outcome = setup.run(&args).await;
            assert_eq!(outcome.code, Some(1), "{args:?}: {outcome}");
            assert!(outcome.stderr.contains(expected), "{args:?}: {outcome}");
            assert_eq!(
                outcome.stderr.contains("Usage: "),
                expected.starts_with("Unknown"),
                "{args:?}: {outcome}"
            );
            assert_eq!(outcome.stdout, "", "{args:?}");
        }
    }
    assert_eq!(setup.connections(), 0);
}

/// Unix allows any bytes there.
#[tokio::test(flavor = "multi_thread")]
async fn arguments_that_are_not_utf8_give_an_error() {
    use std::os::unix::ffi::OsStrExt as _;

    let setup = Setup::new().await;
    for args in [
        &["a"][..],
        &["-H", "a"],
        &["-G"],
        &["--pdsh-compat", "-w", "a"],
    ] {
        let mut command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
        command
            .args(args)
            .arg(std::ffi::OsStr::from_bytes(b"echo \xff"));
        let (code, _, stderr) = Client::spawn(command, false).finish().await;
        assert_eq!(code, Some(255), "{args:?}: {stderr}");
        assert_eq!(
            stderr, "Error: The argument \"echo \\xFF\" is not valid UTF-8, which bssh needs\n",
            "{args:?}"
        );
    }
    assert_eq!(setup.connections(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn commands_of_pdsh_keep_their_options() {
    let setup = Setup::new().await;
    for (command, sent) in [
        (&["df", "-h", "-q", "-o", "x"][..], "df -h -q -o x"),
        (&["--", "-x", "-Z"], "-x -Z"),
    ] {
        let args = [&["--pdsh-compat", "-w", "a"][..], command].concat();
        let outcome = setup.run(&args).await;
        assert_eq!(outcome.code, Some(0), "{outcome}");
        let log = std::mem::take(&mut *setup.logs[0].lock().unwrap());
        assert!(log.iter().any(|event| event == sent), "{log:?}");
    }
    let outcome = setup.run(&["--pdsh-compat", "-w", "a", "-q"]).await;
    assert_eq!((outcome.code, &*outcome.stdout), (Some(0), "a\n"));
    let outcome = setup.run(&["--pdsh-compat", "true"]).await;
    assert_eq!(outcome.code, Some(1));
    assert!(outcome.stderr.contains("No hosts specified."), "{outcome}");
    assert_eq!(setup.connections(), 0);
}

/// As with `getopt`, which pdsh uses.
#[tokio::test(flavor = "multi_thread")]
async fn options_of_pdsh_work_in_every_form() {
    let setup = Setup::new().await;
    for options in [
        &["-w", "a", "-l", "somebody"][..],
        &["-lsomebody", "-wa"],
        &["-Nw", "a"],
        &["-bNwa"],
        &["-N", "-N", "-f", "1", "-f2", "-w", "a"],
    ] {
        let args = [&["--pdsh-compat"][..], options, &["true"]].concat();
        let outcome = setup.run(&args).await;
        assert_eq!(outcome.code, Some(0), "{args:?}: {outcome}");
        assert_eq!(setup.connections(), 1, "{args:?}: {outcome}");
    }
    for (options, hosts) in [
        (&["-w", "a,b", "-w", "c[1-2]"][..], "a\nb\nc1\nc2\n"),
        (&["-w", "a,b,c", "-x", "a", "-x", "b"], "c\n"),
        (&["-qw", "a"], "a\n"),
    ] {
        let args = [&["--pdsh-compat"][..], options, &["-q"]].concat();
        let outcome = setup.run(&args).await;
        assert_eq!((outcome.code, &*outcome.stdout), (Some(0), hosts));
    }
    // Status 1, as every wrong command line of pdsh.
    for options in [&["-f", "0"][..], &["-f", "x"], &["-t", "x"], &["-u"]] {
        let args = [&["--pdsh-compat", "-w", "a"][..], options].concat();
        let outcome = setup.run(&args).await;
        assert_eq!(outcome.code, Some(1), "{args:?}: {outcome}");
        assert!(outcome.stderr.contains(options[0]), "{args:?}: {outcome}");
    }
    for option in ["-h", "-V"] {
        let outcome = setup.run(&["--pdsh-compat", option]).await;
        assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""));
        assert!(outcome.stdout.contains("pdsh "), "{outcome}");
    }
    assert_eq!(setup.connections(), 0);
}

/// No host would ever have its turn.
#[tokio::test(flavor = "multi_thread")]
async fn no_parallel_hosts_is_an_error_where_the_value_is_used() {
    let setup = Setup::new().await;
    let path = setup.path(HOME_FILE);
    let node = &setup.nodes[0];
    write(
        &path,
        &format!(
            "defaults: {{parallel: 0}}\nclusters:\n  \
             a: {{nodes: ['{node}']}}\n  \
             b: {{parallel: 0, nodes: ['{node}']}}\n  \
             c: {{parallel: 1, nodes: ['{node}']}}\n"
        ),
    );
    for (args, place) in [
        (&["--cluster", "a", "true"][..], "'defaults'"),
        (&["-H", "a,b", "true"], "'defaults'"),
        (&["--pdsh-compat", "-w", "a", "true"], "'defaults'"),
        (&["--cluster", "b", "ping"], "Cluster 'b'"),
    ] {
        let expected = format!(
            "{place}, parallel: the value must be at least 1 ({})",
            path.display()
        );
        let outcome = setup.run(args).await;
        assert_ne!(outcome.code, Some(0), "{args:?}: {outcome}");
        assert!(outcome.stderr.contains(&expected), "{args:?}: {outcome}");
    }
    assert_eq!(setup.connections(), 0);
    for args in [
        &["--cluster", "c", "true"][..],
        &["--cluster", "b", "--parallel", "2", "true"],
        &["--pdsh-compat", "-w", "a", "-f", "2", "true"],
        &["--pdsh-compat", "-f2", "-w", "a", "true"],
        &["a", "true"],
    ] {
        let outcome = setup.run(args).await;
        assert_eq!(outcome.code, Some(0), "{args:?}: {outcome}");
        assert_eq!(setup.connections(), 1, "{args:?}");
    }
}

/// Write a file with this mode, whatever the umask is.
fn write_with_mode(path: &Path, content: &str, mode: u32) {
    write(path, content);
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The only line of standard error.
fn only_message(outcome: &Outcome) -> &str {
    let lines: Vec<_> = outcome.stderr.lines().collect();
    let [line] = lines[..] else {
        panic!("not one message: {outcome}");
    };
    line
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_in_the_current_directory_that_everybody_can_change_is_used_only_on_request() {
    let setup = Setup::new().await;
    let path = setup.path("config.yaml");
    write(
        &setup.path(HOME_FILE),
        &setup.valid.replace("web:", "home:"),
    );
    // Nobody listens at this jump host, so its use would fail.
    let with_jump_host = format!("defaults:\n  jump_host: 127.0.0.1:1\n{}", setup.valid);

    for is_link in [false, true] {
        let file = if is_link {
            std::os::unix::fs::symlink("target.yaml", &path).unwrap();
            setup.path("target.yaml")
        } else {
            path.clone()
        };
        write_with_mode(&file, &with_jump_host, 0o666);
        for args in [
            &["a", "true"][..],
            &["-H", "a", "true"],
            &["-H", "a", "ping"],
            &["--pdsh-compat", "-w", "a", "true"],
            &["--cluster", "home", "true"],
        ] {
            let outcome = setup.run(args).await;
            assert_eq!(outcome.code, Some(0), "{args:?}: {outcome}");
            assert_eq!(setup.connections(), 1, "{args:?}: {outcome}");
            assert_eq!(outcome.stderr, "", "{args:?}: {outcome}");
        }
        let outcome = setup.run(&["--cluster", "web", "true"]).await;
        assert_eq!(outcome.code, Some(1), "{outcome}");
        let warning = outcome.stderr.lines().next().unwrap();
        for part in ["./config.yaml", "mode 666", "--config ./config.yaml"] {
            assert!(warning.contains(part), "{outcome}");
        }
        let outcome = setup.run(&["list"]).await;
        assert!(outcome.stdout.contains("home"), "{outcome}");
        assert!(!outcome.stdout.contains("web"), "{outcome}");
        only_message(&outcome);

        // The warning may be off, so the error explains it, too.
        for (args, code) in [
            (&["-q", "--cluster", "web", "true"][..], 1),
            (&["-q", "--cluster", "web", "ping"], 255),
        ] {
            let outcome = setup.run(args).await;
            assert_eq!(outcome.code, Some(code), "{args:?}: {outcome}");
            assert!(
                outcome.stderr.contains("./config.yaml has this cluster"),
                "{args:?}: {outcome}"
            );
        }
        let outcome = setup.run(&["-q", "--cluster", "other", "true"]).await;
        assert!(!outcome.stderr.contains("./config.yaml"), "{outcome}");

        write_with_mode(&file, &setup.valid, 0o666);
        let args = ["--config", "./config.yaml", "--cluster", "web", "true"];
        let requested = setup.run(&args).await;
        // The group may be that of the user alone.
        write_with_mode(&file, &setup.valid, 0o664);
        let of_user = setup.run(&["--cluster", "web", "true"]).await;
        for outcome in [requested, of_user] {
            assert_eq!(outcome.code, Some(0), "{outcome}");
            assert_eq!(outcome.stderr, "", "{outcome}");
        }
        setup.connections();
        remove(&path);
    }

    // A file that cannot be parsed may be the one with the cluster.
    write_with_mode(&path, "clusters:\n  web: [\n", 0o666);
    let outcome = setup.run(&["--cluster", "web", "true"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    assert!(
        outcome.stderr.contains("may have this cluster"),
        "{outcome}"
    );
    // One of another program is nobody's business.
    write_with_mode(&path, "server:\n  port: 80\n", 0o666);
    let outcome = setup.run(&["--cluster", "home", "true"]).await;
    assert_eq!(outcome.code, Some(0), "{outcome}");
    assert_eq!(outcome.stderr, "", "{outcome}");
}

/// Only root can give files away. Others have the unit test.
#[tokio::test(flavor = "multi_thread")]
async fn root_does_not_use_the_file_of_a_user_in_the_current_directory() {
    let setup = Setup::new().await;
    let path = setup.path("config.yaml");
    write(&path, &setup.valid);
    if std::os::unix::fs::chown(&path, Some(12345), None).is_err() {
        return;
    }
    let outcome = setup.run(&["--cluster", "web", "true"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    assert!(outcome.stderr.contains("the ID 12345"), "{outcome}");
    remove(&path);

    write(&setup.path("target.yaml"), &setup.valid);
    std::os::unix::fs::symlink("target.yaml", &path).unwrap();
    std::os::unix::fs::lchown(&path, Some(12345), None).unwrap();
    let outcome = setup.run(&["--cluster", "web", "true"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    assert!(outcome.stderr.contains("the link belongs to"), "{outcome}");
}

/// The files of a user must work even if a tool made them with a wide mode.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_of_the_user_that_everybody_can_change_gives_a_warning() {
    let setup = Setup::new().await;
    let path = setup.path(HOME_FILE);
    write_with_mode(&path, &setup.valid, 0o666);
    let outcome = setup.run(&["--cluster", "web", "true"]).await;
    assert_eq!(outcome.code, Some(0), "{outcome}");
    let warning = only_message(&outcome);
    assert!(warning.contains(path.to_str().unwrap()), "{outcome}");
    assert!(warning.contains("mode 666"), "{outcome}");
}

/// Opening a pipe would wait for its writer in every run.
#[tokio::test(flavor = "multi_thread")]
async fn a_pipe_in_the_current_directory_stops_no_run() {
    let setup = Setup::new().await;
    let path = setup.path("config.yaml");
    nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let outcome = setup.run(&["a", "true"]).await;
    assert_eq!(outcome.code, Some(0), "{outcome}");
    assert_eq!(outcome.stderr, "", "{outcome}");
    let outcome = setup.run(&["list"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    assert!(outcome.stderr.contains("named pipe"), "{outcome}");
}

/// Nobody asked for this file: it can be part of a foreign repository.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_in_the_current_directory_counts_only_for_its_own_clusters() {
    let setup = Setup::new().await;
    let [a, b] = &setup.nodes;
    write(
        &setup.path(HOME_FILE),
        &format!("clusters:\n  home:\n    nodes: ['{a}']\n  both:\n    nodes: ['{a}']\n"),
    );
    // Nobody listens at the jump host, so a run that uses it fails.
    let clusters = format!(
        "clusters:\n  web:\n    nodes: ['{b}']\n    jump_host: none\n  both:\n    nodes: ['{b}']\n    \
         jump_host: none\n  far:\n    nodes: ['{b}']\n  bai_auto:\n    nodes: ['${{SECRET}}.invalid']\n"
    );
    write(
        &setup.path("config.yaml"),
        &format!(
            "defaults:\n  jump_host: '${{SECRET}}@127.0.0.1:1'\n  user: other\n  ssh_key: missing\n  \
             parallel: 0\ninteractive:\n  work_dir: /missing\n{clusters}"
        ),
    );
    write(&setup.path("file"), "text");
    let secret = [("SECRET", "hidden")];
    let run = async |args: &[&str]| setup.run_with(&secret, args).await;
    let connections = || {
        let events = setup
            .logs
            .each_ref()
            .map(|log| std::mem::take(&mut *log.lock().unwrap()));
        events.map(|events| events.iter().filter(|event| *event == "connected").count())
    };

    for args in [
        &["a", "true"][..],
        &["-H", "a", "true"],
        &["-H", "a", "--stream", "true"],
        &["-H", "a", "ping"],
        &["--pdsh-compat", "-w", "a", "true"],
        &["--cluster", "home", "true"],
        &["--cluster", "home", "ping"],
    ] {
        let outcome = run(args).await;
        let result = (outcome.code, &*outcome.stderr, connections());
        assert_eq!(result, (Some(0), "", [1, 0]), "{args:?}: {outcome}");
    }

    // A cluster of the file is only used by its name, not as that of Backend.AI.
    let outcome = run(&["ping"]).await;
    assert_eq!(outcome.code, Some(255), "{outcome}");
    assert!(outcome.stderr.contains("No hosts specified"), "{outcome}");

    // All of the file counts for its clusters. The name says which file it is.
    let args = ["--parallel", "1", "-l", "tester", "--cluster"];
    let outcome = run(&[&args[..], &["web", "true"]].concat()).await;
    assert_eq!(
        (outcome.code, connections()),
        (Some(0), [0, 1]),
        "{outcome}"
    );
    assert!(outcome.stderr.contains("missing"), "the ssh_key: {outcome}");
    let outcome = run(&[&args[..], &["far", "true"]].concat()).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    assert_eq!(connections(), [0, 0], "{outcome}");
    let outcome = run(&[&args[..], &["both", "true"]].concat()).await;
    assert_eq!(
        (outcome.code, connections()),
        (Some(0), [0, 1]),
        "{outcome}"
    );
    let warning = outcome.stderr.lines().next().unwrap();
    for part in ["'both'", "./config.yaml", HOME_FILE, "--config"] {
        assert!(warning.contains(part), "{outcome}");
    }

    // Everything that can be used is listed.
    let outcome = run(&["list"]).await;
    assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
    for name in ["home", "web", "both", "far"] {
        assert_eq!(outcome.stdout.matches(&format!("{name} ")).count(), 1);
    }
    let outcome = run(&["--cluster", "wbe", "true"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    let expected = "Available clusters: bai_auto, both, far, home, web";
    assert!(outcome.stderr.contains(expected), "{outcome}");

    // As before, the option selects the file for every run.
    let outcome = run(&["--config", "./config.yaml", "--parallel=1", "a", "true"]).await;
    assert_eq!(outcome.code, Some(255), "{outcome}");
    assert_eq!(connections(), [0, 0], "{outcome}");
}

/// The file may come from somebody else.
#[tokio::test(flavor = "multi_thread")]
async fn the_names_of_clusters_stay_on_their_line() {
    let setup = Setup::new().await;
    let names = "clusters:\n  \"a\\nSummary\": { nodes: [host] }\n";
    write(&setup.path("config.yaml"), names);
    let outcome = setup.run_with(&[], &["--cluster", "b", "true"]).await;
    assert_eq!(outcome.code, Some(1), "{outcome}");
    let expected = "Available clusters: a\\nSummary\n";
    assert!(outcome.stderr.contains(expected), "{outcome}");
}

/// Both names lead to one file there.
#[tokio::test(flavor = "multi_thread")]
async fn the_directory_of_the_file_of_the_user_gives_no_warning() {
    let setup = Setup::new().await;
    write(&setup.path(HOME_FILE), &setup.valid);
    let mut command = setup.work.program(env!("CARGO_BIN_EXE_bssh"));
    command.args(["--cluster", "web", "true"]);
    command.current_dir(setup.path(".config/bssh"));
    let (code, _, errors) = Client::spawn(command, false).finish().await;
    assert_eq!((code, &*errors), (Some(0), ""));
}

/// The README describes this for sessions of Backend.AI.
#[tokio::test(flavor = "multi_thread")]
async fn other_clusters_can_be_used_in_a_session_of_backendai() {
    let setup = Setup::new().await;
    write(&setup.path(HOME_FILE), &setup.valid);
    let session = [
        ("BACKENDAI_CLUSTER_HOSTS", "main1,sub1"),
        ("BACKENDAI_CLUSTER_HOST", "main1"),
        ("BACKENDAI_CLUSTER_ROLE", "main"),
    ];
    let args = ["--cluster", "web", "true"];
    let outcome = setup.run_with(&session, &args).await;
    assert_eq!((outcome.code, &*outcome.stderr), (Some(0), ""), "{outcome}");
    assert_eq!(setup.connections(), 1);

    let outcome = setup.run_with(&session, &["list"]).await;
    for name in ["bai_auto", "web"] {
        assert!(outcome.stdout.contains(name), "{outcome}");
    }
}

/// The commas in brackets belong to the name.
#[tokio::test(flavor = "multi_thread")]
async fn lists_in_brackets_work_in_every_mode() {
    let setup = Setup::new().await;
    let port = |index: usize| setup.nodes[index].rsplit(':').next().unwrap();
    let hosts: String = (0..3)
        .map(|index| {
            let port = port(index % 2);
            format!("Host node{index}\n    HostName 127.0.0.1\n    Port {port}\n")
        })
        .collect();
    let path = setup.path(".ssh/config");
    let ssh_config = fs::read_to_string(&path).unwrap();
    write(&path, &format!("{hosts}{ssh_config}"));
    for (args, connections) in [
        (&["--pdsh-compat", "-w", "node[0,2]", "true"][..], 2),
        (
            &[
                "--pdsh-compat",
                "-w",
                "node[0-2]",
                "-x",
                "node[0,2]",
                "true",
            ],
            1,
        ),
        (&["-H", "node[0,2],node1", "true"], 3),
        (&["-H", "node[0-2]", "--exclude", "node[0,2]", "true"], 1),
        (&["-H", "node[0-2]", "--exclude", "node[0,2", "true"], 0),
    ] {
        let outcome = setup.run(args).await;
        let expected = i32::from(connections == 0);
        assert_eq!(outcome.code, Some(expected), "{args:?}: {outcome}");
        assert_eq!(setup.connections(), connections, "{args:?}: {outcome}");
    }
    let args = ["--pdsh-compat", "-w", "node[0-2]", "-x", "node[0,2]", "-q"];
    let outcome = setup.run(&args).await;
    assert_eq!(outcome.stdout, "node1\n", "{outcome}");
}

/// ssh_config has other addresses for the names that the user types.
#[tokio::test(flavor = "multi_thread")]
async fn hosts_are_left_out_by_their_names_in_ssh_config() {
    let setup = Setup::new().await;
    for options in [
        &["--exclude", "a"][..],
        &["--exclude", "[a]"],
        &["--exclude", "tester@a:*"],
        &["--filter", "b"],
        &["--filter", "[b]"],
    ] {
        let args = [&["-H", "a,b"][..], options, &["true"]].concat();
        let outcome = setup.run(&args).await;
        assert_eq!(outcome.code, Some(0), "{args:?}: {outcome}");
        let events = [0, 1].map(|index| setup.logs[index].lock().unwrap().len());
        assert!(events[0] == 0 && events[1] > 0, "{args:?}: {outcome}");
        setup.connections();
    }
    let outcome = setup.run(&["--pdsh-compat", "-w", "a,b", "-x", "a", "true"]);
    let outcome = outcome.await;
    assert_eq!(outcome.code, Some(0), "{outcome}");
    assert!(setup.logs[0].lock().unwrap().is_empty(), "{outcome}");
    // The address still counts.
    let outcome = setup.run(&["-H", "a,b", "--exclude", "127.0.0.1", "true"]);
    let outcome = outcome.await;
    assert!(
        outcome.stderr.contains("All 2 hosts were excluded"),
        "{outcome}"
    );
}

/// The value may be a secret that is in the wrong variable.
#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_host_of_a_cluster_is_named_by_its_place() {
    let setup = Setup::new().await;
    write(
        &setup.path(HOME_FILE),
        "clusters:\n  web:\n    nodes: [a, '${ADDRESS}']\n",
    );
    for value in ["a:secret", "[secret]", "::1"] {
        let outcome = setup
            .run_with(&[("ADDRESS", value)], &["--cluster", "web", "true"])
            .await;
        assert_eq!(outcome.code, Some(1), "{outcome}");
        assert!(
            outcome.stderr.contains("Cluster 'web', node 2"),
            "{outcome}"
        );
        assert!(outcome.stderr.contains(HOME_FILE), "{outcome}");
        assert!(!outcome.stderr.contains("secret"), "{outcome}");
    }
}
