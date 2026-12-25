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

//! Compares the evaluation with `ssh -G` of the system over generated files.
//!
//! It needs an OpenSSH client of version 10.x, so it runs only on request:
//!
//! ```text
//! cargo test --lib openssh_comparison -- --ignored --nocapture
//! ```
//!
//! Nothing connects. `ssh` gets every file with `-F`.

#![cfg(unix)]

use std::path::Path;
use std::process::Command;

use super::*;
use crate::jump::parse_jump_hosts;

/// The lines before the block that is compared.
const PREFIXES: &[&str] = &[
    "",
    "Host alias\n HostName Real.Example\nHost hop\n HostName real.hop\n",
    "Host *\n HostName %h.example\n User conf\n Port 2200\n",
    "Match user given\n User other\n Tag work\nHost hop\n Port 1777\n",
    "HostKeyAlias key\nProxyCommand nc %h %p\nTag home\n",
    "SessionType none\nProxyJump a@last.example:7\nMatch final\n Compression yes\n",
    "CanonicalizeHostname yes\nHost alias\n HostName 127.0.0.1\n",
    "Host real.example\n Port 7\nHost alias\n HostName real.example\nMatch final\n",
];

/// The block, in front of `ServerAliveInterval 7`. `{D}` is the directory.
const BLOCKS: &[&str] = &[
    "Host alias",
    "Host ALIAS",
    "Host real.*",
    "Host alias.example 127.0.0.1",
    "Host * !hop",
    "Match host alias",
    "Match host REAL.EXAMPLE,real.hop",
    "Match !host real.*",
    "Match originalhost hop",
    "Match originalhost ALIAS",
    "Match user given",
    "Match user GIVEN",
    "Match user conf,other",
    "Match !user given",
    "Match user *,!given",
    "Match user ,",
    "Match localuser *",
    "Match !localuser root",
    "Match tagged work",
    "Match tagged \"\"",
    "Match tagged=",
    "Match tagged *",
    "Match tagged home,",
    "Match command \"\"",
    "Match command \"uname *\"",
    "Match command uname",
    "Match !command *",
    "Match sessiontype shell",
    "Match sessiontype exec,none",
    "Match version OpenSSH_10*",
    "Match version OpenSSH_9*",
    "Match !version OpenSSH_9*",
    "Match localnetwork 127.0.0.0/8",
    "Match localnetwork 192.0.2.0/24,127.1",
    "Match localnetwork fe80::/10",
    "Match !localnetwork ::1/128",
    "Match all",
    "Match !all",
    "Match final",
    "Match !final",
    "Match canonical",
    "Match final all",
    "Match final !all",
    "Match !final all",
    "Match host alias all",
    "Match originalhost alias final host real.example",
    "Match final host alias.example",
    "Match exec \"test %h = real.example\"",
    "Match exec \"test %n-%p = hop-1555\"",
    "Match exec \"test %p = 2200\"",
    "Match exec \"test %r = given\"",
    "Match exec \"test %r = %u\"",
    "Match exec \"test %k = %h\"",
    "Match exec \"test %k = key\"",
    "Match exec \"test x%j = x\"",
    "Match exec \"test x%j = xlast.example\"",
    "Match exec \"test x%j = xhop\"",
    "Match exec \"case %C in *[13579bdf]) exit 0;; esac; exit 3\"",
    "Match exec \"test %l != %L.x && test -d %d && test %i -ge 0 && test %% = %%\"",
    "Match !exec \"exit 3\"",
    "Match exec=\"false || true\" user given",
    "Match user nobody exec \"kill -9 $$\"",
    "Match final exec \"test %h = real.example\"",
    "Include {D}/c/%h",
    "Include {D}/c/%n.conf",
    "Include {D}/c/%r-%p",
    "Match originalhost hop\n Include {D}/c/%h {D}/c/%n.conf",
    "Match originalhost hop\n Include {D}/blocks",
    "Host nobody\n Include {D}/final\nHost *\nMatch canonical",
    "Match final\n Include {D}/blocks\nMatch !all",
];

/// Lines that may be wrong.
///
/// An `Include` with an environment variable that is not set is missing here:
/// `ssh` prints an error and goes on without the file, and bssh stops.
const LINES: &[&str] = &[
    "Match",
    "Match host",
    "Match host=",
    "Match host \"\"",
    "Match host alias hop",
    "Match host a user b all",
    "Match all all",
    "Match all \"\"",
    "Match all \"\" x",
    "Match all # x",
    "Match all \"#x\" y",
    "Match all host alias",
    "Match host alias all",
    "Match final canonical all",
    "Match canonical all",
    "Match canonical !all",
    "Match !all all",
    "Match ! host a",
    "Match bogus x",
    "Match user x bogus y",
    "Match tagged",
    "Match tagged=work",
    "Match command",
    "Match sessiontype=shell",
    "Match sessiontype bogus",
    "Match final=1",
    "Match exec \"test %q\"",
    "Match user nobody exec \"test %q\"",
    "Match exec \"test %\"",
    "Match exec \"kill -9 $$\"",
    "Match localnetwork 10/8",
    "Match localnetwork 10.0.0.1/8",
    "Match localnetwork !10.0.0.0/8",
    "Match localnetwork 10.*",
    "Match user nobody localnetwork x",
    "Match localnetwork 10.0.0.0/33",
    "Match localnetwork ::/0",
    "Tag",
    "Tag \"\"",
    "Tag a b",
    "Tag a",
    "Include {D}/bad",
    "Include {D}/%n.bad",
    "Host nobody\nInclude {D}/%n.bad",
    "Include {D}/%q",
    "Include {D}/missing-%h",
];

/// Included files.
const FILES: &[(&str, &str)] = &[
    ("c/real.example", "ServerAliveInterval 11\n"),
    ("c/real.hop", "ServerAliveInterval 12\n"),
    ("c/alias", "Port 13\nHost hop\n ServerAliveInterval 13\n"),
    ("c/alias.example", "ServerAliveInterval 14\n"),
    ("c/hop", "ServerAliveInterval 15\n"),
    ("c/alias.conf", "Match final\n ServerAliveInterval 16\n"),
    ("c/hop.conf", "Match user given\n ServerAliveInterval 17\n"),
    ("c/given-22", "ServerAliveInterval 18\n"),
    ("c/given-1555", "ServerAliveInterval 19\n"),
    ("c/conf-2200", "ServerAliveInterval 20\n"),
    (
        "blocks",
        "Host alias\n ServerAliveInterval 21\nHost real.example\n ServerAliveInterval 22\nMatch host real.hop\n ServerAliveInterval 23\nMatch originalhost hop\n ServerAliveInterval 24\n",
    ),
    ("final", "Match final\n User from-final\n"),
    ("bad", "Port x\n"),
    ("alias.bad", "Port x\n"),
];

/// The options that `ssh` shows without its own changes.
const KEYWORDS: [&str; 5] = [
    "hostname",
    "user",
    "port",
    "serveraliveinterval",
    "compression",
];

type Settings = Option<Vec<String>>;

/// The settings that `ssh -G` prints, or nothing for an error.
fn ask_openssh(config: &Path, arguments: &[String]) -> Settings {
    let output = Command::new("/usr/bin/ssh")
        .args(["-G", "-F"])
        .arg(config)
        .args(arguments)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let value = |keyword: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(keyword)?.strip_prefix(' '))
            .unwrap_or_default()
            .to_ascii_lowercase()
    };
    output
        .status
        .success()
        .then(|| KEYWORDS.map(value).to_vec())
}

/// The same settings of an evaluated host.
fn settings(config: &SshHostConfig, host: &str, user: Option<&str>, port: Option<u16>) -> Settings {
    if config.evaluation_error.is_some() {
        return None;
    }
    let user = user.or(config.user.as_deref());
    Some(vec![
        resolver::effective_hostname(config, host).to_ascii_lowercase(),
        user.unwrap_or_else(|| tokens::default_user())
            .to_ascii_lowercase(),
        port.or(config.port).unwrap_or(22).to_string(),
        config.server_alive_interval.unwrap_or(0).to_string(),
        match config.compression {
            Some(true) => "yes",
            _ => "no",
        }
        .to_string(),
    ])
}

/// A command line: the options for bssh, the same for `ssh`, and the session.
struct Invocation {
    options: &'static [&'static str],
    openssh: &'static [&'static str],
    command: &'static str,
    fixed_type: Option<&'static str>,
}

const INVOCATIONS: [Invocation; 5] = [
    Invocation {
        options: &[],
        openssh: &["alias"],
        command: "",
        fixed_type: None,
    },
    Invocation {
        options: &["User=given", "Tag=work"],
        openssh: &["-l", "given", "-P", "work", "alias", "uname", "-a"],
        command: "uname -a",
        fixed_type: None,
    },
    Invocation {
        options: &["User=given", "Port=1555", "ProxyJump=x@y:2,z@last.example"],
        openssh: &[
            "-l",
            "given",
            "-p",
            "1555",
            "-J",
            "x@y:2,z@last.example",
            "alias",
        ],
        command: "",
        fixed_type: None,
    },
    Invocation {
        options: &["User=GIVEN"],
        openssh: &["-l", "GIVEN", "-W", "x:1", "alias"],
        command: "",
        fixed_type: Some("none"),
    },
    Invocation {
        options: &[],
        openssh: &["-P", "", "alias"],
        command: "",
        fixed_type: None,
    },
];

/// Chains of jump hosts.
const CHAINS: [&str; 3] = ["hop", "given@hop:1555", "alias,given@hop:1555"];

fn write(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Comparison {
    cases: usize,
    differences: Vec<String>,
}

fn compare(directory: &Path, index: usize, content: &str) -> Comparison {
    let path = directory.join(format!("config-{index}"));
    write(&path, content);
    let loaded = SshConfig::read_file(&path);
    let mut comparison = Comparison {
        cases: 0,
        differences: Vec::new(),
    };
    let mut check = |what: String, bssh: Settings, openssh: Settings| {
        comparison.cases += 1;
        if bssh != openssh {
            comparison.differences.push(format!(
                "{what}\n{content}\n  bssh {bssh:?}\n  ssh  {openssh:?}"
            ));
        }
    };
    let strings = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();

    for invocation in &INVOCATIONS {
        let bssh = loaded.as_ref().ok().and_then(|config| {
            let mut config = config.for_new_run();
            config
                .apply_cli_options(&strings(invocation.options))
                .unwrap();
            config.set_session(SessionContext {
                command: invocation.command.into(),
                fixed_type: invocation.fixed_type,
                has_empty_tag: invocation.openssh.contains(&"-P")
                    && !invocation.options.iter().any(|o| o.starts_with("Tag")),
                ..Default::default()
            });
            settings(&config.find_host_config("alias"), "alias", None, None)
        });
        let openssh = ask_openssh(&path, &strings(invocation.openssh));
        check(format!("{:?}", invocation.openssh), bssh, openssh);
    }
    for chain in CHAINS {
        let hops = parse_jump_hosts(chain).unwrap();
        for (index, full_hop) in Hop::list(&hops).iter().enumerate() {
            let hop = &full_hop.jump_host;
            let bssh = loaded.as_ref().ok().and_then(|config| {
                let mut config = config.for_new_run();
                // These mean the destination.
                let options = strings(&["User=wrong", "Port=9", "Tag=work"]);
                config.apply_cli_options(&options).unwrap();
                let (found, _) = config.resolve_hop(full_hop);
                settings(&found, &hop.host, hop.user.as_deref(), hop.port)
            });
            // As `ssh` starts it for `-J`.
            let mut arguments = Vec::new();
            if let Some(user) = &hop.user {
                arguments.extend(["-l".to_string(), user.clone()]);
            }
            if let Some(port) = hop.port {
                arguments.extend(["-p".to_string(), port.to_string()]);
            }
            if full_hop.previous.is_some() {
                let before: Vec<_> = hops[..index]
                    .iter()
                    .map(JumpHost::to_connection_string)
                    .collect();
                arguments.extend(["-J".to_string(), before.join(",")]);
            }
            arguments.extend(strings(&["-W", "[target]:22", &hop.host]));
            let openssh = ask_openssh(&path, &arguments);
            check(format!("{arguments:?}"), bssh, openssh);
        }
    }
    comparison
}

#[test]
#[ignore = "needs an OpenSSH client of version 10"]
fn openssh_comparison() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir(directory.path().join("c")).unwrap();
    for (name, content) in FILES {
        write(&directory.path().join(name), content);
    }
    let place = |text: &str| text.replace("{D}", &directory.path().to_string_lossy());
    let mut contents = Vec::new();
    for prefix in PREFIXES {
        for block in BLOCKS {
            contents.push(place(&format!("{prefix}{block}\n ServerAliveInterval 7\n")));
        }
    }
    for line in LINES {
        contents.push(place(&format!("{line}\n ServerAliveInterval 7\n")));
    }

    let next = std::sync::atomic::AtomicUsize::new(0);
    let found = std::sync::Mutex::new((0, Vec::new()));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some((index, content)) = {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    contents.get(index).map(|content| (index, content))
                } {
                    let comparison = compare(directory.path(), index, content);
                    let mut found = found.lock().unwrap();
                    found.0 += comparison.cases;
                    found.1.extend(comparison.differences);
                }
            });
        }
    });
    let (cases, differences) = found.into_inner().unwrap();
    println!(
        "{} files, {cases} cases, {} differences",
        contents.len(),
        differences.len()
    );
    assert!(differences.is_empty(), "{}", differences.join("\n\n"));
}

/// Runs with the same path share a connection, so it must be the one of OpenSSH.
#[test]
#[ignore = "needs an OpenSSH client of version 10"]
fn openssh_comparison_of_control_paths() {
    const JUMPS: [&str; 13] = [
        "",
        "none",
        "hop",
        "HOP.Example",
        "user@hop",
        "hop:2222",
        "user@hop:2222",
        "ssh://user@hop:2222",
        "first,hop",
        "hop,first",
        "a@first:1,ssh://b@hop:2",
        "[2001:db8::1]:22",
        "first,user@[::1]",
    ];
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config");
    let mut differences = Vec::new();
    for content in [
        "",
        "Host alias\n HostName Real.Example\n User conf\n Port 2200\n",
        "Host alias\n HostName ::1\n HostKeyAlias key\n",
        "Host alias\n ProxyJump u@last.example:7\n",
        "Host alias\n ProxyJump none\n ProxyCommand nc %h %p\n",
        "Host alias\n HostName real\nMatch final host real\n User final\n",
    ] {
        write(&path, content);
        for jump in JUMPS {
            for host in ["alias", "ALIAS", "192.0.2.1"] {
                let mut options = vec!["ControlPath=/s/%C/%h/%j/%k/%n/%p/%r".to_string()];
                if !jump.is_empty() {
                    options.push(format!("ProxyJump={jump}"));
                }
                let mut config = SshConfig::read_file(&path).unwrap();
                config.apply_cli_options(&options).unwrap();
                let found = config.find_host_config(host);
                let bssh = render_resolved_config(host, &found).unwrap();
                let mut ssh = Command::new("/usr/bin/ssh");
                ssh.args(["-G", "-F"]).arg(&path);
                for option in &options {
                    ssh.args(["-o", option]);
                }
                let ssh = ssh.arg(host).output().unwrap();
                let ssh = String::from_utf8_lossy(&ssh.stdout);
                let path = |text: &str| {
                    let mut lines = text.lines();
                    let line = lines.find(|line| line.starts_with("controlpath "));
                    line.unwrap_or_default().to_string()
                };
                if path(&bssh) != path(&ssh) || path(&ssh).is_empty() {
                    differences.push(format!(
                        "{content:?} {jump:?} {host}\n  bssh {}\n  ssh  {}",
                        path(&bssh),
                        path(&ssh)
                    ));
                }
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
