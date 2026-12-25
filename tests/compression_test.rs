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

//! `-C` and `Compression` with the `sshd` of the system and `bssh-server`,
//! measured by the bytes on the wire.

#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;

#[path = "common/bssh_server.rs"]
#[allow(dead_code)]
mod bssh_server;
#[path = "common/control_master.rs"]
mod control_master;
#[path = "common/terminal.rs"]
mod terminal;
#[path = "common/unused_port.rs"]
#[allow(dead_code)]
mod unused_port;

use control_master::{Setup, run, stderr, wait_until};
use terminal::Workspace;

const DELAYED: &str = "zlib@openssh.com";

/// Passes connections on to a port of this machine, and counts.
struct Relay {
    port: u16,
    connections: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
}

impl Relay {
    fn start(target: u16) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(AtomicUsize::new(0));
        let counters = (Arc::clone(&connections), Arc::clone(&bytes));
        // Ends with the test.
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let client = client.unwrap();
                counters.0.fetch_add(1, Ordering::SeqCst);
                let Ok(server) = TcpStream::connect((Ipv4Addr::LOCALHOST, target)) else {
                    continue;
                };
                let copies = [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ];
                for (from, to) in copies {
                    let bytes = Arc::clone(&counters.1);
                    std::thread::spawn(move || pass_on(from, to, &bytes));
                }
            }
        });
        Self {
            port,
            connections,
            bytes,
        }
    }

    /// The bytes since the last call.
    fn take(&self) -> usize {
        self.bytes.swap(0, Ordering::SeqCst)
    }
}

fn pass_on(mut from: TcpStream, mut to: TcpStream, bytes: &AtomicUsize) {
    let mut buffer = vec![0; 65536];
    while let Ok(read @ 1..) = from.read(&mut buffer) {
        // Before the receiver can act on them.
        bytes.fetch_add(read, Ordering::SeqCst);
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// Text with random parts. Linux needs 20% of the bytes for it, and the zlib of
/// macOS 65%.
fn content() -> Vec<u8> {
    (0..1500_u32)
        .flat_map(|index| {
            let mut block = format!("line {index} of the text\n")
                .repeat(60)
                .into_bytes();
            block.extend(rand::random_iter::<u8>().take(300));
            block
        })
        .collect()
}

/// `sshd` with and without compression, each behind a relay.
struct Servers {
    setup: Setup,
    offers: Relay,
    refuses: Relay,
}

impl Servers {
    fn start() -> Option<Self> {
        let mut setup = Setup::without_master()?;
        let mut start = |name, compression| {
            let settings = format!(
                "Compression {compression}\nSubsystem sftp internal-sftp\nLogLevel DEBUG1\n"
            );
            Relay::start(setup.start_server_with(name, &settings))
        };
        let offers = start("offers", "delayed");
        let refuses = start("refuses", "no");
        let servers = Self {
            setup,
            offers,
            refuses,
        };
        servers.configure("");
        servers.work().write_private("content", "");
        std::fs::write(servers.work().root.join("content"), content()).unwrap();
        Some(servers)
    }

    fn work(&self) -> &Workspace {
        &self.setup.work
    }

    fn configure(&self, extra: &str) {
        self.work().config(
            &[("offers", self.offers.port), ("refuses", self.refuses.port)],
            "",
        );
        let path = self.work().root.join("ssh_config");
        let hosts = std::fs::read_to_string(&path).unwrap();
        let user = whoami::username().unwrap();
        let identity = self.setup.path("id");
        self.work().write_private(
            "ssh_config",
            &format!("Host *\n    User {user}\n    IdentityFile {identity}\n{extra}\n{hosts}"),
        );
    }

    async fn run(&self, args: &[&str]) -> Output {
        run(self.work().command(args), "").await
    }
}

/// A run that prints `content`, and the bytes on the wire for it.
async fn print(servers: &Servers, relay: &Relay, args: &[&str]) -> (usize, Output) {
    let command = format!("cat {}", servers.setup.path("content"));
    relay.take();
    let output = servers.run(&[args, &[command.as_str()]].concat()).await;
    let bytes = relay.take();
    let expected = std::fs::read(servers.work().root.join("content")).unwrap();
    assert!(output.status.success(), "{args:?}: {}", stderr(&output));
    assert!(output.stdout == expected, "{args:?}: other output");
    (bytes, output)
}

#[tokio::test(flavor = "multi_thread")]
async fn compression_reduces_the_bytes_only_if_it_is_asked_for() {
    let Some(servers) = Servers::start() else {
        return;
    };
    let size = content().len();

    let (plain, output) = print(&servers, &servers.offers, &["offers"]).await;
    assert!(plain > size, "{plain} of {size}");
    assert!(!stderr(&output).contains("ompression"), "{output:?}");

    for (args, times) in [
        (&["-C", "offers"][..], 1),
        (&["-o", "Compression=yes", "offers"], 1),
        // As in OpenSSH.
        (&["-o", "Compression=no", "-C", "offers"], 1),
        (&["-C", "-o", "RekeyLimit=256K", "offers"], 1),
        // Both connections go through the relay.
        (&["-C", "-J", "offers", "offers"], 2),
    ] {
        let (bytes, output) = print(&servers, &servers.offers, args).await;
        let size = size * times;
        assert!(bytes < size * 3 / 4, "{args:?}: {bytes} of {size}");
        assert!(!stderr(&output).contains("ompression"), "{output:?}");
    }
    // Compression before the login is not used.
    let log = std::fs::read_to_string(servers.setup.path("offers_log")).unwrap();
    assert!(log.contains(&format!("compression: {DELAYED}")), "{log}");
    assert!(!log.contains("compression: zlib "), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn input_and_files_are_compressed_across_key_exchanges() {
    let Some(servers) = Servers::start() else {
        return;
    };
    let expected = content().len();
    let source = servers.setup.path("content");
    let received = servers.setup.path("received");
    let downloads = servers.work().root.join("downloads");
    std::fs::create_dir(&downloads).unwrap();
    let is_right = |path: &std::path::Path| {
        std::fs::read(path).unwrap() == std::fs::read(servers.setup.path("content")).unwrap()
    };

    let mut command = servers
        .work()
        .command(&["-C", "-vv", "-o", "RekeyLimit=256K", "offers"]);
    command.arg(format!("cat > {received}"));
    command.stdin(std::fs::File::open(&source).unwrap());
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(is_right(received.as_ref()));
    let exchanges = stderr(&output).matches("SSH2_MSG_NEWKEYS").count();
    assert!(exchanges >= 2, "{exchanges}: {}", stderr(&output));
    let bytes = servers.offers.take();
    assert!(bytes < expected * 3 / 4, "{bytes} of {expected}");

    let limit = ["-C", "-o", "RekeyLimit=256K", "-H", "offers"];
    let output = servers
        .run(&[&limit[..], &["upload", &source, &received]].concat())
        .await;
    assert!(output.status.success(), "{output:?}");
    assert!(is_right(received.as_ref()));
    let bytes = servers.offers.take();
    assert!(bytes < expected * 3 / 4, "{bytes} of {expected}");

    let target = format!("{}/", downloads.display());
    let output = servers
        .run(&[&limit[..], &["download", &source, &target]].concat())
        .await;
    assert!(output.status.success(), "{output:?}");
    let files: Vec<_> = std::fs::read_dir(&downloads).unwrap().collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let file = files[0].as_ref().unwrap().path();
    let file = if file.is_dir() {
        file.join("content")
    } else {
        file
    };
    assert!(is_right(&file));
    let bytes = servers.offers.take();
    assert!(bytes < expected * 3 / 4, "{bytes} of {expected}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_master_and_its_forwarding_are_compressed() {
    let Some(servers) = Servers::start() else {
        return;
    };
    // `Setup` ends the master of this host.
    let config = servers.work().root.join("ssh_config");
    let hosts = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, hosts.replace("Host offers", "Host here")).unwrap();
    let size = content().len();

    // A service that is reached through the connection.
    let service = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let service_port = service.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for client in service.incoming() {
            let _ = client.unwrap().write_all(&content());
        }
    });
    let forward = unused_port::unused_port();
    servers
        .setup
        .start_master(
            &[
                "-C",
                "-M",
                "-L",
                &format!("{forward}:127.0.0.1:{service_port}"),
            ],
            &[],
        )
        .await;

    let socket = servers.setup.socket();
    let (bytes, _) = print(&servers, &servers.offers, &["-S", &socket, "here"]).await;
    assert!(bytes < size * 3 / 4, "{bytes} of {size}");
    assert_eq!(servers.offers.connections.load(Ordering::SeqCst), 1);

    let mut received = Vec::new();
    wait_until(|| TcpStream::connect((Ipv4Addr::LOCALHOST, forward)).is_ok());
    // What the connection of the check above transfers is not counted twice.
    TcpStream::connect((Ipv4Addr::LOCALHOST, forward))
        .unwrap()
        .read_to_end(&mut received)
        .unwrap();
    assert_eq!(received.len(), size);
    let bytes = servers.offers.take();
    assert!(bytes < size * 3 / 2, "{bytes} for two times {size}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_compression_is_reported_for_the_flag() {
    let Some(servers) = Servers::start() else {
        return;
    };
    let warning_for = |port: u16| {
        format!(
            "Warning: [127.0.0.1]:{port} does not offer compression (zlib@openssh.com), so this connection is not compressed\n"
        )
    };
    let warning = warning_for(servers.refuses.port);
    let shown = |output: &Output| {
        stderr(output)
            .split_inclusive('\n')
            .filter(|line| line.contains("ompression"))
            .collect::<String>()
    };

    for (args, expected) in [
        (&["-C", "refuses"][..], warning.as_str()),
        // Several key exchanges, one warning.
        (&["-C", "-o", "RekeyLimit=256K", "refuses"], &warning),
        (&["-C", "-q", "refuses"], ""),
        (&["-o", "Compression=yes", "refuses"], ""),
        (&["refuses"], ""),
    ] {
        let (_, output) = print(&servers, &servers.refuses, args).await;
        assert_eq!(shown(&output), expected, "{args:?}");
    }

    let (_, output) = print(&servers, &servers.offers, &["-C", "-v", "offers"]).await;
    let line = shown(&output);
    assert!(
        line.contains(&format!(
            "[127.0.0.1]:{}: {DELAYED} to the server, {DELAYED} from the server",
            servers.offers.port
        )),
        "{line}"
    );

    // Each host has a warning of its own, also at the same address.
    let again = Relay::start(servers.refuses.port);
    let path = servers.work().root.join("ssh_config");
    let hosts = std::fs::read_to_string(&path).unwrap();
    let more = format!(
        "Host again\n    HostName 127.0.0.1\n    Port {}\n",
        again.port
    );
    std::fs::write(&path, hosts + &more).unwrap();
    let output = servers
        .run(&["-C", "-H", "refuses,again,offers", "true"])
        .await;
    let text = shown(&output);
    let mut lines: Vec<_> = text.split_inclusive('\n').collect();
    lines.sort_unstable();
    let mut expected = [&warning, &warning_for(again.port)];
    expected.sort_unstable();
    assert_eq!(lines, expected);
}

/// `bssh-server` offers compression only with `server.compression`.
#[tokio::test(flavor = "multi_thread")]
async fn bssh_server_with_compression_works_with_the_client() {
    let server = bssh_server::Server::start(json!({ "server": { "compression": true } }));
    let relay = Relay::start(server.address.port());
    let work = Workspace::new();
    work.config(&[("server", relay.port)], "");
    let path = server.files.path("content");
    std::fs::write(&path, content()).unwrap();
    let size = content().len();
    let run = |options: &[&str]| {
        let mut command: Command = work.command(options);
        command
            .arg("-i")
            .arg(server.files.path("id"))
            .args([
                "server",
                &format!("cat {0}; cat > {0}.copy", path.display()),
            ])
            .stdin(Stdio::from(std::fs::File::open(&path).unwrap()));
        relay.take();
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(output.stdout == std::fs::read(&path).unwrap());
        let copy = path.with_extension("copy");
        assert!(std::fs::read(copy).unwrap() == std::fs::read(&path).unwrap());
        relay.take()
    };

    assert!(run(&[]) > size * 2);
    for options in [&["-C"][..], &["-C", "-o", "RekeyLimit=256K"]] {
        let bytes = run(options);
        assert!(bytes < size, "{options:?}: {bytes} for two times {size}");
    }
}

/// A server must not be able to fill the memory with a few small packets. This
/// is in russh, and has to stay there.
#[test]
fn one_packet_expands_only_to_a_limit() {
    use russh::compression::{Compress, Compression, Decompress};

    let mut packer = Compress::None;
    Compression::ZlibOpenSSH.init_compress(&mut packer);
    let mut bomb = Vec::new();
    let expanded = vec![0; 64 << 20];
    packer.compress_into(&expanded, &mut bomb, 0).unwrap();
    assert!(bomb.len() < 512 << 10, "{}", bomb.len());

    let mut unpacker = Decompress::None;
    Compression::ZlibOpenSSH.init_decompress(&mut unpacker);
    let mut output = Vec::new();
    unpacker.decompress(&bomb, &mut output).unwrap_err();
    assert!(output.capacity() <= 1 << 20, "{}", output.capacity());
}
