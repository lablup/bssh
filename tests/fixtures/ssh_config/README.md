# SSH client configuration of common systems

`files_of_common_systems_apply_to_all_hosts` in `tests/strict_host_key_checking_test.rs` runs bssh with each of these. A directory has the layout of the root directory of the system.

The files come from the packages below, or from the installed system for macOS. Comments and blank lines are removed, and no other line is changed.

| Directory | Packages |
|-----------|----------|
| `debian-12` | openssh-client 1:9.2p1-2+deb12u10 |
| `debian-13` | openssh-client 1:10.0p1-7+deb13u4, systemd 257.13-1~deb13u1 |
| `fedora-45` | openssh-clients-10.6p1-1.fc45, crypto-policies-20260713-2.gitc42da77.fc45, systemd-262.2-1.fc45 |
| `macos-27` | OpenSSH_10.6p1 of macOS 27. `crypto.conf` is a link to `crypto/apple.conf` there |
| `opensuse-leap-16.0` | openssh-clients-10.0p2-160000.8.1, crypto-policies-20250714.cd6043a-160000.3.1 |
| `opensuse-tumbleweed` | openssh-clients-10.6p2-2.1, crypto-policies-20250714.cd6043a-9.1 |
| `rhel-8` | openssh-clients-8.0p1-35.el8_10, crypto-policies-20230731-1.git3177e06.el8 |
| `rhel-9` | openssh-clients-9.9p1-17.el9_9, crypto-policies-20260714-1.git65b74f7.el9 |
| `rhel-10` | openssh-clients-9.9p1-34.el10_3, crypto-policies-20260811-1.git4dcd294.el10 |
| `ubuntu-22.04` | openssh-client 1:8.9p1-3ubuntu0.18 |
| `ubuntu-24.04` | openssh-client 1:9.6p1-3ubuntu13.20 |
| `ubuntu-26.04` | openssh-client 1:10.2p1-2ubuntu3.8, systemd 259.9-0ubuntu0.1 |

`macos-27/etc/ssh/ssh_config.d/99-netbird.conf` is not part of macOS. NetBird writes such a file on each of its clients. The names and addresses in it are examples.
