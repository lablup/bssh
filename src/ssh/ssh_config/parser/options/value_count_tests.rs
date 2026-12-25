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

//! How many values each keyword takes.

use super::support::ACCEPTED_KEYWORDS;
use crate::ssh::ssh_config::SshConfig;

const ANY: usize = usize::MAX;

/// Read by hand from `process_config_line_depth` in readconf.c of OpenSSH
/// 10.3p1: how often it calls `argv_next` for the keyword before it refuses the
/// rest of the line, and values to try. `ANY` stands for a loop, for a command
/// line, and for options that it ignores as a whole.
///
/// GSSAPI is part of the common builds, and others ignore its options.
/// `UseKeychain` is only in the version of Apple, where it is a flag. The end of
/// the list has the additions of distributions, tried with their clients.
const READCONF: &[(&str, usize, &str)] = &[
    ("hostname", 1, "host.example other"),
    ("user", 1, "name other"),
    ("port", 1, "22 23"),
    ("tag", 1, "one two"),
    ("refuseconnection", ANY, "use another host"),
    ("identityfile", 1, "/tmp/a /tmp/b"),
    ("identitiesonly", 1, "yes no"),
    ("addkeystoagent", 2, "confirm 5m 6m"),
    ("identityagent", 1, "/tmp/a /tmp/b"),
    ("pubkeyacceptedalgorithms", 1, "ssh-ed25519 rsa-sha2-256"),
    ("pubkeyacceptedkeytypes", 1, "ssh-ed25519 rsa-sha2-256"),
    ("certificatefile", 1, "/tmp/a /tmp/b"),
    ("pubkeyauthentication", 1, "yes no"),
    ("passwordauthentication", 1, "yes no"),
    ("kbdinteractiveauthentication", 1, "yes no"),
    ("challengeresponseauthentication", 1, "yes no"),
    ("gssapiauthentication", 1, "yes no"),
    ("gssapidelegatecredentials", 1, "yes no"),
    ("preferredauthentications", 1, "publickey password"),
    ("hostbasedauthentication", 1, "yes no"),
    ("hostbasedacceptedalgorithms", 1, "ssh-ed25519 rsa-sha2-256"),
    ("hostbasedkeytypes", 1, "ssh-ed25519 rsa-sha2-256"),
    ("numberofpasswordprompts", 1, "1 2"),
    ("enablesshkeysign", 1, "yes no"),
    ("usekeychain", 1, "yes no"),
    ("stricthostkeychecking", 1, "yes no"),
    ("userknownhostsfile", ANY, "/tmp/a /tmp/b /tmp/c"),
    ("globalknownhostsfile", ANY, "/tmp/a /tmp/b /tmp/c"),
    ("hostkeyalgorithms", 1, "ssh-ed25519 rsa-sha2-256"),
    ("kexalgorithms", 1, "curve25519-sha256 ecdh-sha2-nistp256"),
    ("ciphers", 1, "aes128-ctr aes256-ctr"),
    ("macs", 1, "hmac-sha2-256 hmac-sha2-512"),
    ("casignaturealgorithms", 1, "ssh-ed25519 rsa-sha2-256"),
    ("nohostauthenticationforlocalhost", 1, "yes no"),
    ("hashknownhosts", 1, "yes no"),
    ("checkhostip", 1, "yes no"),
    ("visualhostkey", 1, "yes no"),
    ("hostkeyalias", 1, "a b"),
    ("verifyhostkeydns", 1, "yes no"),
    ("updatehostkeys", 1, "yes no"),
    ("requiredrsasize", 1, "2048 3072"),
    ("fingerprinthash", 1, "sha256 md5"),
    ("forwardagent", 1, "yes no"),
    ("forwardx11", 1, "yes no"),
    ("localforward", 2, "8080 localhost:80 x"),
    ("remoteforward", 2, "8080 localhost:80 x"),
    ("dynamicforward", 1, "1080 1081"),
    ("gatewayports", 1, "yes no"),
    ("exitonforwardfailure", 1, "yes no"),
    ("permitremoteopen", ANY, "a:1 b:2 c:3"),
    ("clearallforwardings", 1, "yes no"),
    ("forwardx11timeout", 1, "1m 2m"),
    ("forwardx11trusted", 1, "yes no"),
    ("serveraliveinterval", 1, "1 2"),
    ("serveralivecountmax", 1, "1 2"),
    ("connecttimeout", 1, "1 2"),
    ("connectionattempts", 1, "1 2"),
    ("batchmode", 1, "yes no"),
    ("compression", 1, "yes no"),
    ("tcpkeepalive", 1, "yes no"),
    ("addressfamily", 1, "any inet"),
    ("bindaddress", 1, "127.0.0.1 ::1"),
    ("bindinterface", 1, "lo eth0"),
    ("ipqos", 2, "af21 cs1 cs2"),
    ("rekeylimit", 2, "1G 1h 2h"),
    ("proxyjump", ANY, "a, b, c"),
    ("proxycommand", ANY, "nc %h %p"),
    ("proxyusefdpass", 1, "no yes"),
    ("controlmaster", 1, "yes no"),
    ("controlpath", 1, "/tmp/a /tmp/b"),
    ("controlpersist", 1, "yes no"),
    ("sendenv", ANY, "A B C"),
    ("setenv", ANY, "A=1 B=2 C=3"),
    ("requesttty", 1, "yes no"),
    ("escapechar", 1, "~ !"),
    ("loglevel", 1, "INFO DEBUG"),
    ("syslogfacility", 1, "USER AUTH"),
    ("protocol", ANY, "2 1 3"),
    ("permitlocalcommand", 1, "yes no"),
    ("localcommand", ANY, "echo a b"),
    ("remotecommand", ANY, "echo a b"),
    ("knownhostscommand", ANY, "/bin/echo a b"),
    ("forkafterauthentication", 1, "yes no"),
    ("sessiontype", 1, "none default"),
    ("stdinnull", 1, "yes no"),
    ("cipher", ANY, "a b c"),
    ("fallbacktorsh", ANY, "a b c"),
    ("globalknownhostsfile2", ANY, "a b c"),
    ("rhostsauthentication", ANY, "a b c"),
    ("securitykeyprovider", 1, "internal none"),
    ("userknownhostsfile2", ANY, "a b c"),
    ("useroaming", ANY, "a b c"),
    ("usersh", ANY, "a b c"),
    ("useprivilegedport", ANY, "a b c"),
    ("tunneldevice", 1, "1:1 2:2"),
    ("canonicalizefallbacklocal", 1, "yes no"),
    ("canonicalizehostname", 1, "yes no"),
    ("canonicalizemaxdots", 1, "1 2"),
    ("canonicaldomains", ANY, "a.example b.example c.example"),
    ("canonicalizepermittedcnames", ANY, "a:b c:d e:f"),
    (
        "channeltimeout",
        ANY,
        "agent-connection=1m session=2m x11-connection=1m",
    ),
    ("enableescapecommandline", 1, "yes no"),
    ("logverbose", ANY, "a.c:1 b.c:2 c.c:3"),
    ("obscurekeystroketiming", 1, "yes no"),
    ("streamlocalbindunlink", 1, "yes no"),
    ("streamlocalbindmask", 1, "0177 0077"),
    ("tunnel", 1, "yes no"),
    ("warnweakcrypto", 1, "yes no"),
    ("xauthlocation", 1, "/tmp/a /tmp/b"),
    ("revokedhostkeys", ANY, "/tmp/a /tmp/b /tmp/c"),
    ("ignoreunknown", 1, "a b"),
    ("gssapikeyexchange", 1, "yes no"),
    ("gssapikexalgorithms", 1, "gss-gex-sha1- gss-group14-sha1-"),
    ("gssapiclientidentity", 1, "a b"),
    ("gssapiserveridentity", 1, "a b"),
    ("gssapirenewalforcesrekey", 1, "yes no"),
    ("gssapitrustdns", 1, "yes no"),
    ("rsaminsize", 1, "2048 3072"),
    ("protocolkeepalives", 1, "1 2"),
    ("setuptimeout", 1, "1 2"),
    ("useblacklistedkeys", ANY, "a b c"),
    ("applemultipath", 1, "yes no"),
];

/// The keywords for which OpenSSH 10.3p1 accepts `keyword ""`.
const MAY_BE_EMPTY: &[&str] = &[
    "proxyjump",
    "proxycommand",
    "protocol",
    "localcommand",
    "remotecommand",
    "knownhostscommand",
    "cipher",
    "fallbacktorsh",
    "globalknownhostsfile2",
    "rhostsauthentication",
    "userknownhostsfile2",
    "useroaming",
    "usersh",
    "useprivilegedport",
    "useblacklistedkeys",
];

fn parse_file(line: &str) -> Result<(), String> {
    SshConfig::parse(&format!("Host *\n    {line}\n"))
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
}

fn parse_option(option: String) -> Result<(), String> {
    SshConfig::new()
        .apply_cli_options(&["BatchMode=yes".to_string(), option])
        .map_err(|error| format!("{error:#}"))
}

#[test]
fn every_keyword_takes_as_many_values_as_in_openssh() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let known: Vec<_> = ACCEPTED_KEYWORDS.iter().map(|entry| entry.0).collect();
    let mut listed: Vec<_> = READCONF.iter().map(|entry| entry.0).collect();
    for keyword in known {
        let position = listed.iter().position(|listed| *listed == keyword);
        listed.swap_remove(position.unwrap_or_else(|| panic!("{keyword} is not listed")));
    }
    assert!(listed.is_empty(), "unknown: {listed:?}");

    let mut wrong = Vec::new();
    for (keyword, limit, values) in READCONF {
        let values: Vec<_> = values.split(' ').collect();
        for count in 1..=values.len() {
            if *keyword == "localforward" && count == 1 {
                // Needs both values, see below.
                continue;
            }
            let values = values[..count].join(" ");
            for separator in [" ", "=", " = "] {
                let line = format!("{keyword}{separator}{values}");
                for (result, location) in [
                    (parse_file(&line), "line 2"),
                    (parse_option(line.clone()), "-o option #2"),
                ] {
                    let is_expected = match &result {
                        Ok(()) => count <= *limit,
                        Err(error) => {
                            let extra = format!(
                                "keyword {keyword} extra arguments at end of line at {location}"
                            );
                            count > *limit && error.contains(&extra)
                        }
                    };
                    if !is_expected {
                        wrong.push(format!("{line} ({location}): {result:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_empty_value_is_refused_where_openssh_refuses_it() {
    let _home_lock = crate::test_helpers::EnvGuard::lock_home();
    let mut wrong = Vec::new();
    for (keyword, limit, values) in READCONF {
        if MAY_BE_EMPTY.contains(keyword) {
            // Whether bssh has a use for the value is not checked here.
            continue;
        }
        let first = values.split(' ').next().unwrap();
        let mut lines = vec![format!("{keyword} \"\""), format!("{keyword}=\"\"")];
        if *limit > 1 {
            lines.push(format!("{keyword} {first} \"\""));
        }
        for line in lines {
            for (result, location) in [
                (parse_file(&line), "line 2"),
                (parse_option(line.clone()), "-o option #2"),
            ] {
                let expected =
                    format!("keyword {keyword} requires a value that is not empty at {location}");
                if !result
                    .as_ref()
                    .is_err_and(|error| error.contains(&expected))
                {
                    wrong.push(format!("{line} ({location}): {result:?}"));
                }
            }
        }
    }
    for line in [
        "Host \"\"",
        "Host a \"\"",
        "Match host \"\"",
        "Match user \"\"",
    ] {
        if SshConfig::parse(&format!("{line}\n    Port 1\n")).is_ok() {
            wrong.push(line.to_string());
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The form with colons only belongs to `-L` and `-R`.
#[test]
fn a_forwarding_needs_its_target_as_a_second_value() {
    for (line, is_valid) in [
        ("LocalForward 8080:localhost:80", false),
        ("LocalForward \"8080 localhost:80\"", false),
        ("LocalForward 8080", false),
        ("LocalForward 8080 localhost:80", true),
        ("LocalForward /run/a /run/b", true),
        ("RemoteForward 8080:localhost:80", false),
        ("RemoteForward 127.0.0.1:8080:localhost:80", false),
        ("RemoteForward /run/a:/run/b", false),
        ("RemoteForward 8080 localhost:80", true),
        // These open a SOCKS proxy on the server.
        ("RemoteForward 8080", true),
        ("RemoteForward [::1]:8080", true),
        ("RemoteForward /run/a", true),
    ] {
        assert_eq!(parse_file(line).is_ok(), is_valid, "{line}");
        assert_eq!(parse_option(line.to_string()).is_ok(), is_valid, "{line}");
        let assigned = line.replacen(' ', "=", 1);
        assert_eq!(parse_option(assigned).is_ok(), is_valid, "{line}");
    }
}

#[test]
fn quotes_and_comments_do_not_count_as_values() {
    for line in [
        r#"IdentityAgent "/tmp/a b""#,
        r#"IdentityAgent = "/tmp/a b" # comment"#,
        r"IdentityAgent /tmp/a\ b",
        "HostKeyAlias a # b c",
        "HostKeyAlias a \t",
        "Ciphers=aes128-ctr,aes256-ctr",
        "PreferredAuthentications = publickey,password # comment",
    ] {
        assert_eq!(parse_file(line), Ok(()), "{line}");
        assert_eq!(parse_option(line.to_string()), Ok(()), "{line}");
    }
    let config = SshConfig::parse("Host *\n    IdentityAgent \"/tmp/a b\" # c\n").unwrap();
    let agent = config.find_host_config("node").identity_agent;
    assert_eq!(agent.as_deref(), Some("/tmp/a b"));
}

#[test]
fn a_list_with_spaces_after_the_commas_is_refused() {
    for line in [
        "Ciphers=aes128-ctr, aes256-ctr",
        "Ciphers aes128-ctr, aes256-ctr",
        "PreferredAuthentications=publickey, password",
    ] {
        assert!(parse_file(line).unwrap_err().contains("extra arguments"));
    }
}

#[test]
fn unknown_keywords_may_have_any_number_of_values() {
    assert_eq!(parse_file("SomethingNew a b c"), Ok(()));
    let ignored = "IgnoreUnknown Some*\n    SomethingNew a b c";
    assert_eq!(parse_file(ignored), Ok(()));
}

/// Also in a block that does not apply, as in OpenSSH.
#[test]
fn a_line_in_another_block_is_checked() {
    let config = "Host other\n    HostName a b\nHost node\n    Port 1\n";
    let error = format!("{:#}", SshConfig::parse(config).unwrap_err());
    assert!(
        error.contains("keyword hostname extra arguments at end of line at line 2"),
        "{error}"
    );
}
