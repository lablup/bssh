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

use std::collections::BTreeSet;

use super::super::SshConfig;
use super::super::parser::accepted_keywords;
use super::*;

/// Options that a jump host gets, with a value that has an effect. The man page
/// lists them as a difference from OpenSSH.
const REACHES: &[(&str, &str)] = &[
    ("addressfamily", "inet"),
    ("batchmode", "yes"),
    ("bindaddress", "127.0.0.2"),
    ("certificatefile", "/given"),
    ("ciphers", "aes256-ctr"),
    ("compression", "yes"),
    ("connectionattempts", "2"),
    ("connecttimeout", "7"),
    ("identitiesonly", "yes"),
    ("identityfile", "/given"),
    ("kexalgorithms", "curve25519-sha256"),
    ("loglevel", "DEBUG"),
    ("macs", "hmac-sha2-512"),
    ("rekeylimit", "4K"),
    ("requiredrsasize", "3072"),
    ("revokedhostkeys", "/given"),
    ("securitykeyprovider", "/given"),
    ("serveralivecountmax", "7"),
    ("serveraliveinterval", "7"),
    ("stricthostkeychecking", "ask"),
    ("stricthostkeychecking", "yes"),
    ("stricthostkeychecking", "true"),
];

/// Options that a jump host does not get.
const DESTINATION_ONLY: &[(&str, &str)] = &[
    ("addkeystoagent", "yes"),
    ("applemultipath", "yes"),
    ("batchmode", "no"),
    ("bindinterface", "given0"),
    ("canonicaldomains", "given.example"),
    ("canonicalizefallbacklocal", "no"),
    ("canonicalizehostname", "yes"),
    ("canonicalizemaxdots", "2"),
    ("canonicalizepermittedcnames", "none"),
    ("casignaturealgorithms", "ssh-ed25519"),
    ("channeltimeout", "session=5m"),
    ("checkhostip", "yes"),
    ("cipher", "given"),
    ("clearallforwardings", "yes"),
    ("controlmaster", "yes"),
    ("controlpath", "/given"),
    ("controlpersist", "yes"),
    ("dynamicforward", "1080"),
    ("enableescapecommandline", "yes"),
    ("enablesshkeysign", "yes"),
    ("escapechar", "none"),
    ("exitonforwardfailure", "yes"),
    ("fallbacktorsh", "yes"),
    ("fingerprinthash", "md5"),
    ("forkafterauthentication", "yes"),
    ("forwardagent", "yes"),
    ("forwardx11", "yes"),
    ("forwardx11timeout", "5"),
    ("forwardx11trusted", "yes"),
    ("gatewayports", "yes"),
    ("globalknownhostsfile", "/given"),
    ("globalknownhostsfile2", "/given"),
    ("gssapiauthentication", "yes"),
    ("gssapiclientidentity", "given"),
    ("gssapidelegatecredentials", "yes"),
    ("gssapikexalgorithms", "given"),
    ("gssapikeyexchange", "yes"),
    ("gssapirenewalforcesrekey", "yes"),
    ("gssapiserveridentity", "given"),
    ("gssapitrustdns", "yes"),
    ("hashknownhosts", "yes"),
    ("hostbasedacceptedalgorithms", "ssh-ed25519"),
    ("hostbasedauthentication", "yes"),
    ("hostkeyalgorithms", "ssh-ed25519"),
    ("hostkeyalias", "given"),
    ("hostname", "given"),
    ("identityagent", "none"),
    ("ignoreunknown", "given"),
    ("ipqos", "ef"),
    ("kbdinteractiveauthentication", "no"),
    ("knownhostscommand", "/given"),
    ("localcommand", "given"),
    ("localforward", "8080 localhost:80"),
    ("logverbose", "given"),
    ("nohostauthenticationforlocalhost", "yes"),
    ("numberofpasswordprompts", "1"),
    ("obscurekeystroketiming", "no"),
    ("passwordauthentication", "no"),
    ("permitlocalcommand", "yes"),
    ("permitremoteopen", "localhost:80"),
    ("port", "2222"),
    ("preferredauthentications", "password"),
    ("protocol", "2"),
    ("protocolkeepalives", "7"),
    ("proxycommand", "given"),
    ("proxyjump", "given"),
    ("proxyusefdpass", "yes"),
    ("pubkeyacceptedalgorithms", "ssh-ed25519"),
    ("pubkeyauthentication", "no"),
    ("refuseconnection", "given"),
    ("remotecommand", "given"),
    ("remoteforward", "8080 localhost:80"),
    ("requesttty", "force"),
    ("requiredrsasize", "1024"),
    ("revokedhostkeys", "none"),
    ("rhostsauthentication", "yes"),
    ("sendenv", "GIVEN"),
    ("sessiontype", "none"),
    ("setenv", "GIVEN=1"),
    ("setuptimeout", "7"),
    ("stdinnull", "yes"),
    ("streamlocalbindmask", "0177"),
    ("streamlocalbindunlink", "yes"),
    ("stricthostkeychecking", "accept-new"),
    ("stricthostkeychecking", "false"),
    ("stricthostkeychecking", "no"),
    ("stricthostkeychecking", "off"),
    ("syslogfacility", "USER"),
    ("tcpkeepalive", "no"),
    ("tunnel", "yes"),
    ("tunneldevice", "any:any"),
    ("updatehostkeys", "yes"),
    ("useblacklistedkeys", "yes"),
    ("usekeychain", "yes"),
    ("useprivilegedport", "yes"),
    ("user", "given"),
    ("tag", "given"),
    ("userknownhostsfile", "/given"),
    ("userknownhostsfile2", "/given"),
    ("useroaming", "yes"),
    ("usersh", "yes"),
    ("verifyhostkeydns", "yes"),
    ("visualhostkey", "yes"),
    ("warnweakcrypto", "yes"),
    ("xauthlocation", "/given"),
];

/// If this fails for a new keyword, decide what `-o` with it means for a jump
/// host. OpenSSH does not give it to a jump host. If it has to get it, add it to
/// [`options_for_jump_host`], `REACHES`, and the lists in the man page and the
/// README. If not, add it to `DESTINATION_ONLY`.
#[test]
fn every_keyword_has_a_decision() {
    let decided: BTreeSet<_> = REACHES
        .iter()
        .chain(DESTINATION_ONLY)
        .map(|(keyword, _)| *keyword)
        .collect();
    let accepted: BTreeSet<_> = accepted_keywords().collect();
    assert_eq!(
        accepted.difference(&decided).collect::<Vec<_>>(),
        Vec::<&&str>::new(),
        "no decision for these keywords"
    );
    assert_eq!(decided, accepted);
}

fn with_options(options: &[&str]) -> SshConfig {
    let mut config = SshConfig::new();
    let options: Vec<_> = options.iter().map(ToString::to_string).collect();
    config.apply_cli_options(&options).expect("valid options");
    config
}

#[test]
fn only_the_listed_options_reach_a_jump_host() {
    // An option without an effect here, so that there is a block to filter.
    let nothing = with_options(&["Port=1"]).find_jump_host_config("host", None);
    for (options, reaches) in [(REACHES, true), (DESTINATION_ONLY, false)] {
        for (keyword, value) in options {
            let option = format!("{keyword} {value}");
            let given = with_options(&[&option]);
            let mut hop = given.find_jump_host_config("host", None);
            // Only jump hosts count what the command line gives them.
            hop.passed_on_identity_files = 0;
            let destination = given.find_host_config("host");
            if reaches {
                assert_eq!(hop, destination, "{option}");
            } else {
                assert_eq!(hop, nothing, "{option}");
            }
            // The keyword is known everywhere, and used on macOS only.
            if *keyword != "usekeychain" || cfg!(target_os = "macos") {
                assert_ne!(destination, nothing, "{option} is not in the block");
            }
        }
    }
}

/// `RequiredRSASize` of the command line can only make a jump host stricter.
#[test]
fn a_larger_rsa_size_of_the_command_line_reaches_a_jump_host() {
    // What the files say, the command line, and the values of the two hosts.
    for (file, given, hop, destination) in [
        (None, None, None, None),
        (None, Some(3072), Some(3072), Some(3072)),
        (None, Some(1024), None, Some(1024)),
        (None, Some(0), None, Some(0)),
        (Some(2048), None, Some(2048), Some(2048)),
        (Some(2048), Some(3072), Some(3072), Some(3072)),
        (Some(2048), Some(1024), Some(2048), Some(1024)),
        (Some(4096), Some(3072), Some(4096), Some(3072)),
    ] {
        let line = file.map_or(String::new(), |size| format!("RequiredRSASize {size}\n"));
        let mut config = SshConfig::parse(&line).unwrap();
        if let Some(size) = given {
            config
                .apply_cli_options(&[format!("RequiredRSASize={size}")])
                .unwrap();
        }
        let found = config.find_jump_host_config("host", None).required_rsa_size;
        assert_eq!(found, hop, "jump host: {file:?}, {given:?}");
        let found = config.find_host_config("host").required_rsa_size;
        assert_eq!(found, destination, "destination: {file:?}, {given:?}");
    }
}

/// An option next to others is decided on its own.
#[test]
fn a_block_with_both_kinds_of_options_is_split() {
    let given = with_options(&[
        "UserKnownHostsFile=/given",
        "Compression=yes",
        "StrictHostKeyChecking=no",
        "StrictHostKeyChecking=yes",
    ]);
    let hop = given.find_jump_host_config("host", None);
    assert_eq!(hop.user_known_hosts_file, None);
    assert_eq!(hop.compression, Some(true));
    // The first value is the one of the command line, also if it is dropped.
    assert_eq!(hop.strict_host_key_checking, None);
}

#[test]
fn host_key_options_of_the_destination_are_known() {
    let of_destination =
        |options: &[&str]| destination_host_key_options(&with_options(options), "host");
    let nothing = DestinationHostKeyOptions {
        jump_host: "host".into(),
        ..Default::default()
    };
    for options in [
        &[][..],
        &["Compression=yes"],
        &["StrictHostKeyChecking=yes"],
        &["KnownHostsCommand=none"],
    ] {
        assert_eq!(of_destination(options), nothing, "{options:?}");
    }
    let found = of_destination(&[
        "UserKnownHostsFile=/a /b",
        "GlobalKnownHostsFile=/c",
        "KnownHostsCommand=/d",
        "StrictHostKeyChecking=no",
    ]);
    let expected = DestinationHostKeyOptions {
        user_known_hosts_file: vec!["/a".into(), "/b".into()],
        global_known_hosts_file: vec!["/c".into()],
        known_hosts_command: true,
        weaker_mode: true,
        ..nothing.clone()
    };
    assert_eq!(found, expected);

    // ssh_config is no option of the command line.
    let config = SshConfig::parse("Host *\n    UserKnownHostsFile /a\n").unwrap();
    assert_eq!(destination_host_key_options(&config, "host"), nothing);
}
