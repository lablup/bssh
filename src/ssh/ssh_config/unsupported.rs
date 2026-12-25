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

//! Warnings for accepted options that have no runtime behavior.
//!
//! These are reported for the configuration resolved for one host, not while
//! parsing: at parse time it is unknown which `Host` and `Match` blocks apply,
//! and a multi-host configuration is parsed once for all of its hosts.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};

use super::SshHostConfig;

/// Canonical keywords already reported by this process.
static REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Warn about every option in effect for one resolved host whose runtime
/// behavior bssh does not implement. Each keyword is reported once per process.
pub fn warn_unsupported_options(resolved: &SshHostConfig) {
    let warnings = {
        let mut reported = REPORTED.lock().unwrap_or_else(PoisonError::into_inner);
        new_warnings(resolved, &mut reported)
    };
    for (keyword, warning) in warnings {
        if keyword == "gssapiauthentication" {
            // The system-wide file of most Linux distributions sets it, and
            // the other authentication methods remain. OpenSSH without GSSAPI
            // reports it with -v only, too.
            tracing::info!("{warning}");
        } else {
            crate::warningln!("{warning}");
        }
    }
}

/// The keyword and the text of each warning.
fn new_warnings(resolved: &SshHostConfig, reported: &mut HashSet<String>) -> Vec<(String, String)> {
    resolved
        .unimplemented_option_sources
        .iter()
        // Checked before the once-only slot is taken, so a harmless value on
        // one host cannot hide the warning for another.
        .filter(|(keyword, _)| !matches_builtin_behavior(resolved, keyword))
        .filter(|(keyword, _)| reported.insert((*keyword).clone()))
        .map(|(keyword, location)| {
            let warning = format!(
                "Unsupported SSH config option '{keyword}' at {location}; bssh parses this value for inspection but does not implement its runtime behavior"
            );
            (keyword.clone(), warning)
        })
        .collect()
}

/// Whether the effective value asks for what bssh does anyway, or only
/// modifies a feature that is not enabled.
///
/// This reads the merged typed fields: a `GSSAPIDelegateCredentials no` is
/// never retained as unimplemented, so a later block's `yes` would otherwise
/// look like the effective value.
fn matches_builtin_behavior(resolved: &SshHostConfig, keyword: &str) -> bool {
    if let Some(args) = resolved.unimplemented_options.get(keyword) {
        let value = args.join(" ").to_ascii_lowercase();
        if builtin_values(keyword).contains(&value.as_str()) {
            return true;
        }
    }
    match keyword {
        "gssapiauthentication" => resolved.gssapi_authentication == Some(false),
        "gssapidelegatecredentials" => resolved.gssapi_delegate_credentials == Some(false),
        "canonicaldomains"
        | "canonicalizefallbacklocal"
        | "canonicalizemaxdots"
        | "canonicalizepermittedcnames" => !super::resolver::canonicalization_requested(resolved),
        // These belong to `GSSAPIAuthentication` or `GSSAPIKeyExchange`.
        "gssapiclientidentity"
        | "gssapikexalgorithms"
        | "gssapirenewalforcesrekey"
        | "gssapiserveridentity"
        | "gssapitrustdns" => true,
        "hostbasedauthentication" => resolved.hostbased_authentication == Some(false),
        "hostbasedacceptedalgorithms" => resolved.hostbased_authentication != Some(true),
        "forwardx11" => resolved.forward_x11 == Some(false),
        "forwardx11timeout" | "forwardx11trusted" | "xauthlocation" => {
            resolved.forward_x11 != Some(true)
        }
        _ => false,
    }
}

/// The values that describe what bssh does without the option, in lowercase.
///
/// Those that `bssh -G` prints without a setting are among them.
fn builtin_values(keyword: &str) -> &'static [&'static str] {
    match keyword {
        "applemultipath"
        | "enableescapecommandline"
        | "enablesshkeysign"
        | "fallbacktorsh"
        | "gatewayports"
        | "gssapikeyexchange"
        | "nohostauthenticationforlocalhost"
        | "obscurekeystroketiming"
        | "rhostsauthentication"
        | "streamlocalbindunlink"
        | "useblacklistedkeys"
        | "useprivilegedport"
        | "useroaming"
        | "usersh"
        | "visualhostkey"
        | "warnweakcrypto" => &["no", "false"],
        "canonicalizehostname" => &["no", "false", "none"],
        "tunnel" => &["no", "false"],
        "canonicaldomains" | "canonicalizepermittedcnames" | "channeltimeout" | "logverbose" => {
            &["none"]
        }
        "fingerprinthash" => &["sha256"],
        "identityagent" => &["ssh_auth_sock", "$ssh_auth_sock"],
        "protocol" => &["2", "2,1", "1,2"],
        "streamlocalbindmask" => &["0177", "177"],
        "syslogfacility" => &["user"],
        "tunneldevice" => &["any:any", "any"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::ssh_config::SshConfig;

    const REPRODUCTION: &str = "Host other.example
    ForwardX11 yes
    VisualHostKey yes
Match host other.example
    FingerprintHash md5
";

    fn warnings(config: &SshConfig, host: &str, reported: &mut HashSet<String>) -> Vec<String> {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        new_warnings(&config.find_host_config(host), reported)
            .into_iter()
            .map(|(_, line)| {
                let (head, _) = line.split_once(';').unwrap();
                head.replace("Unsupported SSH config option ", "")
            })
            .collect()
    }

    #[test]
    fn only_options_applying_to_the_host_are_reported() {
        let config = SshConfig::parse(REPRODUCTION).unwrap();
        let mut reported = HashSet::new();
        assert!(warnings(&config, "x.example", &mut reported).is_empty());
        assert_eq!(
            warnings(&config, "other.example", &mut reported),
            [
                "'fingerprinthash' at line 5",
                "'forwardx11' at line 2",
                "'visualhostkey' at line 3"
            ]
        );
        assert!(
            warnings(&config, "other.example", &mut reported).is_empty(),
            "each keyword is reported once"
        );
    }

    #[test]
    fn location_is_the_line_supplying_the_effective_value() {
        let config = SshConfig::parse(
            "Host b\n    VisualHostKey yes\nHost a b\n    VisualHostKey true\nHost *\n    VisualHostKey yes\n    Cipher\n    Cipher 3des\n",
        )
        .unwrap();
        for (host, line) in [("a", 4), ("b", 2), ("c", 6)] {
            assert_eq!(
                warnings(&config, host, &mut HashSet::new()),
                [
                    // A valueless directive does not supply the value.
                    "'cipher' at line 8".to_string(),
                    format!("'visualhostkey' at line {line}")
                ],
                "{host}"
            );
        }
        let valueless = SshConfig::parse("Host *\n    Cipher\n").unwrap();
        assert_eq!(
            warnings(&valueless, "a", &mut HashSet::new()),
            ["'cipher' at line 2"]
        );
    }

    #[test]
    fn keyboard_interactive_options_are_never_reported() {
        for keyword in [
            "KbdInteractiveAuthentication",
            "ChallengeResponseAuthentication",
        ] {
            for value in ["yes", "no"] {
                let config = SshConfig::parse(&format!("Host *\n    {keyword} {value}\n")).unwrap();
                assert!(
                    warnings(&config, "a", &mut HashSet::new()).is_empty(),
                    "{keyword} {value}"
                );
            }
        }
    }

    #[test]
    fn a_value_matching_builtin_behavior_is_silent_and_keeps_the_slot_free() {
        let config = SshConfig::parse(
            "Host off\n    GSSAPIDelegateCredentials no\nHost *\n    GSSAPIDelegateCredentials yes\n",
        )
        .unwrap();
        let mut reported = HashSet::new();
        assert!(warnings(&config, "off", &mut reported).is_empty());
        assert_eq!(
            warnings(&config, "on", &mut reported),
            ["'gssapidelegatecredentials' at line 4"]
        );
    }

    /// Files of Linux distributions set these for every host.
    #[test]
    fn a_modifier_of_a_feature_that_is_off_is_silent() {
        let modifiers = "    GSSAPIKexAlgorithms gss-group16-sha512-
    GSSAPIKeyExchange no
    GSSAPIAuthentication no
    ForwardX11Trusted yes
    HostbasedAcceptedAlgorithms ssh-ed25519
    AppleMultiPath no
    UseBlacklistedKeys no
    XAuthLocation /opt/xauth
    CanonicalDomains example.com
";
        let of = |first: &str| {
            let config = SshConfig::parse(&format!("Host *\n{first}{modifiers}")).unwrap();
            warnings(&config, "a", &mut HashSet::new())
        };
        assert!(of("    ForwardX11 no\n    HostbasedAuthentication no\n").is_empty());
        assert_eq!(
            of(
                "    ForwardX11 yes\n    HostbasedAuthentication yes\n    GSSAPIKeyExchange yes\n    GSSAPIAuthentication yes\n"
            ),
            [
                "'forwardx11' at line 2",
                "'forwardx11trusted' at line 9",
                "'gssapiauthentication' at line 5",
                "'gssapikeyexchange' at line 4",
                "'hostbasedacceptedalgorithms' at line 10",
                "'hostbasedauthentication' at line 3",
                "'xauthlocation' at line 13"
            ]
        );
    }

    #[test]
    fn command_line_options_keep_the_users_numbering() {
        let mut config = SshConfig::parse("Host *\n    VisualHostKey no\n").unwrap();
        let typed = ["VisualHostKey=yes".to_string()];
        let overrides = ["User=me".to_string(), typed[0].clone()];
        config
            .apply_cli_options_with_sources(&overrides, &typed)
            .unwrap();
        assert_eq!(
            warnings(&config, "a", &mut HashSet::new()),
            ["'visualhostkey' at -o option #1"]
        );
    }

    #[test]
    fn only_values_that_change_something_are_reported() {
        let of = |line: &str| {
            let config = SshConfig::parse(&format!("Host *\n    {line}\n")).unwrap();
            warnings(&config, "a", &mut HashSet::new()).len()
        };
        for line in [
            "Tunnel no",
            "GatewayPorts no",
            "VisualHostKey no",
            "CanonicalizeHostname no",
            "CanonicalizeMaxDots 2",
            "Protocol 2",
            "Protocol 2,1",
            "FingerprintHash SHA256",
            "SyslogFacility USER",
            "UseRoaming no",
            "UseBlacklistedKeys no",
            "IdentityAgent SSH_AUTH_SOCK",
            "EnableSSHKeysign no",
            "ObscureKeystrokeTiming no",
        ] {
            assert_eq!(of(line), 0, "{line}");
        }
        for line in [
            "Tunnel yes",
            "TunnelDevice 1:2",
            "GatewayPorts clientspecified",
            "VisualHostKey yes",
            "CanonicalizeHostname yes",
            "Protocol 1",
            "FingerprintHash md5",
            "SyslogFacility AUTH",
            "UseBlacklistedKeys yes",
            "IdentityAgent none",
            "ObscureKeystrokeTiming yes",
        ] {
            assert_eq!(of(line), 1, "{line}");
        }
    }

    /// `-G` prints what bssh does, so none of its lines asks for more.
    #[test]
    fn the_dump_without_settings_gives_no_warnings() {
        let resolved = SshConfig::new().find_host_config("a");
        let dump = crate::ssh::ssh_config::render_resolved_config("a", &resolved).unwrap();
        let config = SshConfig::parse(&dump).unwrap();
        assert_eq!(
            warnings(&config, "a", &mut HashSet::new()),
            Vec::<String>::new()
        );
    }
}
