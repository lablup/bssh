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

//! Tests for resolver functionality with certificate and forwarding options

#[cfg(test)]
mod tests {
    use crate::ssh::ssh_config::{SshConfig, SshHostConfig};

    fn parse(content: &str) -> anyhow::Result<SshConfig> {
        SshConfig::parse(content)
    }

    fn find_host_config(config: &SshConfig, host: &str) -> SshHostConfig {
        config.find_host_config(host)
    }

    #[test]
    fn test_certificate_file_merging_across_host_blocks() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    CertificateFile ~/.ssh/global-cert.pub

Host example.com
    CertificateFile ~/.ssh/example-cert.pub
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should have both certificate files (appending behavior)
        assert_eq!(config.certificate_files.len(), 2);
        assert!(
            config.certificate_files[0]
                .to_string_lossy()
                .contains("global-cert.pub")
        );
        assert!(
            config.certificate_files[1]
                .to_string_lossy()
                .contains("example-cert.pub")
        );
    }

    #[test]
    fn test_certificate_file_deduplication() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    CertificateFile ~/.ssh/shared-cert.pub

Host example.com
    CertificateFile ~/.ssh/shared-cert.pub
    CertificateFile ~/.ssh/example-cert.pub
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should deduplicate the shared cert
        assert_eq!(config.certificate_files.len(), 2);
        // First should be the shared cert (from first Host *)
        assert!(
            config.certificate_files[0]
                .to_string_lossy()
                .contains("shared-cert.pub")
        );
        // Second should be the example-specific cert
        assert!(
            config.certificate_files[1]
                .to_string_lossy()
                .contains("example-cert.pub")
        );
    }

    #[test]
    fn test_certificate_file_limit_during_merge() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Create a config with more than 100 certificate files
        let mut config_lines = vec!["Host example.com".to_string()];
        for i in 0..110 {
            config_lines.push(format!("    CertificateFile ~/.ssh/cert-{i}.pub"));
        }
        let content = config_lines.join("\n");

        let hosts = parse(&content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should be limited to 100 entries
        assert_eq!(config.certificate_files.len(), 100);
    }

    #[test]
    fn test_permit_remote_open_keeps_first_obtained_list_across_host_blocks() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    PermitRemoteOpen localhost:8080

Host example.com
    PermitRemoteOpen db.internal:5432
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        assert_eq!(config.permit_remote_open, vec!["localhost:8080"]);
    }

    #[test]
    fn test_permit_remote_open_none_cannot_be_broadened_by_later_blocks() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    PermitRemoteOpen none

Host example.com
    PermitRemoteOpen any
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        assert_eq!(config.permit_remote_open, vec!["none"]);
    }

    #[test]
    fn test_cli_permit_remote_open_none_cannot_be_broadened_by_file() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let mut config = SshConfig::parse("Host example.com\n    PermitRemoteOpen any\n").unwrap();
        config
            .apply_cli_options(&["PermitRemoteOpen=none".to_string()])
            .unwrap();

        let resolved = config.find_host_config("example.com");
        assert_eq!(resolved.permit_remote_open, vec!["none"]);
    }

    /// A certificate-only HostKeyAlgorithms list must survive resolution as
    /// an empty plain list plus the certificate list. Dropping the
    /// certificate list would fall back to the default certificates and
    /// silently widen an explicit restriction.
    #[test]
    fn test_certificate_only_host_key_algorithms_survive_resolution() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host example.com
    HostKeyAlgorithms sk-ssh-ed25519-cert-v01@openssh.com
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");
        assert_eq!(config.resolved_host_key_algorithms, Some(Vec::new()));
        assert_eq!(
            config.resolved_host_key_certificates,
            Some(vec![ssh_key::Algorithm::SkEd25519])
        );
    }

    #[test]
    fn test_ca_signature_algorithms_keeps_first_obtained_list() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    CASignatureAlgorithms ssh-rsa,ssh-dss

Host example.com
    CASignatureAlgorithms ssh-ed25519,rsa-sha2-512
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Replacement list keeps the first matching block value
        assert_eq!(config.ca_signature_algorithms.len(), 2);
        assert_eq!(config.ca_signature_algorithms[0], "ssh-rsa");
        assert_eq!(config.ca_signature_algorithms[1], "ssh-dss");
    }

    #[test]
    fn test_hostbased_accepted_algorithms_keeps_first_obtained_list() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    HostbasedAcceptedAlgorithms ssh-rsa,ssh-dss

Host example.com
    HostbasedAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Replacement list keeps the first matching block value
        assert_eq!(config.hostbased_accepted_algorithms.len(), 2);
        assert_eq!(config.hostbased_accepted_algorithms[0], "ssh-rsa");
        assert_eq!(config.hostbased_accepted_algorithms[1], "ssh-dss");
    }

    #[test]
    fn test_gateway_ports_keeps_first_obtained_value() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    GatewayPorts no

Host example.com
    GatewayPorts yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // The first matching block wins
        assert_eq!(config.gateway_ports, Some("no".to_string()));
    }

    #[test]
    fn test_exit_on_forward_failure_keeps_first_obtained_value() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    ExitOnForwardFailure no

Host example.com
    ExitOnForwardFailure yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // The first matching block wins
        assert_eq!(config.exit_on_forward_failure, Some(false));
    }

    #[test]
    fn test_hostbased_authentication_keeps_first_obtained_value() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host *
    HostbasedAuthentication no

Host example.com
    HostbasedAuthentication yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // The first matching block wins
        assert_eq!(config.hostbased_authentication, Some(false));
    }

    #[test]
    fn test_multiple_host_blocks_with_priority() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // SSH config: the first matching value wins; additive lists accumulate
        // Lists accumulate across all matches
        let content = r#"
Host example.com
    GatewayPorts yes
    CertificateFile ~/.ssh/first-cert.pub

Host *.com
    GatewayPorts no
    CertificateFile ~/.ssh/second-cert.pub

Host *
    ExitOnForwardFailure yes
    CertificateFile ~/.ssh/third-cert.pub
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // GatewayPorts: the first matching example.com block wins
        // So the final value is "yes" from example.com
        assert_eq!(config.gateway_ports, Some("yes".to_string()));

        // ExitOnForwardFailure: Only set in * block, so it's yes
        assert_eq!(config.exit_on_forward_failure, Some(true));

        // CertificateFile: all three accumulate
        assert_eq!(config.certificate_files.len(), 3);
        assert!(
            config.certificate_files[0]
                .to_string_lossy()
                .contains("first-cert.pub")
        );
        assert!(
            config.certificate_files[1]
                .to_string_lossy()
                .contains("second-cert.pub")
        );
        assert!(
            config.certificate_files[2]
                .to_string_lossy()
                .contains("third-cert.pub")
        );
    }

    #[test]
    fn later_host_user_does_not_retroactively_change_earlier_match() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let hosts = parse(
            "Match user audit-no-such-user\n    Port 2200\nHost *\n    User audit-no-such-user\n",
        )
        .unwrap();

        let config = find_host_config(&hosts, "alias");
        assert_eq!(config.port, None);
        assert_eq!(config.user.as_deref(), Some("audit-no-such-user"));
    }

    #[test]
    fn match_final_cannot_supply_the_first_hostname() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let hosts = parse("Host alias\nMatch final\n    HostName final.example\n").unwrap();

        let config = find_host_config(&hosts, "alias");
        assert_eq!(config.hostname.as_deref(), Some("alias"));
    }

    #[test]
    fn hostname_percent_h_expands_once_from_original_destination() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let hosts = parse("Host alias\n    HostName %h.example\n").unwrap();

        let config = find_host_config(&hosts, "alias");
        assert_eq!(config.hostname.as_deref(), Some("%h.example"));
        assert_eq!(hosts.get_effective_hostname("alias"), "alias.example");
    }

    #[test]
    fn test_all_new_options_together() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host secure.example.com
    CertificateFile ~/.ssh/user-cert.pub
    CertificateFile ~/.ssh/host-cert.pub
    CASignatureAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
    GatewayPorts clientspecified
    ExitOnForwardFailure yes
    PermitRemoteOpen localhost:8080 db.internal:5432
    HostbasedAuthentication yes
    HostbasedAcceptedAlgorithms ssh-ed25519,rsa-sha2-512
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "secure.example.com");

        // Verify all fields
        assert_eq!(config.certificate_files.len(), 2);
        assert_eq!(config.ca_signature_algorithms.len(), 3);
        assert_eq!(config.gateway_ports, Some("clientspecified".to_string()));
        assert_eq!(config.exit_on_forward_failure, Some(true));
        assert_eq!(config.permit_remote_open.len(), 2);
        assert_eq!(config.permit_remote_open[0], "localhost:8080");
        assert_eq!(config.permit_remote_open[1], "db.internal:5432");
        assert_eq!(config.hostbased_authentication, Some(true));
        assert_eq!(config.hostbased_accepted_algorithms.len(), 2);
    }

    #[test]
    fn test_empty_vs_unset_options() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host example.com
    User testuser
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Options not set should remain empty/None
        assert_eq!(config.certificate_files.len(), 0);
        assert_eq!(config.ca_signature_algorithms.len(), 0);
        assert_eq!(config.gateway_ports, None);
        assert_eq!(config.exit_on_forward_failure, None);
        assert_eq!(config.permit_remote_open.len(), 0);
        assert_eq!(config.hostbased_authentication, None);
        assert_eq!(config.hostbased_accepted_algorithms.len(), 0);
    }

    #[test]
    fn test_partial_option_set() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host example.com
    CertificateFile ~/.ssh/cert.pub
    GatewayPorts yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Only set options should have values
        assert_eq!(config.certificate_files.len(), 1);
        assert_eq!(config.gateway_ports, Some("yes".to_string()));

        // Others should be empty/None
        assert_eq!(config.ca_signature_algorithms.len(), 0);
        assert_eq!(config.exit_on_forward_failure, None);
        assert_eq!(config.permit_remote_open.len(), 0);
        assert_eq!(config.hostbased_authentication, None);
        assert_eq!(config.hostbased_accepted_algorithms.len(), 0);
    }

    #[test]
    fn test_proxy_settings_keep_first_obtained_values() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // OpenSSH keeps the first value obtained across matching host blocks.
        let content = r#"
Host *
    ProxyCommand ssh -W %h:%p bastion1.example.com
    ProxyUseFdpass no

Host example.com
    ProxyCommand ssh -W %h:%p bastion2.example.com
    ProxyUseFdpass yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // The global block matched first, so the later block cannot override it.
        assert_eq!(
            config.proxy_command,
            Some("ssh -W %h:%p bastion1.example.com".to_string())
        );
        assert_eq!(config.proxy_use_fdpass, Some(false));
    }

    #[test]
    fn test_proxy_use_fdpass_inherits_from_global() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test that ProxyUseFdpass is inherited from global config when not overridden
        let content = r#"
Host *
    ProxyUseFdpass yes

Host example.com
    ProxyCommand ssh -W %h:%p bastion.example.com
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should inherit ProxyUseFdpass from global block
        assert_eq!(
            config.proxy_command,
            Some("ssh -W %h:%p bastion.example.com".to_string())
        );
        assert_eq!(config.proxy_use_fdpass, Some(true));
    }

    // UseKeychain merge tests (macOS-specific option)

    #[test]
    #[cfg(target_os = "macos")]
    fn test_use_keychain_host_specific_value_precedes_global_default() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        let content = r#"
Host example.com
    UseKeychain yes

Host *
    UseKeychain no
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // OpenSSH uses the first value obtained, so specific blocks precede defaults.
        assert_eq!(config.use_keychain, Some(true));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_use_keychain_inherits_from_global() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Test that UseKeychain is inherited from global config when not overridden
        let content = r#"
Host *
    UseKeychain yes

Host example.com
    AddKeysToAgent yes
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should inherit UseKeychain from global block
        assert_eq!(
            config.add_keys_to_agent.map(|value| value.to_string()),
            Some("true".to_string())
        );
        assert_eq!(config.use_keychain, Some(true));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_use_keychain_first_match_wins() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // SSH config merges all matching blocks while preserving the first value obtained.
        let content = r#"
Host example.com
    UseKeychain yes

Host example.com
    UseKeychain no
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // OpenSSH keeps the first value obtained across matching blocks.
        assert_eq!(config.use_keychain, Some(true));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_use_keychain_with_identity_files() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // UseKeychain is commonly used with IdentityFile
        let content = r#"
Host *
    IdentityFile ~/.ssh/id_rsa
    UseKeychain yes

Host example.com
    IdentityFile ~/.ssh/id_ed25519
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        // Should merge identity files and inherit UseKeychain
        assert_eq!(config.identity_files.len(), 2);
        assert!(
            config.identity_files[0]
                .to_string_lossy()
                .contains("id_rsa")
        );
        assert!(
            config.identity_files[1]
                .to_string_lossy()
                .contains("id_ed25519")
        );
        assert_eq!(config.use_keychain, Some(true));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_use_keychain_default_none() {
        let _home_lock = crate::test_helpers::EnvGuard::lock_home();
        // Verify that UseKeychain defaults to None when not specified
        let content = r#"
Host example.com
    User testuser
"#;
        let hosts = parse(content).unwrap();
        let config = find_host_config(&hosts, "example.com");

        assert_eq!(config.use_keychain, None);
    }
}
