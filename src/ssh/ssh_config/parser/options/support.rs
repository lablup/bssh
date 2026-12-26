//! Runtime support classification for accepted `ssh_config` keywords.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KeywordSupport {
    Runtime(RuntimeConsumer),
    Unimplemented,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RuntimeConsumer {
    NodeResolution,
    Authentication,
    HostVerification,
    Transport,
    Proxy,
    Session,
    Forwarding,
    Multiplexing,
    ConfigParsing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeywordSpec {
    pub canonical: &'static str,
    pub support: KeywordSupport,
    pub values: ValueCount,
}

/// How many values a line may give, as `process_config_line_depth` in readconf.c
/// of OpenSSH 10.3p1 reads them. Anything after that is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueCount {
    One,
    UpToTwo,
    /// Any number.
    Several,
    /// A command line, or an option that OpenSSH ignores. Only these may also
    /// have an empty value.
    Anything,
}

impl ValueCount {
    pub(super) fn allows(self, count: usize) -> bool {
        match self {
            Self::One => count <= 1,
            Self::UpToTwo => count <= 2,
            Self::Several | Self::Anything => true,
        }
    }

    pub(super) fn allows_empty(self) -> bool {
        self == Self::Anything
    }
}

use KeywordSupport::{Runtime, Unimplemented};
use RuntimeConsumer::{
    Authentication, ConfigParsing, Forwarding, HostVerification, Multiplexing, NodeResolution,
    Proxy, Session, Transport,
};
use ValueCount::{Anything, One, Several, UpToTwo};

pub(super) const ACCEPTED_KEYWORDS: &[(&str, &str, KeywordSupport, ValueCount)] = &[
    ("hostname", "hostname", Runtime(NodeResolution), One),
    ("user", "user", Runtime(NodeResolution), One),
    ("port", "port", Runtime(NodeResolution), One),
    ("tag", "tag", Runtime(ConfigParsing), One),
    (
        "refuseconnection",
        "refuseconnection",
        Runtime(NodeResolution),
        Several,
    ),
    ("identityfile", "identityfile", Runtime(Authentication), One),
    (
        "identitiesonly",
        "identitiesonly",
        Runtime(Authentication),
        One,
    ),
    (
        "addkeystoagent",
        "addkeystoagent",
        Runtime(Authentication),
        UpToTwo,
    ),
    (
        "identityagent",
        "identityagent",
        Runtime(Authentication),
        One,
    ),
    (
        "pubkeyacceptedalgorithms",
        "pubkeyacceptedalgorithms",
        Runtime(Authentication),
        One,
    ),
    (
        "pubkeyacceptedkeytypes",
        "pubkeyacceptedalgorithms",
        Runtime(Authentication),
        One,
    ),
    (
        "certificatefile",
        "certificatefile",
        Runtime(Authentication),
        One,
    ),
    (
        "pubkeyauthentication",
        "pubkeyauthentication",
        Runtime(Authentication),
        One,
    ),
    (
        "passwordauthentication",
        "passwordauthentication",
        Runtime(Authentication),
        One,
    ),
    (
        "kbdinteractiveauthentication",
        "kbdinteractiveauthentication",
        Runtime(Authentication),
        One,
    ),
    (
        "challengeresponseauthentication",
        "kbdinteractiveauthentication",
        Runtime(Authentication),
        One,
    ),
    (
        "gssapiauthentication",
        "gssapiauthentication",
        Unimplemented,
        One,
    ),
    (
        "gssapidelegatecredentials",
        "gssapidelegatecredentials",
        Unimplemented,
        One,
    ),
    // From the GSSAPI key exchange patch of Debian, Fedora, RHEL and openSUSE.
    ("gssapikeyexchange", "gssapikeyexchange", Unimplemented, One),
    (
        "gssapikexalgorithms",
        "gssapikexalgorithms",
        Unimplemented,
        One,
    ),
    (
        "gssapiclientidentity",
        "gssapiclientidentity",
        Unimplemented,
        One,
    ),
    (
        "gssapiserveridentity",
        "gssapiserveridentity",
        Unimplemented,
        One,
    ),
    (
        "gssapirenewalforcesrekey",
        "gssapirenewalforcesrekey",
        Unimplemented,
        One,
    ),
    ("gssapitrustdns", "gssapitrustdns", Unimplemented, One),
    (
        "preferredauthentications",
        "preferredauthentications",
        Runtime(Authentication),
        One,
    ),
    (
        "hostbasedauthentication",
        "hostbasedauthentication",
        Unimplemented,
        One,
    ),
    (
        "hostbasedacceptedalgorithms",
        "hostbasedacceptedalgorithms",
        Unimplemented,
        One,
    ),
    (
        "hostbasedkeytypes",
        "hostbasedacceptedalgorithms",
        Unimplemented,
        One,
    ),
    (
        "numberofpasswordprompts",
        "numberofpasswordprompts",
        Runtime(Authentication),
        One,
    ),
    ("enablesshkeysign", "enablesshkeysign", Unimplemented, One),
    ("usekeychain", "usekeychain", Runtime(Authentication), One),
    (
        "stricthostkeychecking",
        "stricthostkeychecking",
        Runtime(HostVerification),
        One,
    ),
    (
        "userknownhostsfile",
        "userknownhostsfile",
        Runtime(HostVerification),
        Several,
    ),
    (
        "globalknownhostsfile",
        "globalknownhostsfile",
        Runtime(HostVerification),
        Several,
    ),
    (
        "hostkeyalgorithms",
        "hostkeyalgorithms",
        Runtime(Transport),
        One,
    ),
    ("kexalgorithms", "kexalgorithms", Runtime(Transport), One),
    ("ciphers", "ciphers", Runtime(Transport), One),
    ("macs", "macs", Runtime(Transport), One),
    (
        "casignaturealgorithms",
        "casignaturealgorithms",
        Runtime(HostVerification),
        One,
    ),
    (
        "nohostauthenticationforlocalhost",
        "nohostauthenticationforlocalhost",
        Unimplemented,
        One,
    ),
    (
        "hashknownhosts",
        "hashknownhosts",
        Runtime(HostVerification),
        One,
    ),
    ("checkhostip", "checkhostip", Runtime(HostVerification), One),
    ("visualhostkey", "visualhostkey", Unimplemented, One),
    (
        "hostkeyalias",
        "hostkeyalias",
        Runtime(HostVerification),
        One,
    ),
    (
        "verifyhostkeydns",
        "verifyhostkeydns",
        Runtime(HostVerification),
        One,
    ),
    (
        "updatehostkeys",
        "updatehostkeys",
        Runtime(HostVerification),
        One,
    ),
    (
        "requiredrsasize",
        "requiredrsasize",
        Runtime(HostVerification),
        One,
    ),
    ("fingerprinthash", "fingerprinthash", Unimplemented, One),
    ("forwardagent", "forwardagent", Runtime(Session), One),
    ("forwardx11", "forwardx11", Unimplemented, One),
    ("localforward", "localforward", Runtime(Forwarding), UpToTwo),
    (
        "remoteforward",
        "remoteforward",
        Runtime(Forwarding),
        UpToTwo,
    ),
    ("dynamicforward", "dynamicforward", Runtime(Forwarding), One),
    ("gatewayports", "gatewayports", Unimplemented, One),
    (
        "exitonforwardfailure",
        "exitonforwardfailure",
        Runtime(Forwarding),
        One,
    ),
    (
        "permitremoteopen",
        "permitremoteopen",
        Runtime(Forwarding),
        Several,
    ),
    (
        "clearallforwardings",
        "clearallforwardings",
        Runtime(Forwarding),
        One,
    ),
    ("forwardx11timeout", "forwardx11timeout", Unimplemented, One),
    ("forwardx11trusted", "forwardx11trusted", Unimplemented, One),
    (
        "serveraliveinterval",
        "serveraliveinterval",
        Runtime(Transport),
        One,
    ),
    (
        "serveralivecountmax",
        "serveralivecountmax",
        Runtime(Transport),
        One,
    ),
    ("connecttimeout", "connecttimeout", Runtime(Transport), One),
    (
        "connectionattempts",
        "connectionattempts",
        Runtime(Transport),
        One,
    ),
    ("batchmode", "batchmode", Runtime(Authentication), One),
    ("compression", "compression", Runtime(Transport), One),
    ("tcpkeepalive", "tcpkeepalive", Runtime(Transport), One),
    ("addressfamily", "addressfamily", Runtime(Transport), One),
    ("bindaddress", "bindaddress", Runtime(Transport), One),
    ("bindinterface", "bindinterface", Runtime(Transport), One),
    ("ipqos", "ipqos", Runtime(Transport), UpToTwo),
    ("rekeylimit", "rekeylimit", Runtime(Transport), UpToTwo),
    ("proxyjump", "proxyjump", Runtime(Proxy), Anything),
    ("proxycommand", "proxycommand", Runtime(Proxy), Anything),
    ("proxyusefdpass", "proxyusefdpass", Runtime(Proxy), One),
    ("controlmaster", "controlmaster", Runtime(Multiplexing), One),
    ("controlpath", "controlpath", Runtime(Multiplexing), One),
    (
        "controlpersist",
        "controlpersist",
        Runtime(Multiplexing),
        One,
    ),
    ("sendenv", "sendenv", Runtime(Session), Several),
    ("setenv", "setenv", Runtime(Session), Several),
    ("requesttty", "requesttty", Runtime(Session), One),
    ("escapechar", "escapechar", Runtime(Session), One),
    ("loglevel", "loglevel", Runtime(Session), One),
    ("syslogfacility", "syslogfacility", Unimplemented, One),
    ("protocol", "protocol", Unimplemented, Anything),
    (
        "permitlocalcommand",
        "permitlocalcommand",
        Runtime(Session),
        One,
    ),
    ("localcommand", "localcommand", Runtime(Session), Anything),
    ("remotecommand", "remotecommand", Runtime(Session), Anything),
    (
        "knownhostscommand",
        "knownhostscommand",
        Runtime(HostVerification),
        Anything,
    ),
    (
        "forkafterauthentication",
        "forkafterauthentication",
        Runtime(Session),
        One,
    ),
    ("sessiontype", "sessiontype", Runtime(Session), One),
    ("stdinnull", "stdinnull", Runtime(Session), One),
    ("cipher", "cipher", Unimplemented, Anything),
    ("fallbacktorsh", "fallbacktorsh", Unimplemented, Anything),
    (
        "globalknownhostsfile2",
        "globalknownhostsfile2",
        Unimplemented,
        Anything,
    ),
    (
        "rhostsauthentication",
        "rhostsauthentication",
        Unimplemented,
        Anything,
    ),
    (
        "securitykeyprovider",
        "securitykeyprovider",
        Runtime(Authentication),
        One,
    ),
    (
        "userknownhostsfile2",
        "userknownhostsfile2",
        Unimplemented,
        Anything,
    ),
    ("useroaming", "useroaming", Unimplemented, Anything),
    ("usersh", "usersh", Unimplemented, Anything),
    (
        "useprivilegedport",
        "useprivilegedport",
        Unimplemented,
        Anything,
    ),
    ("tunneldevice", "tunneldevice", Unimplemented, One),
    (
        "canonicalizefallbacklocal",
        "canonicalizefallbacklocal",
        Unimplemented,
        One,
    ),
    (
        "canonicalizehostname",
        "canonicalizehostname",
        Unimplemented,
        One,
    ),
    (
        "canonicalizemaxdots",
        "canonicalizemaxdots",
        Unimplemented,
        One,
    ),
    (
        "canonicaldomains",
        "canonicaldomains",
        Unimplemented,
        Several,
    ),
    (
        "canonicalizepermittedcnames",
        "canonicalizepermittedcnames",
        Unimplemented,
        Several,
    ),
    ("channeltimeout", "channeltimeout", Unimplemented, Several),
    (
        "enableescapecommandline",
        "enableescapecommandline",
        Unimplemented,
        One,
    ),
    ("logverbose", "logverbose", Unimplemented, Several),
    (
        "obscurekeystroketiming",
        "obscurekeystroketiming",
        Unimplemented,
        One,
    ),
    (
        "streamlocalbindunlink",
        "streamlocalbindunlink",
        Unimplemented,
        One,
    ),
    (
        "streamlocalbindmask",
        "streamlocalbindmask",
        Unimplemented,
        One,
    ),
    ("tunnel", "tunnel", Unimplemented, One),
    ("warnweakcrypto", "warnweakcrypto", Unimplemented, One),
    ("xauthlocation", "xauthlocation", Unimplemented, One),
    (
        "revokedhostkeys",
        "revokedhostkeys",
        Runtime(HostVerification),
        Several,
    ),
    (
        "ignoreunknown",
        "ignoreunknown",
        Runtime(ConfigParsing),
        One,
    ),
    // Older name of RHEL 9 and 10.
    (
        "rsaminsize",
        "requiredrsasize",
        Runtime(HostVerification),
        One,
    ),
    // Older names of `ServerAliveInterval` in Debian and Ubuntu.
    (
        "protocolkeepalives",
        "protocolkeepalives",
        Unimplemented,
        One,
    ),
    ("setuptimeout", "setuptimeout", Unimplemented, One),
    // Ignored by Debian and Ubuntu.
    (
        "useblacklistedkeys",
        "useblacklistedkeys",
        Unimplemented,
        Anything,
    ),
    // From macOS.
    ("applemultipath", "applemultipath", Unimplemented, One),
];

pub(super) fn keyword_spec(keyword: &str) -> Option<KeywordSpec> {
    ACCEPTED_KEYWORDS
        .iter()
        .find_map(|(accepted, canonical, support, values)| {
            (*accepted == keyword).then_some(KeywordSpec {
                canonical,
                support: *support,
                values: *values,
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const ACCEPTED_SPELLING_COUNT: usize = 122;
    const RUNTIME_SPELLING_COUNT: usize = 74;
    const UNIMPLEMENTED_SPELLING_COUNT: usize = 48;

    #[test]
    fn accepted_keywords_and_aliases_have_one_consistent_classification() {
        let mut seen = HashSet::new();
        for (keyword, canonical, support, values) in ACCEPTED_KEYWORDS {
            assert!(seen.insert(*keyword), "duplicate keyword: {keyword}");
            assert_eq!(
                keyword_spec(keyword),
                Some(KeywordSpec {
                    canonical,
                    support: *support,
                    values: *values
                })
            );
            let canonical_spec = keyword_spec(canonical)
                .unwrap_or_else(|| panic!("alias {keyword} has no canonical entry {canonical}"));
            assert_eq!(canonical_spec.canonical, *canonical);
            assert_eq!(canonical_spec.support, *support);
            assert_eq!(canonical_spec.values, *values);
        }

        let runtime_count = ACCEPTED_KEYWORDS
            .iter()
            .filter(|(_, _, support, _)| matches!(support, KeywordSupport::Runtime(_)))
            .count();
        let unimplemented_count = ACCEPTED_KEYWORDS
            .iter()
            .filter(|(_, _, support, _)| matches!(support, KeywordSupport::Unimplemented))
            .count();

        assert_eq!(ACCEPTED_KEYWORDS.len(), ACCEPTED_SPELLING_COUNT);
        assert_eq!(runtime_count, RUNTIME_SPELLING_COUNT);
        assert_eq!(unimplemented_count, UNIMPLEMENTED_SPELLING_COUNT);
        assert_eq!(runtime_count + unimplemented_count, ACCEPTED_KEYWORDS.len());
    }

    #[test]
    fn runtime_keywords_are_exactly_the_audited_consumer_set() {
        // Every entry here has both a concrete production consumer and a
        // behavior test at that consumer boundary. Adding a Runtime entry
        // requires extending this audited set, making optimistic parse-only
        // classifications visible in review.
        let expected = [
            ("hostname", NodeResolution),
            ("user", NodeResolution),
            ("port", NodeResolution),
            ("tag", ConfigParsing),
            ("refuseconnection", NodeResolution),
            ("identityfile", Authentication),
            ("identitiesonly", Authentication),
            ("addkeystoagent", Authentication),
            ("identityagent", Authentication),
            ("pubkeyacceptedalgorithms", Authentication),
            ("certificatefile", Authentication),
            ("pubkeyauthentication", Authentication),
            ("passwordauthentication", Authentication),
            ("kbdinteractiveauthentication", Authentication),
            ("preferredauthentications", Authentication),
            ("numberofpasswordprompts", Authentication),
            ("usekeychain", Authentication),
            ("stricthostkeychecking", HostVerification),
            ("userknownhostsfile", HostVerification),
            ("globalknownhostsfile", HostVerification),
            ("hostkeyalgorithms", Transport),
            ("kexalgorithms", Transport),
            ("ciphers", Transport),
            ("macs", Transport),
            ("casignaturealgorithms", HostVerification),
            ("hashknownhosts", HostVerification),
            ("checkhostip", HostVerification),
            ("hostkeyalias", HostVerification),
            ("verifyhostkeydns", HostVerification),
            ("updatehostkeys", HostVerification),
            ("requiredrsasize", HostVerification),
            ("forwardagent", Session),
            ("localforward", Forwarding),
            ("remoteforward", Forwarding),
            ("dynamicforward", Forwarding),
            ("exitonforwardfailure", Forwarding),
            ("permitremoteopen", Forwarding),
            ("clearallforwardings", Forwarding),
            ("serveraliveinterval", Transport),
            ("serveralivecountmax", Transport),
            ("connecttimeout", Transport),
            ("connectionattempts", Transport),
            ("batchmode", Authentication),
            ("compression", Transport),
            ("tcpkeepalive", Transport),
            ("addressfamily", Transport),
            ("bindaddress", Transport),
            ("bindinterface", Transport),
            ("ipqos", Transport),
            ("rekeylimit", Transport),
            ("proxyjump", Proxy),
            ("proxycommand", Proxy),
            ("proxyusefdpass", Proxy),
            ("controlmaster", Multiplexing),
            ("controlpath", Multiplexing),
            ("controlpersist", Multiplexing),
            ("sendenv", Session),
            ("setenv", Session),
            ("requesttty", Session),
            ("escapechar", Session),
            ("loglevel", Session),
            ("permitlocalcommand", Session),
            ("localcommand", Session),
            ("remotecommand", Session),
            ("knownhostscommand", HostVerification),
            ("forkafterauthentication", Session),
            ("sessiontype", Session),
            ("stdinnull", Session),
            ("securitykeyprovider", Authentication),
            ("revokedhostkeys", HostVerification),
            ("ignoreunknown", ConfigParsing),
        ];
        let runtime = ACCEPTED_KEYWORDS
            .iter()
            .filter_map(|(keyword, canonical, support, _)| {
                if keyword != canonical {
                    return None;
                }
                match support {
                    KeywordSupport::Runtime(consumer) => Some((*keyword, *consumer)),
                    KeywordSupport::Unimplemented => None,
                }
            })
            .collect::<Vec<_>>();

        assert_eq!(runtime, expected);
    }

    #[test]
    fn unimplemented_keywords_are_exactly_the_audited_named_set() {
        let expected = [
            "gssapiauthentication",
            "gssapidelegatecredentials",
            "gssapikeyexchange",
            "gssapikexalgorithms",
            "gssapiclientidentity",
            "gssapiserveridentity",
            "gssapirenewalforcesrekey",
            "gssapitrustdns",
            "hostbasedauthentication",
            "hostbasedacceptedalgorithms",
            "enablesshkeysign",
            "nohostauthenticationforlocalhost",
            "visualhostkey",
            "fingerprinthash",
            "forwardx11",
            "gatewayports",
            "forwardx11timeout",
            "forwardx11trusted",
            "syslogfacility",
            "protocol",
            "cipher",
            "fallbacktorsh",
            "globalknownhostsfile2",
            "rhostsauthentication",
            "userknownhostsfile2",
            "useroaming",
            "usersh",
            "useprivilegedport",
            "tunneldevice",
            "canonicalizefallbacklocal",
            "canonicalizehostname",
            "canonicalizemaxdots",
            "canonicaldomains",
            "canonicalizepermittedcnames",
            "channeltimeout",
            "enableescapecommandline",
            "logverbose",
            "obscurekeystroketiming",
            "streamlocalbindunlink",
            "streamlocalbindmask",
            "tunnel",
            "warnweakcrypto",
            "xauthlocation",
            "protocolkeepalives",
            "setuptimeout",
            "useblacklistedkeys",
            "applemultipath",
        ];
        let unimplemented = ACCEPTED_KEYWORDS
            .iter()
            .filter_map(|(keyword, canonical, support, _)| match support {
                KeywordSupport::Unimplemented if keyword == canonical => Some(*keyword),
                _ => None,
            })
            .collect::<Vec<_>>();

        assert_eq!(unimplemented, expected);
    }

    /// The man page names every keyword, and describes none that has no effect as
    /// if it had one.
    #[test]
    fn the_man_page_has_all_keywords_in_the_right_place() {
        use crate::test_helpers::{man_entries, man_section};

        let words = |text: &str| -> HashSet<String> {
            text.split(|character: char| !character.is_ascii_alphanumeric())
                .map(str::to_ascii_lowercase)
                .collect()
        };
        let options = man_section("SSH CONFIGURATION OPTIONS");
        let (before, rest) = options
            .split_once("\n.SS Keywords Without Effect\n")
            .expect("a list of the keywords without effect");
        let (list, after) = rest.split_once("\n.SS ").unwrap();
        let without_effect = words(list);
        let described = format!("{before}\n.SS {after}");
        let entries: HashSet<_> = man_entries(&described).flat_map(words).collect();
        let everywhere_else = words(&format!("{}{described}", man_section("OPTIONS")));

        let mut wrong = Vec::new();
        for (keyword, _, support, _) in ACCEPTED_KEYWORDS {
            let right = match support {
                Unimplemented => without_effect.contains(*keyword) && !entries.contains(*keyword),
                Runtime(_) => {
                    everywhere_else.contains(*keyword) && !without_effect.contains(*keyword)
                }
            };
            if !right {
                wrong.push(keyword);
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The examples of the documents show nothing that has no effect.
    #[test]
    fn the_examples_of_the_documents_have_an_effect() {
        let page = include_str!("../../../../../docs/man/bssh.1");
        let (_, page) = page.split_once("\n# ~/.ssh/config\n").unwrap();
        let readme = include_str!("../../../../../README.md");
        let mut examples: Vec<_> = readme
            .split("\n```ssh-config\n")
            .skip(1)
            .map(|example| example.split_once("\n```").unwrap().0)
            .collect();
        examples.push(page.split_once("\n.fi\n").unwrap().0);
        assert!(examples.len() > 5);
        for example in examples {
            let config = crate::ssh::ssh_config::SshConfig::parse(example).unwrap();
            for host in config.hosts.iter() {
                let options = &host.unimplemented_options;
                assert!(options.is_empty(), "{options:?} in {example}");
            }
        }
    }
}
