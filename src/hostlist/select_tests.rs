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

use super::*;
use crate::hostlist::HostLists;

/// `user@name:port`, with `address` as the `HostName` of ssh_config.
fn node(name: &str, address: &str, port: u16) -> Node {
    Node::new(address.to_string(), port, "admin".to_string()).with_original_host(name.to_string())
}

fn named(names: &[&str]) -> Vec<Node> {
    names.iter().map(|name| node(name, name, 22)).collect()
}

fn selector(option: &'static str, patterns: &[&str]) -> Result<HostSelector, String> {
    let values: Vec<_> = patterns.iter().map(|text| text.to_string()).collect();
    HostLists::default()
        .patterns(&values, option, option != "--filter")
        .map_err(|error| error.to_string())
}

/// The names of the `nodes` that `patterns` mean.
fn select(option: &'static str, patterns: &[&str], nodes: &[Node]) -> Result<Vec<String>, String> {
    let selector = selector(option, patterns)?;
    let mut selection = selector.start();
    let selected: Vec<_> = nodes.iter().map(|node| selection.means(node)).collect();
    selection.check(nodes).map_err(|error| error.to_string())?;
    let names = nodes.iter().zip(selected);
    Ok(names
        .filter(|(_, is_selected)| *is_selected)
        .map(|(node, _)| node.original_host.clone())
        .collect())
}

fn excluded(patterns: &[&str], nodes: &[Node]) -> Vec<String> {
    let excluded = select("--exclude", patterns, nodes).unwrap();
    // Both use the same rules.
    assert_eq!(select("--filter", patterns, nodes).unwrap(), excluded);
    excluded
}

#[test]
fn a_host_is_meant_by_its_name_and_its_address() {
    let nodes = [
        node("b1", "10.0.0.1", 2202),
        node("b2", "10.0.0.2", 22),
        node("v6", "2001:db8::1", 22),
    ];
    for pattern in [
        "b1",
        "B1",
        "b1.",
        "10.0.0.1",
        "admin@b1",
        "b1:2202",
        "10.0.0.1:2202",
        "admin@b1:2202",
        "Admin@10.0.0.1:2202",
        "b1*",
        "B[1]",
        "10.0.0.?",
        "*:2202",
        "*@b1:*",
        "b[1,7]",
    ] {
        let excluded = select("--exclude", &[pattern], &nodes).unwrap();
        assert!(excluded.contains(&"b1".to_string()), "{pattern}");
    }
    for pattern in [
        "2001:db8::1",
        "[2001:db8::1]",
        "[2001:DB8:0::1]:22",
        "admin@2001:db8::1",
        "2001:db8:*",
        "*[[]2001:db8::1[]]*",
        "v6",
    ] {
        assert_eq!(excluded(&[pattern], &nodes), ["v6"], "{pattern}");
    }
    for pattern in ["b", "b1:22", "root@b1", "10.0.0", "b1:23*", "root@*"] {
        let error = select("--exclude", &[pattern], &nodes).unwrap_err();
        assert!(error.contains(&format!("--exclude '{pattern}' matches no host")));
    }
}

#[test]
fn a_name_without_a_wildcard_is_a_whole_name() {
    let nodes = named(&["node1", "node10", "node11"]);
    assert_eq!(excluded(&["node1"], &nodes), ["node1"]);
    assert_eq!(excluded(&["*node1*"], &nodes).len(), 3);

    let messages = selector("-x", &["node1"])
        .unwrap()
        .similar_hosts(&[&nodes[1], &nodes[2]]);
    assert_eq!(messages.len(), 1);
    assert!(messages[0].contains("node10, node11"), "{messages:?}");
    assert!(messages[0].contains("'*node1*'"), "{messages:?}");

    let error = select("-x", &["node"], &nodes).unwrap_err();
    assert!(error.contains("Use '*node*'"), "{error}");
}

#[test]
fn a_message_names_only_the_first_hosts() {
    let names: Vec<_> = (10..100).map(|number| format!("node{number}")).collect();
    let nodes: Vec<_> = names.iter().map(|name| node(name, name, 22)).collect();
    let messages = selector("-x", &["node"])
        .unwrap()
        .similar_hosts(&nodes.iter().collect::<Vec<_>>());
    assert!(messages[0].contains("node29 and 70 more"), "{messages:?}");
}

#[test]
fn wildcards_and_ranges_select_hosts() {
    let nodes = named(&[
        "web1.a",
        "web2.a",
        "web3.a",
        "weba.a",
        "db-backup.a",
        "web12.a",
    ]);
    for (patterns, expected) in [
        (&["db*"][..], &["db-backup.a"][..]),
        (&["*-backup*"], &["db-backup.a"]),
        (&["web?.a"], &["web1.a", "web2.a", "web3.a", "weba.a"]),
        (&["web[1-2].a"], &["web1.a", "web2.a"]),
        (&["web[1,3].a,db*"], &["web1.a", "web3.a", "db-backup.a"]),
        (&["web[a-z].a"], &["weba.a"]),
        (&["web[!1-3].a"], &["weba.a"]),
        (&["web1.a", "web2.a"], &["web1.a", "web2.a"]),
    ] {
        assert_eq!(excluded(patterns, &nodes), expected, "{patterns:?}");
    }
    let racks = named(&["rack1-node1", "rack2-node2", "rack3-node1"]);
    let expected = ["rack1-node1", "rack2-node2"];
    assert_eq!(excluded(&["rack[1-2]-node[1-2]"], &racks), expected);
    assert_eq!(
        excluded(&["node[01-03]"], &named(&["node1", "node02"])),
        ["node02"]
    );
}

/// Such a pattern has left out `user@host:port` as a whole so far.
#[test]
fn an_exclusion_also_matches_the_port_without_naming_it() {
    let nodes = [
        node("a", "a", 2201),
        node("b", "b", 22),
        node("c1", "c1", 22),
    ];
    assert_eq!(select("--exclude", &["*1"], &nodes).unwrap(), ["a", "c1"]);
    assert_eq!(select("--filter", &["*1"], &nodes).unwrap(), ["c1"]);

    // The user is told why.
    let selector = selector("--exclude", &["*1", "a*"]).unwrap();
    let all: Vec<_> = nodes.iter().collect();
    let messages = selector.login_matches(&all);
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert!(messages[0].contains("'*1' is also compared") && messages[0].contains(": a."));
    // All users are called `admin`.
    assert!(messages[1].contains("'a*' is also compared") && messages[1].contains(": b, c1."));
    assert_eq!(select("--exclude", &["*@*1:*"], &nodes).unwrap(), ["c1"]);
}

#[test]
fn a_filter_tells_the_case_of_users_apart() {
    let nodes = [node("a", "a", 22)];
    for pattern in ["Admin@a", "Admin@*", "[A-Z]*@a"] {
        assert!(select("--filter", &[pattern], &nodes).is_err(), "{pattern}");
        assert_eq!(select("--exclude", &[pattern], &nodes).unwrap(), ["a"]);
    }
    for pattern in ["admin@A", "admin@A:22", "adm*@[A]", "*@A:2?"] {
        assert_eq!(excluded(&[pattern], &nodes), ["a"], "{pattern}");
    }
    // Host names have no case.
    assert!(select("--filter", &["[!A]"], &nodes).is_err());
}

#[test]
fn an_address_is_the_same_in_each_form() {
    for (names, other) in [
        (
            &[
                "127.0.0.1",
                "127.1",
                "0x7f.0.0.1",
                "0177.1",
                "2130706433",
                "::ffff:7f00:1",
            ][..],
            "127.0.0.2",
        ),
        (&["10.0.0.8", "10.8", "10.0.8", "10.0.0.010"], "10.0.0.10"),
        (&["::1", "0:0::1", "0:0:0:0:0:0:0:1"], "::2"),
        (&["FE80::A%en0", "fe80:0::a%en0"], "fe80::a%en1"),
        (
            &["web1.example.com", "WEB1.example.com."],
            "web10.example.com",
        ),
    ] {
        for name in names {
            for pattern in names {
                let nodes = named(&[*name, other]);
                let pattern = match pattern.contains(':') {
                    true => format!("[{pattern}]"),
                    false => pattern.to_string(),
                };
                assert_eq!(excluded(&[&pattern], &nodes), [*name], "{pattern}");
            }
        }
    }
    for text in [
        "",
        ".",
        "1.2.3.4.5",
        "256.1",
        "1.2.3.256",
        "1.2.65536",
        "08",
        "0x",
        "+1",
        "1..2",
        "4294967296",
    ] {
        assert_eq!(comparable(&format!("{text}x")), format!("{text}x"));
        assert_eq!(parse_short_ipv4(text), None, "{text}");
    }
}

#[test]
fn a_wildcard_matches_the_usual_form_of_a_name() {
    let nodes = named(&["web1.example.com.", "FE80:0::1", "127.1"]);
    for (pattern, name) in [
        ("*.com", "web1.example.com."),
        ("*.com.", "web1.example.com."),
        ("fe80::?", "FE80:0::1"),
        ("127.0.0.*", "127.1"),
    ] {
        assert_eq!(excluded(&[pattern], &nodes), [name], "{pattern}");
    }
}

#[test]
fn digits_in_brackets_that_could_mean_two_things_are_an_error() {
    let nodes = named(&["db1", "db2", "db12"]);
    let error = select("--exclude", &["db[12]"], &nodes).unwrap_err();
    assert!(error.contains("'db[12]' is not clear"), "{error}");
    assert_eq!(select("-x", &["db[12]"], &nodes).unwrap(), ["db12"]);
    assert_eq!(excluded(&["db[12]"], &nodes[2..]), ["db12"]);
    assert_eq!(excluded(&["db[2]"], &nodes), ["db2"]);
}

#[test]
fn patterns_that_cannot_match_a_host_are_errors() {
    let long = "a".repeat(300);
    for (pattern, message) in [
        (long.as_str(), "too long"),
        ("", "cannot be empty"),
        (",", "cannot be empty"),
        ("*a*b*c*d*e*f*g*h*i*j*k*", "too many wildcards"),
        ("host;rm -rf", "invalid characters"),
        ("a\nb", "a\\nb"),
        ("../etc", "invalid sequences"),
        ("/web/", "Regular expressions are not supported"),
        ("-b1", "is not a host"),
        ("b1:x", "Invalid port number"),
        ("a[", "unclosed bracket"),
    ] {
        let error = selector("--exclude", &[pattern]).unwrap_err();
        assert!(error.contains(message), "{pattern}: {error}");
    }
}
