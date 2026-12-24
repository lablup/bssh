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

//! Makes rules from the configuration, and finds those that could never match.

use std::fmt::Display;
use std::path::{Component, Path};

use super::path::{
    ComponentMatcher, MultiExtensionMatcher, PrefixMatcher, SizeMatcher, normalize_path,
};
use super::pattern::{AllMatcher, CombinedMatcher, GlobMatcher, NotMatcher};
use super::{FilterResult, FilterRule, Matcher, Operation};
use crate::server::config::{
    CompositeLogicType, CompositeRuleConfig, FilterRule as RuleConfig, MatcherConfig,
};
use crate::server::confine::real_path;

/// Matches every path, for rules that depend only on the size.
#[derive(Debug, Clone)]
struct AnyPath;

impl Matcher for AnyPath {
    fn matches(&self, _path: &Path) -> bool {
        true
    }

    fn clone_box(&self) -> Box<dyn Matcher> {
        Box::new(self.clone())
    }

    fn pattern_description(&self) -> String {
        "any".to_string()
    }
}

/// The rules, with each text in the form that `spell` returns.
pub(super) fn rules(
    configs: &[RuleConfig],
    spell: fn(&str) -> String,
    problems: &mut Vec<String>,
) -> Vec<FilterRule> {
    let rules = configs.iter().enumerate();
    rules
        .filter_map(|(index, config)| {
            let mut key = format!("filter.rules[{index}]");
            let name = config.name.clone().unwrap_or_else(|| key.clone());
            if config.name.is_some() {
                key = format!("{key} ({name})");
            }
            let mut compiler = Compiler { spell, problems };
            compiler.rule(&key, name, config)
        })
        .collect()
}

struct Compiler<'a> {
    spell: fn(&str) -> String,
    problems: &'a mut Vec<String>,
}

/// The conditions that rules and the matchers of a composite share.
struct Conditions<'a> {
    pattern: Option<&'a str>,
    path_prefix: Option<&'a str>,
    extensions: Option<&'a [String]>,
    directory: Option<&'a str>,
}

impl Compiler<'_> {
    fn problem(&mut self, key: impl Display, problem: impl Display) {
        self.problems.push(format!("{key}: {problem}"));
    }

    fn rule(&mut self, key: &str, name: String, config: &RuleConfig) -> Option<FilterRule> {
        let before = self.problems.len();
        let mut matchers = self.conditions(
            key,
            &Conditions {
                pattern: config.pattern.as_deref(),
                path_prefix: config.path_prefix.as_deref(),
                extensions: config.extensions.as_deref(),
                directory: config.directory.as_deref(),
            },
        );
        if let Some(composite) = &config.composite {
            matchers.extend(self.composite(&format!("{key}.composite"), composite));
        }
        let size = (config.min_size.is_some() || config.max_size.is_some())
            .then(|| SizeMatcher::new(config.min_size, config.max_size));
        if let (Some(min), Some(max)) = (config.min_size, config.max_size)
            && min > max
        {
            self.problem(key, "min_size is greater than max_size");
        }
        let operations = config.operations.as_ref().map(|names| {
            if names.is_empty() {
                self.problem(key, "operations is empty; remove it for all operations");
            }
            let mut operations = Vec::new();
            for name in names {
                match name.parse::<Operation>() {
                    Ok(operation) => operations.push(operation),
                    Err(_) => {
                        let known: Vec<_> =
                            Operation::all().iter().map(ToString::to_string).collect();
                        self.problem(
                            format!("{key}.operations"),
                            format!("unknown operation {name:?}; use {}", known.join(", ")),
                        );
                    }
                }
            }
            operations
        });
        if config.users.as_ref().is_some_and(Vec::is_empty) {
            self.problem(key, "users is empty; remove it for all users");
        }
        if self.problems.len() > before {
            return None;
        }
        if matchers.is_empty() && size.is_none() {
            self.problem(
                key,
                "a rule needs a condition: pattern, path_prefix, extensions, directory, \
                 composite, min_size or max_size; use pattern: \"*\" for all files",
            );
            return None;
        }
        Some(FilterRule {
            name: Some(name),
            matcher: all(matchers).unwrap_or(Box::new(AnyPath)),
            action: FilterResult::from(&config.action),
            operations,
            users: config.users.clone(),
            size,
        })
    }

    fn conditions(&mut self, key: &str, conditions: &Conditions<'_>) -> Vec<Box<dyn Matcher>> {
        let spell = self.spell;
        let mut matchers: Vec<Box<dyn Matcher>> = Vec::new();
        if let Some(pattern) = conditions.pattern {
            match (pattern_problem(pattern), GlobMatcher::new(&spell(pattern))) {
                (None, Ok(matcher)) => matchers.push(Box::new(matcher)),
                (Some(problem), _) => {
                    self.problem(format!("{key}.pattern"), format!("{pattern:?} {problem}"));
                }
                (None, Err(error)) => {
                    let reason = error.root_cause();
                    self.problem(
                        format!("{key}.pattern"),
                        format!("{pattern:?} is not valid: {reason}"),
                    );
                }
            }
        }
        if let Some(prefix) = conditions.path_prefix {
            if Path::new(prefix).is_absolute() {
                let path = Path::new(prefix);
                let mut places = vec![normalize_path(path)];
                // What the server cannot reach now has no links that it could
                // follow.
                places.extend(real_path(path));
                let places = places.into_iter().map(|place| {
                    let place = spell(&place.to_string_lossy());
                    Box::new(PrefixMatcher::new(place)) as Box<dyn Matcher>
                });
                matchers.push(Box::new(CombinedMatcher::new(places.collect())));
            } else {
                self.problem(
                    format!("{key}.path_prefix"),
                    format!("{prefix:?} is not an absolute path on the host"),
                );
            }
        }
        if let Some(extensions) = conditions.extensions {
            let key = format!("{key}.extensions");
            if extensions.is_empty() {
                self.problem(&key, "the list is empty");
            }
            for extension in extensions {
                if extension.is_empty() || extension.contains(['.', '/']) {
                    self.problem(
                        &key,
                        format!(
                            "{extension:?} is not what follows the last dot of a name; use \
                             \"exe\" for a.exe, and pattern: \"*.tar.gz\" for more than one"
                        ),
                    );
                }
            }
            let extensions = extensions.iter().map(|text| spell(text)).collect();
            matchers.push(Box::new(MultiExtensionMatcher::case_insensitive(
                extensions,
            )));
        }
        if let Some(directory) = conditions.directory {
            let mut parts = Path::new(directory).components();
            let is_name = matches!(
                (parts.next(), parts.next()),
                (Some(Component::Normal(_)), None)
            );
            if is_name && !directory.contains('/') {
                matchers.push(Box::new(ComponentMatcher::new(spell(directory))));
            } else {
                self.problem(
                    format!("{key}.directory"),
                    format!("{directory:?} is not a single name; use path_prefix for a path"),
                );
            }
        }
        matchers
    }

    fn composite(&mut self, key: &str, config: &CompositeRuleConfig) -> Option<Box<dyn Matcher>> {
        let is_not = config.logic_type == CompositeLogicType::Not;
        let configs: Vec<_> = config
            .matchers
            .iter()
            .chain(config.matcher.as_deref())
            .collect();
        if configs.is_empty() {
            self.problem(key, "it has no matchers");
            return None;
        }
        if is_not && configs.len() > 1 {
            self.problem(key, "type not takes one matcher");
            return None;
        }
        if !is_not && config.matcher.is_some() {
            self.problem(key, "matcher is for type not; use matchers");
            return None;
        }
        let key = format!("{key}.matchers");
        let matchers: Vec<_> = configs
            .into_iter()
            .enumerate()
            .filter_map(|(index, config)| self.matcher(&format!("{key}[{index}]"), config))
            .collect();
        Some(match config.logic_type {
            CompositeLogicType::And => all(matchers)?,
            CompositeLogicType::Or => Box::new(CombinedMatcher::new(matchers)),
            CompositeLogicType::Not => Box::new(NotMatcher::new(matchers.into_iter().next()?)),
        })
    }

    fn matcher(&mut self, key: &str, config: &MatcherConfig) -> Option<Box<dyn Matcher>> {
        let before = self.problems.len();
        let mut matchers = self.conditions(
            key,
            &Conditions {
                pattern: config.pattern.as_deref(),
                path_prefix: config.path_prefix.as_deref(),
                extensions: config.extensions.as_deref(),
                directory: config.directory.as_deref(),
            },
        );
        if let Some(inner) = &config.not
            && let Some(inner) = self.matcher(&format!("{key}.not"), inner)
        {
            matchers.push(Box::new(NotMatcher::new(inner)));
        }
        let matcher = all(matchers);
        if matcher.is_none() && self.problems.len() == before {
            self.problem(
                key,
                "a matcher needs a condition: pattern, path_prefix, extensions, directory or not",
            );
        }
        matcher
    }
}

/// One matcher for all conditions, or `None` without any.
fn all(mut matchers: Vec<Box<dyn Matcher>>) -> Option<Box<dyn Matcher>> {
    match matchers.len() {
        0 => None,
        1 => matchers.pop(),
        _ => Some(Box::new(AllMatcher::new(matchers))),
    }
}

/// Why a pattern could never match what it seems to mean.
fn pattern_problem(pattern: &str) -> Option<&'static str> {
    if pattern.is_empty() {
        return Some("is empty");
    }
    if pattern.contains('{') && !pattern.contains("[{]") {
        return Some(
            "has {}, which patterns do not support; use extensions, or a composite with one \
             pattern for each, and [{] for the character itself",
        );
    }
    if !pattern.contains('/') {
        return None;
    }
    if !pattern.starts_with(['/', '*', '?', '[']) {
        return Some("has a / and is compared with the whole path, so it must start with / or *");
    }
    if pattern.ends_with('/') {
        return Some("ends with /, which no path does; use path_prefix or directory");
    }
    let mut parts = pattern.split('/').skip(1);
    parts
        .any(|part| ["", ".", ".."].contains(&part))
        .then_some("has an empty part, . or .., which no path has")
}

#[cfg(test)]
mod tests {
    use crate::server::config::FilterConfig;
    use crate::server::filter::FilterPolicy;

    fn compile(rules: serde_json::Value) -> Result<FilterPolicy, Vec<String>> {
        let config = serde_json::json!({ "enabled": true, "rules": rules });
        let config: FilterConfig = serde_json::from_value(config).unwrap();
        FilterPolicy::compile(&config)
    }

    #[test]
    fn rules_that_could_never_match_are_problems() {
        for (rule, key) in [
            (r#"{}"#, "needs a condition"),
            (r#"{"operations": ["delete"]}"#, "needs a condition"),
            (r#"{"pattern": "["}"#, "rules[0].pattern"),
            (r#"{"pattern": ""}"#, ".pattern"),
            (r#"{"pattern": "*.{key,pem}"}"#, "do not support"),
            (r#"{"pattern": "a/*.key"}"#, "must start with"),
            (r#"{"pattern": "/tmp/"}"#, "ends with /"),
            (r#"{"pattern": "/a/../b"}"#, "empty part"),
            (r#"{"path_prefix": "tmp"}"#, ".path_prefix"),
            (r#"{"path_prefix": ""}"#, ".path_prefix"),
            (r#"{"extensions": []}"#, ".extensions"),
            (r#"{"extensions": [".exe"]}"#, ".extensions"),
            (r#"{"directory": "a/b"}"#, ".directory"),
            (r#"{"directory": ".."}"#, ".directory"),
            (r#"{"pattern": "*", "operations": ["read"]}"#, "\"read\""),
            (r#"{"pattern": "*", "operations": []}"#, "operations"),
            (r#"{"pattern": "*", "users": []}"#, "users"),
            (r#"{"min_size": 2, "max_size": 1}"#, "min_size"),
            (r#"{"composite": {"type": "or"}}"#, ".composite"),
            (
                r#"{"composite": {"type": "or", "matchers": [{}]}}"#,
                ".composite.matchers[0]",
            ),
            (
                r#"{"composite": {"type": "not", "matchers": [{"directory": "a"}, {"directory": "b"}]}}"#,
                "one matcher",
            ),
            (
                r#"{"composite": {"type": "and", "matcher": {"directory": "a"}}}"#,
                "use matchers",
            ),
            (
                r#"{"composite": {"type": "and", "matchers": [{"not": {"pattern": "["}}]}}"#,
                ".matchers[0].not.pattern",
            ),
        ] {
            let mut rule: serde_json::Value = serde_json::from_str(rule).unwrap();
            rule["action"] = "deny".into();
            let problems = compile(serde_json::json!([rule])).unwrap_err();
            assert_eq!(problems.len(), 1, "{rule}: {problems:?}");
            assert!(problems[0].starts_with("filter.rules[0]"), "{problems:?}");
            assert!(problems[0].contains(key), "{rule}: {problems:?}");
        }
    }
}
