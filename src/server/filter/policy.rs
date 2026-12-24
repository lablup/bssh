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

//! Filter policy engine.
//!
//! This module implements the core policy evaluation logic for file transfer filtering.
//! Policies consist of ordered rules that are evaluated in sequence until a match is found.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;

use super::{FilterResult, Operation, SizeAwareFilter, TransferFilter, compile, spelling};
use crate::server::config::{FilterAction, FilterConfig};
use crate::server::filter::path::{SizeMatcher, normalize_path};

/// Trait for path matchers.
///
/// Implement this trait to create custom pattern matching logic for filter rules.
pub trait Matcher: Send + Sync + fmt::Debug {
    /// Check if the given path matches this matcher's pattern.
    ///
    /// # Arguments
    ///
    /// * `path` - The file path to check
    ///
    /// # Returns
    ///
    /// `true` if the path matches the pattern, `false` otherwise.
    fn matches(&self, path: &Path) -> bool;

    /// Clone the matcher into a boxed trait object.
    fn clone_box(&self) -> Box<dyn Matcher>;

    /// Returns a description of the pattern for logging/debugging.
    fn pattern_description(&self) -> String;
}

impl Clone for Box<dyn Matcher> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

/// A single filter rule.
///
/// Rules combine a matcher with an action and optional constraints on
/// which operations and users the rule applies to.
#[derive(Debug, Clone)]
pub struct FilterRule {
    /// Rule name (for logging and debugging).
    pub name: Option<String>,

    /// Pattern matcher for file paths.
    pub matcher: Box<dyn Matcher>,

    /// Action to take when the rule matches.
    pub action: FilterResult,

    /// Operations this rule applies to.
    /// If `None`, the rule applies to all operations.
    pub operations: Option<Vec<Operation>>,

    /// Users this rule applies to.
    /// If `None`, the rule applies to all users.
    pub users: Option<Vec<String>>,

    /// Sizes this rule applies to. It then matches only regular files.
    pub size: Option<SizeMatcher>,
}

impl FilterRule {
    /// Create a new filter rule with just a matcher and action.
    pub fn new(matcher: Box<dyn Matcher>, action: FilterResult) -> Self {
        Self {
            name: None,
            matcher,
            action,
            operations: None,
            users: None,
            size: None,
        }
    }

    /// Set the rule name.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Limit the rule to specific operations.
    pub fn with_operations(mut self, operations: Vec<Operation>) -> Self {
        self.operations = Some(operations);
        self
    }

    /// Limit the rule to specific users.
    pub fn with_users(mut self, users: Vec<String>) -> Self {
        self.users = Some(users);
        self
    }

    /// Limit the rule to regular files of these sizes.
    pub fn with_size(mut self, size: SizeMatcher) -> Self {
        self.size = Some(size);
        self
    }

    /// Check if this rule applies to the given operation.
    fn applies_to_operation(&self, operation: Operation) -> bool {
        match &self.operations {
            Some(ops) => ops.contains(&operation),
            None => true,
        }
    }

    /// Check if this rule applies to the given user. A name counts in all
    /// spellings that the file system takes as the same, because the login finds
    /// the keys of the user by each of them.
    fn applies_to_user(&self, user: &str) -> bool {
        match &self.users {
            Some(users) => users.iter().any(|name| {
                name == user || (spelling::MATTERS && spelling::same(name) == spelling::same(user))
            }),
            None => true,
        }
    }

    /// Check if this rule matches the given path, operation, and user. The path
    /// is not a regular file, or its size is not known.
    pub fn matches(&self, path: &Path, operation: Operation, user: &str) -> bool {
        self.matches_with_size(path, None, operation, user)
    }

    /// Like [`Self::matches`], for a regular file if there is a `size`.
    pub fn matches_with_size(
        &self,
        path: &Path,
        size: Option<u64>,
        operation: Operation,
        user: &str,
    ) -> bool {
        self.applies_to_operation(operation)
            && self.applies_to_user(user)
            && self
                .size
                .as_ref()
                .is_none_or(|rule| size.is_some_and(|size| rule.matches_size(size)))
            && self.matcher.matches(path)
    }
}

/// What a policy says about one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict<'a> {
    /// The action.
    pub result: FilterResult,
    /// The name of the rule, or `None` for the default action.
    pub rule: Option<&'a str>,
}

/// Filter policy engine.
///
/// The policy engine evaluates an ordered list of rules against file operations.
/// Rules are evaluated in order, and the first matching rule determines the action.
/// If no rules match, the default action is used.
#[derive(Debug, Clone)]
pub struct FilterPolicy {
    /// Ordered list of filter rules.
    rules: Vec<FilterRule>,

    /// The same rules for names in the form of [`spelling::same`], where the
    /// file system takes several spellings for one name. Otherwise empty.
    respelled: Vec<FilterRule>,

    /// Whether `respelled` matches all that `rules` match. Otherwise both decide,
    /// and the stricter result holds.
    respelled_is_enough: bool,

    /// Default action when no rules match.
    default_action: FilterResult,

    /// Whether filtering is enabled.
    enabled: bool,
}

impl Default for FilterPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterPolicy {
    /// Create a new empty filter policy with Allow as the default action.
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            respelled: Vec::new(),
            respelled_is_enough: false,
            default_action: FilterResult::Allow,
            enabled: true,
        }
    }

    /// Set the default action for when no rules match.
    pub fn with_default(mut self, action: FilterResult) -> Self {
        self.default_action = action;
        self
    }

    /// Set whether filtering is enabled.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Add a rule to the policy.
    ///
    /// Rules are evaluated in the order they are added.
    pub fn add_rule(mut self, rule: FilterRule) -> Self {
        if spelling::MATTERS {
            self.respelled.push(rule.clone());
            // Nothing is known about its matcher.
            self.respelled_is_enough = false;
        }
        self.rules.push(rule);
        self
    }

    /// Add multiple rules to the policy.
    pub fn add_rules(self, rules: impl IntoIterator<Item = FilterRule>) -> Self {
        rules.into_iter().fold(self, Self::add_rule)
    }

    /// Get the number of rules in this policy.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Get the default action.
    pub fn default_action(&self) -> FilterResult {
        self.default_action
    }

    /// Whether a rule depends on the size of the file.
    pub fn uses_sizes(&self) -> bool {
        self.rules.iter().any(|rule| rule.size.is_some())
    }

    /// Create a policy from configuration.
    ///
    /// The links in each `path_prefix` are resolved now.
    ///
    /// # Errors
    ///
    /// All rules that are wrong or could never match, with their settings.
    pub fn from_config(config: &FilterConfig) -> Result<Self> {
        Self::compile(config).map_err(|problems| anyhow::anyhow!(problems.join("\n")))
    }

    /// Like [`Self::from_config`], with each problem on its own.
    pub(crate) fn compile(config: &FilterConfig) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let rules = compile::rules(&config.rules, str::to_owned, &mut problems);
        let mut respelled = Vec::new();
        if spelling::MATTERS && problems.is_empty() {
            respelled = compile::rules(&config.rules, spelling::same, &mut problems);
        }
        if !problems.is_empty() {
            return Err(problems);
        }
        Ok(Self {
            rules,
            respelled,
            respelled_is_enough: compile::can_be_respelled(&config.rules),
            default_action: config
                .default_action
                .as_ref()
                .map_or(FilterResult::Allow, FilterResult::from),
            enabled: config.enabled,
        })
    }

    /// What the first rule that matches says, or the default action. `size` is
    /// that of a regular file.
    pub fn evaluate(
        &self,
        path: &Path,
        size: Option<u64>,
        operation: Operation,
        user: &str,
    ) -> Verdict<'_> {
        if !self.enabled {
            return Verdict {
                result: FilterResult::Allow,
                rule: None,
            };
        }
        // Callers resolve the path before. This only makes sure that no rule
        // sees a path with `..`.
        let path = normalize_path(path);
        let first = |rules: &'_ [FilterRule], path: &Path| {
            let position = rules
                .iter()
                .position(|rule| rule.matches_with_size(path, size, operation, user));
            match position.map(|position| &self.rules[position]) {
                Some(rule) => Verdict {
                    result: rule.action,
                    rule: Some(rule.name.as_deref().unwrap_or("without a name")),
                },
                None => Verdict {
                    result: self.default_action,
                    rule: None,
                },
            }
        };
        if !spelling::MATTERS {
            return first(&self.rules, &path);
        }
        let text = path.to_string_lossy();
        let same = spelling::same(&text);
        let verdict = first(&self.respelled, Path::new(&same));
        // Otherwise a name that is written differently from an `allow` rule would
        // be refused.
        if self.respelled_is_enough && spelling::keeps_count(&text, &same) {
            return verdict;
        }
        verdict.stricter(first(&self.rules, &path))
    }
}

impl Verdict<'_> {
    /// The stricter one, or this one if both are the same.
    pub fn stricter(self, other: Self) -> Self {
        if self.result.stricter(other.result) == self.result {
            self
        } else {
            other
        }
    }
}

impl From<&FilterAction> for FilterResult {
    fn from(action: &FilterAction) -> Self {
        match action {
            FilterAction::Allow => Self::Allow,
            FilterAction::Deny => Self::Deny,
            FilterAction::Log => Self::Log,
        }
    }
}

impl TransferFilter for FilterPolicy {
    fn check(&self, path: &Path, operation: Operation, user: &str) -> FilterResult {
        self.evaluate(path, None, operation, user).result
    }

    fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl SizeAwareFilter for FilterPolicy {
    fn check_with_size(
        &self,
        path: &Path,
        size: u64,
        operation: Operation,
        user: &str,
    ) -> FilterResult {
        self.evaluate(path, Some(size), operation, user).result
    }
}

/// A thread-safe, shared filter policy.
///
/// Use this when you need to share a filter policy across multiple handlers.
#[derive(Debug, Clone)]
pub struct SharedFilterPolicy {
    inner: Arc<FilterPolicy>,
}

impl SharedFilterPolicy {
    /// Create a new shared filter policy.
    pub fn new(policy: FilterPolicy) -> Self {
        Self {
            inner: Arc::new(policy),
        }
    }

    /// Get a reference to the inner policy.
    pub fn policy(&self) -> &FilterPolicy {
        &self.inner
    }
}

impl TransferFilter for SharedFilterPolicy {
    fn check(&self, path: &Path, operation: Operation, user: &str) -> FilterResult {
        self.inner.check(path, operation, user)
    }

    fn check_with_dest(
        &self,
        src: &Path,
        dest: &Path,
        operation: Operation,
        user: &str,
    ) -> FilterResult {
        self.inner.check_with_dest(src, dest, operation, user)
    }

    fn is_enabled(&self) -> bool {
        self.inner.is_enabled()
    }
}

impl From<FilterPolicy> for SharedFilterPolicy {
    fn from(policy: FilterPolicy) -> Self {
        SharedFilterPolicy::new(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::filter::path::{ExactMatcher, PrefixMatcher};
    use crate::server::filter::pattern::GlobMatcher;

    #[test]
    fn test_filter_rule_creation() {
        let rule = FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        )
        .with_name("block-keys")
        .with_operations(vec![Operation::Download, Operation::Upload]);

        assert_eq!(rule.name, Some("block-keys".to_string()));
        assert_eq!(rule.action, FilterResult::Deny);
        assert_eq!(
            rule.operations,
            Some(vec![Operation::Download, Operation::Upload])
        );
    }

    #[test]
    fn test_rule_matches_operation() {
        let rule = FilterRule::new(Box::new(GlobMatcher::new("*").unwrap()), FilterResult::Deny)
            .with_operations(vec![Operation::Upload]);

        assert!(rule.applies_to_operation(Operation::Upload));
        assert!(!rule.applies_to_operation(Operation::Download));
    }

    #[test]
    fn test_rule_matches_user() {
        let rule = FilterRule::new(Box::new(GlobMatcher::new("*").unwrap()), FilterResult::Deny)
            .with_users(vec!["alice".to_string(), "bob".to_string()]);

        assert!(rule.applies_to_user("alice"));
        assert!(rule.applies_to_user("bob"));
        assert!(!rule.applies_to_user("charlie"));
        // Where the file system takes these as the same name, both log in.
        assert_eq!(rule.applies_to_user("ALICE"), cfg!(target_os = "macos"));
    }

    #[test]
    fn test_policy_default_allow() {
        let policy = FilterPolicy::new();

        assert_eq!(
            policy.check(Path::new("/any/path"), Operation::Upload, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_default_deny() {
        let policy = FilterPolicy::new().with_default(FilterResult::Deny);

        assert_eq!(
            policy.check(Path::new("/any/path"), Operation::Upload, "user"),
            FilterResult::Deny
        );
    }

    #[test]
    fn test_policy_rule_matching() {
        let policy = FilterPolicy::new()
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.key").unwrap()),
                FilterResult::Deny,
            ))
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.log").unwrap()),
                FilterResult::Log,
            ));

        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/var/log/app.log"), Operation::Download, "user"),
            FilterResult::Log
        );
        assert_eq!(
            policy.check(
                Path::new("/home/user/file.txt"),
                Operation::Download,
                "user"
            ),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_first_match_wins() {
        let policy = FilterPolicy::new()
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.key").unwrap()),
                FilterResult::Allow,
            ))
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*").unwrap()),
                FilterResult::Deny,
            ));

        // *.key matches first, so Allow
        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_with_user_restriction() {
        let policy = FilterPolicy::new()
            .add_rule(
                FilterRule::new(Box::new(PrefixMatcher::new("/admin")), FilterResult::Deny)
                    .with_users(vec!["guest".to_string()]),
            )
            .with_default(FilterResult::Allow);

        // Guest user is denied
        assert_eq!(
            policy.check(Path::new("/admin/config"), Operation::Download, "guest"),
            FilterResult::Deny
        );
        // Admin user is allowed
        assert_eq!(
            policy.check(Path::new("/admin/config"), Operation::Download, "admin"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_with_operation_restriction() {
        let policy = FilterPolicy::new()
            .add_rule(
                FilterRule::new(
                    Box::new(GlobMatcher::new("*.log").unwrap()),
                    FilterResult::Deny,
                )
                .with_operations(vec![Operation::Delete]),
            )
            .with_default(FilterResult::Allow);

        // Delete is denied
        assert_eq!(
            policy.check(Path::new("/var/app.log"), Operation::Delete, "user"),
            FilterResult::Deny
        );
        // Download is allowed
        assert_eq!(
            policy.check(Path::new("/var/app.log"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_disabled() {
        let policy = FilterPolicy::new()
            .with_enabled(false)
            .with_default(FilterResult::Deny)
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*").unwrap()),
                FilterResult::Deny,
            ));

        // When disabled, always allow
        assert_eq!(
            policy.check(Path::new("/any/path"), Operation::Upload, "user"),
            FilterResult::Allow
        );
        assert!(!policy.is_enabled());
    }

    #[test]
    fn test_shared_filter_policy() {
        let policy = FilterPolicy::new().add_rule(FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        ));

        let shared = SharedFilterPolicy::new(policy);

        assert_eq!(
            shared.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            shared.check(Path::new("/home/file.txt"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_exact_matcher() {
        let policy = FilterPolicy::new().add_rule(FilterRule::new(
            Box::new(ExactMatcher::new("/etc/passwd")),
            FilterResult::Deny,
        ));

        assert_eq!(
            policy.check(Path::new("/etc/passwd"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/etc/passwd.bak"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_rule_count_and_default_action() {
        let policy = FilterPolicy::new()
            .with_default(FilterResult::Deny)
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.txt").unwrap()),
                FilterResult::Allow,
            ))
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.log").unwrap()),
                FilterResult::Log,
            ));

        assert_eq!(policy.rule_count(), 2);
        assert_eq!(policy.default_action(), FilterResult::Deny);
    }

    #[test]
    fn test_policy_add_rules() {
        let rules = vec![
            FilterRule::new(
                Box::new(GlobMatcher::new("*.key").unwrap()),
                FilterResult::Deny,
            ),
            FilterRule::new(
                Box::new(GlobMatcher::new("*.pem").unwrap()),
                FilterResult::Deny,
            ),
        ];

        let policy = FilterPolicy::new().add_rules(rules);

        assert_eq!(policy.rule_count(), 2);
        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/etc/cert.pem"), Operation::Download, "user"),
            FilterResult::Deny
        );
    }

    #[test]
    fn test_from_config_with_glob_pattern() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("block-keys".to_string()),
                pattern: Some("*.key".to_string()),
                action: FilterAction::Deny,
                operations: Some(vec!["download".to_string()]),
                users: Some(vec!["alice".to_string()]),
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert!(policy.is_enabled());
        assert_eq!(policy.rule_count(), 1);
        assert_eq!(policy.default_action(), FilterResult::Allow);

        // Test that the rule works correctly
        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "alice"),
            FilterResult::Deny
        );
        // Different user should be allowed
        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "bob"),
            FilterResult::Allow
        );
        // Different operation should be allowed
        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Upload, "alice"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_from_config_with_prefix() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Deny),
            rules: vec![FilterRuleConfig {
                name: Some("allow-home".to_string()),
                path_prefix: Some("/home".to_string()),
                action: FilterAction::Allow,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert_eq!(policy.default_action(), FilterResult::Deny);

        // Path under /home should be allowed
        assert_eq!(
            policy.check(Path::new("/home/user/file.txt"), Operation::Upload, "user"),
            FilterResult::Allow
        );
        // Path outside /home should be denied (default action)
        assert_eq!(
            policy.check(Path::new("/etc/passwd"), Operation::Download, "user"),
            FilterResult::Deny
        );
    }

    #[test]
    fn test_from_config_invalid_rule() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        // Rule with neither pattern nor path_prefix should fail
        let config = FilterConfig {
            enabled: true,
            default_action: None,
            rules: vec![FilterRuleConfig {
                name: Some("invalid".to_string()),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let result = FilterPolicy::from_config(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_config_invalid_glob_pattern() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: true,
            default_action: None,
            rules: vec![FilterRuleConfig {
                pattern: Some("[".to_string()), // Invalid glob pattern
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let result = FilterPolicy::from_config(&config);
        assert!(result.is_err());
    }

    #[test]
    fn test_from_config_disabled() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: false,
            default_action: Some(FilterAction::Deny),
            rules: vec![FilterRuleConfig {
                pattern: Some("*".to_string()),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert!(!policy.is_enabled());
        // When disabled, all operations should be allowed
        assert_eq!(
            policy.check(Path::new("/etc/shadow"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_shared_filter_policy_check_with_dest() {
        let policy = FilterPolicy::new().add_rule(FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        ));

        let shared = SharedFilterPolicy::new(policy);

        // Both paths safe
        assert_eq!(
            shared.check_with_dest(
                Path::new("/home/src.txt"),
                Path::new("/home/dest.txt"),
                Operation::Rename,
                "user"
            ),
            FilterResult::Allow
        );

        // Source is blocked
        assert_eq!(
            shared.check_with_dest(
                Path::new("/home/secret.key"),
                Path::new("/home/dest.txt"),
                Operation::Rename,
                "user"
            ),
            FilterResult::Deny
        );

        // Destination is blocked
        assert_eq!(
            shared.check_with_dest(
                Path::new("/home/src.txt"),
                Path::new("/home/secret.key"),
                Operation::Rename,
                "user"
            ),
            FilterResult::Deny
        );
    }

    #[test]
    fn test_shared_filter_policy_is_enabled() {
        let policy = FilterPolicy::new().with_enabled(false);
        let shared = SharedFilterPolicy::new(policy);

        assert!(!shared.is_enabled());
    }

    #[test]
    fn test_shared_filter_policy_policy_accessor() {
        let policy = FilterPolicy::new()
            .with_default(FilterResult::Deny)
            .add_rule(FilterRule::new(
                Box::new(GlobMatcher::new("*.txt").unwrap()),
                FilterResult::Allow,
            ));

        let shared = SharedFilterPolicy::new(policy);
        let inner = shared.policy();

        assert_eq!(inner.rule_count(), 1);
        assert_eq!(inner.default_action(), FilterResult::Deny);
    }

    #[test]
    fn test_shared_filter_policy_from_impl() {
        let policy = FilterPolicy::new().add_rule(FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        ));

        // Test From<FilterPolicy> for SharedFilterPolicy
        let shared: SharedFilterPolicy = policy.into();

        assert_eq!(
            shared.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Deny
        );
    }

    #[test]
    fn test_filter_rule_matches_full() {
        let rule = FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        )
        .with_name("block-keys")
        .with_operations(vec![Operation::Download])
        .with_users(vec!["alice".to_string()]);

        // All conditions match
        assert!(rule.matches(Path::new("/etc/secret.key"), Operation::Download, "alice"));

        // Wrong operation
        assert!(!rule.matches(Path::new("/etc/secret.key"), Operation::Upload, "alice"));

        // Wrong user
        assert!(!rule.matches(Path::new("/etc/secret.key"), Operation::Download, "bob"));

        // Wrong path
        assert!(!rule.matches(Path::new("/etc/secret.txt"), Operation::Download, "alice"));
    }

    #[test]
    fn test_filter_rule_matches_no_restrictions() {
        let rule = FilterRule::new(
            Box::new(GlobMatcher::new("*.key").unwrap()),
            FilterResult::Deny,
        );

        // No operation or user restrictions - should match all operations and users
        assert!(rule.matches(Path::new("/etc/secret.key"), Operation::Download, "anyuser"));
        assert!(rule.matches(Path::new("/etc/secret.key"), Operation::Upload, "anyuser"));
        assert!(rule.matches(Path::new("/etc/secret.key"), Operation::Delete, "anyuser"));
    }

    #[test]
    fn test_from_config_with_extensions() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("block-executables".to_string()),
                extensions: Some(vec!["exe".to_string(), "bat".to_string(), "sh".to_string()]),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert_eq!(
            policy.check(Path::new("/uploads/malware.exe"), Operation::Upload, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/scripts/script.bat"), Operation::Upload, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/scripts/script.sh"), Operation::Upload, "user"),
            FilterResult::Deny
        );
        // Different extension should be allowed
        assert_eq!(
            policy.check(Path::new("/docs/document.pdf"), Operation::Upload, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_from_config_with_directory() {
        use crate::server::config::{FilterAction, FilterConfig, FilterRule as FilterRuleConfig};

        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("block-git".to_string()),
                directory: Some(".git".to_string()),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert_eq!(
            policy.check(
                Path::new("/project/.git/config"),
                Operation::Download,
                "user"
            ),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(
                Path::new("/home/user/.git/HEAD"),
                Operation::Download,
                "user"
            ),
            FilterResult::Deny
        );
        // File without .git component should be allowed
        assert_eq!(
            policy.check(
                Path::new("/project/src/main.rs"),
                Operation::Download,
                "user"
            ),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_from_config_with_composite_and() {
        use crate::server::config::{
            CompositeLogicType, CompositeRuleConfig, FilterAction, FilterConfig,
            FilterRule as FilterRuleConfig, MatcherConfig,
        };

        // Deny .env files that are NOT in /home
        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("protect-env".to_string()),
                composite: Some(CompositeRuleConfig {
                    logic_type: CompositeLogicType::And,
                    matchers: vec![
                        MatcherConfig {
                            pattern: Some("*.env".to_string()),
                            ..Default::default()
                        },
                        MatcherConfig {
                            not: Some(Box::new(MatcherConfig {
                                path_prefix: Some("/home".to_string()),
                                ..Default::default()
                            })),
                            ..Default::default()
                        },
                    ],
                    matcher: None,
                }),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        // .env outside /home should be denied
        assert_eq!(
            policy.check(Path::new("/etc/app/.env"), Operation::Download, "user"),
            FilterResult::Deny
        );
        // .env inside /home should be allowed
        assert_eq!(
            policy.check(Path::new("/home/user/.env"), Operation::Download, "user"),
            FilterResult::Allow
        );
        // Non-.env file outside /home should be allowed
        assert_eq!(
            policy.check(Path::new("/etc/passwd"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_from_config_with_composite_or() {
        use crate::server::config::{
            CompositeLogicType, CompositeRuleConfig, FilterAction, FilterConfig,
            FilterRule as FilterRuleConfig, MatcherConfig,
        };

        // Block .key OR .pem files
        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("block-secrets".to_string()),
                composite: Some(CompositeRuleConfig {
                    logic_type: CompositeLogicType::Or,
                    matchers: vec![
                        MatcherConfig {
                            pattern: Some("*.key".to_string()),
                            ..Default::default()
                        },
                        MatcherConfig {
                            pattern: Some("*.pem".to_string()),
                            ..Default::default()
                        },
                    ],
                    matcher: None,
                }),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        assert_eq!(
            policy.check(Path::new("/etc/secret.key"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/etc/cert.pem"), Operation::Download, "user"),
            FilterResult::Deny
        );
        assert_eq!(
            policy.check(Path::new("/etc/file.txt"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_from_config_with_composite_not() {
        use crate::server::config::{
            CompositeLogicType, CompositeRuleConfig, FilterAction, FilterConfig,
            FilterRule as FilterRuleConfig, MatcherConfig,
        };

        // Allow only files in /data (deny everything else)
        let config = FilterConfig {
            enabled: true,
            default_action: Some(FilterAction::Allow),
            rules: vec![FilterRuleConfig {
                name: Some("whitelist-data".to_string()),
                composite: Some(CompositeRuleConfig {
                    logic_type: CompositeLogicType::Not,
                    matchers: vec![],
                    matcher: Some(Box::new(MatcherConfig {
                        path_prefix: Some("/data".to_string()),
                        ..Default::default()
                    })),
                }),
                action: FilterAction::Deny,
                ..Default::default()
            }],
        };

        let policy = FilterPolicy::from_config(&config).unwrap();

        // Files outside /data should be denied
        assert_eq!(
            policy.check(Path::new("/etc/passwd"), Operation::Download, "user"),
            FilterResult::Deny
        );
        // Files inside /data should be allowed
        assert_eq!(
            policy.check(Path::new("/data/file.csv"), Operation::Download, "user"),
            FilterResult::Allow
        );
    }

    #[test]
    fn test_policy_path_traversal_protection() {
        // Test that path traversal attempts are properly normalized and matched
        let policy = FilterPolicy::new()
            .add_rule(FilterRule::new(
                Box::new(PrefixMatcher::new("/etc")),
                FilterResult::Deny,
            ))
            .with_default(FilterResult::Allow);

        // Direct path should be denied
        assert_eq!(
            policy.check(Path::new("/etc/passwd"), Operation::Download, "user"),
            FilterResult::Deny
        );

        // Path traversal attempt should also be denied (normalized to /etc/passwd)
        assert_eq!(
            policy.check(Path::new("/var/../etc/passwd"), Operation::Download, "user"),
            FilterResult::Deny
        );

        // Another traversal pattern
        assert_eq!(
            policy.check(
                Path::new("/home/user/../../etc/shadow"),
                Operation::Download,
                "user"
            ),
            FilterResult::Deny
        );

        // Path outside /etc should be allowed
        assert_eq!(
            policy.check(
                Path::new("/home/user/file.txt"),
                Operation::Download,
                "user"
            ),
            FilterResult::Allow
        );
    }
}
