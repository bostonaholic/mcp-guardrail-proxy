//! Declarative TOML policy engine that turns an MCP call and the session taint into a decision.

mod matcher;

use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

use serde::Deserialize;

use crate::control_plane::{ControlPlaneError, PolicyProvider};
use crate::protocol::{Decision, McpCall, Severity};
use crate::taint::{ArgSensitivity, SessionTaintState, SourceCategory};

use matcher::{CompiledRule, MatchInput, Matcher, ToolName, priority};

/// The rule id reported when no rule applies.
const DEFAULT_ALLOW_RULE_ID: &str = "default-allow";

/// The rule id the proxy reports when the audit sink fails.
const AUDIT_SINK_FAILURE_RULE_ID: &str = "audit-sink-failure";

/// The reason reported when no rule applies.
const NO_RULE_MATCHED_REASON: &str = "no rule matched";

/// The text of `policies/default-policy.toml`, compiled into the binary.
const EMBEDDED_DEFAULT_POLICY: &str = include_str!("../policies/default-policy.toml");

/// A parsed policy file, before its regexes are compiled.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    /// Tools whose forwarded calls taint the session.
    #[serde(default)]
    pub taint_sources: Vec<TaintSourceRule>,
    /// Rules that decide each call; file order breaks ties.
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

/// One `[[taint_sources]]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintSourceRule {
    /// The unique id of this source.
    pub id: String,
    /// What makes the tool untrusted.
    pub description: String,
    /// Regex searched in the tool name.
    pub tool_regex: String,
    /// Regexes searched in the argument text; empty means any arguments.
    #[serde(default)]
    pub arg_regexes: Vec<String>,
}

/// One `[[rules]]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    /// The unique id of this rule.
    pub id: String,
    /// The reason reported when this rule wins.
    pub description: String,
    /// Regex searched in the tool name.
    pub tool_regex: String,
    /// Whether the rule applies only in a tainted session.
    #[serde(default)]
    pub when_tainted: bool,
    /// Regexes searched in the argument text; empty means any arguments.
    #[serde(default)]
    pub arg_regexes: Vec<String>,
    /// Also search percent-decoded paths with dot segments resolved.
    #[serde(default)]
    pub normalize_paths: bool,
    /// What the proxy does when the rule wins.
    pub decision: Decision,
    /// How serious a match is.
    pub severity: Severity,
}

/// Why a policy failed to load.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The text is not a valid policy file.
    #[error("invalid policy file: {0}")]
    Toml(#[from] toml::de::Error),
    /// A regex in a rule or taint source does not compile.
    #[error("invalid regex in `{rule_id}`: {source}")]
    Regex {
        /// The id of the rule or taint source that holds the regex.
        rule_id: String,
        /// The compile error.
        #[source]
        source: regex::Error,
    },
    /// An id repeats or uses a reserved name.
    #[error("duplicate or reserved rule id `{0}`")]
    DuplicateRuleId(String),
    /// The policy file could not be read.
    #[error("cannot read policy file: {0}")]
    Io(#[from] std::io::Error),
    /// The policy provider failed.
    #[error("policy provider failed: {0}")]
    Provider(#[from] ControlPlaneError),
}

/// A policy with every regex compiled once.
#[derive(Clone, Debug)]
pub struct PolicyEngine {
    sources: Vec<Matcher>,
    rules: Vec<CompiledRule>,
}

/// The outcome of evaluating one call.
#[derive(Clone, Debug, PartialEq)]
pub struct Evaluation {
    /// What the proxy does with the call.
    pub decision: Decision,
    /// The id of the winning rule, or `default-allow`.
    pub rule_id: String,
    /// The winning rule's severity.
    pub severity: Severity,
    /// The winning rule's description.
    pub reason: String,
    /// What kind of tool the call reaches.
    pub category: SourceCategory,
    /// Whether the call's arguments carry sensitive data.
    pub sensitivity: ArgSensitivity,
    /// Every applicable rule id, in file order.
    pub matched_rule_ids: Vec<String>,
    /// Microseconds spent on classification and evaluation.
    pub latency_us: u64,
}

impl PolicyEngine {
    /// Loads a policy from TOML text.
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let file: PolicyFile = toml::from_str(text)?;
        let mut seen: HashSet<&str> =
            HashSet::from([DEFAULT_ALLOW_RULE_ID, AUDIT_SINK_FAILURE_RULE_ID]);
        let mut sources = Vec::with_capacity(file.taint_sources.len());
        for source in &file.taint_sources {
            if !seen.insert(&source.id) {
                return Err(PolicyError::DuplicateRuleId(source.id.clone()));
            }
            sources.push(Matcher::compile(
                &source.id,
                &source.tool_regex,
                &source.arg_regexes,
                false,
            )?);
        }
        let mut rules = Vec::with_capacity(file.rules.len());
        for rule in &file.rules {
            if !seen.insert(&rule.id) {
                return Err(PolicyError::DuplicateRuleId(rule.id.clone()));
            }
            rules.push(CompiledRule {
                id: rule.id.clone(),
                description: rule.description.clone(),
                when_tainted: rule.when_tainted,
                has_arg_regexes: !rule.arg_regexes.is_empty(),
                decision: rule.decision,
                severity: rule.severity,
                matcher: Matcher::compile(
                    &rule.id,
                    &rule.tool_regex,
                    &rule.arg_regexes,
                    rule.normalize_paths,
                )?,
            });
        }
        Ok(Self { sources, rules })
    }

    /// Loads a policy from the TOML file at `path`.
    pub fn from_path(path: &Path) -> Result<Self, PolicyError> {
        Self::from_toml(&std::fs::read_to_string(path)?)
    }

    /// Loads the policy that `provider` supplies.
    pub fn from_provider(provider: &dyn PolicyProvider) -> Result<Self, PolicyError> {
        Self::from_toml(&provider.policy_source()?)
    }

    /// Loads the default policy compiled into the binary from `policies/default-policy.toml`.
    pub fn embedded_default() -> Result<Self, PolicyError> {
        Self::from_toml(EMBEDDED_DEFAULT_POLICY)
    }

    /// The number of rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// The number of taint sources.
    pub fn taint_source_count(&self) -> usize {
        self.sources.len()
    }

    /// The ids, in file order, of the rules that read argument text for `tool_name`, in any session.
    ///
    /// A listed rule applies only to a call whose argument text one of its regexes matches.
    /// `when_tainted` and decision priority do not filter the list.
    pub fn argument_rule_ids(&self, tool_name: &str) -> Vec<String> {
        let tool_name = ToolName::new(tool_name);
        self.rules
            .iter()
            .filter(|rule| rule.has_arg_regexes && rule.matcher.matches_tool(&tool_name))
            .map(|rule| rule.id.clone())
            .collect()
    }

    /// Maps `call` onto the model's category and sensitivity, ignoring session taint.
    pub fn classify(&self, call: &McpCall) -> (SourceCategory, ArgSensitivity) {
        self.classify_text(&MatchInput::new(call))
    }

    /// Decides `call` under the current session taint.
    pub fn evaluate(&self, call: &McpCall, taint: &SessionTaintState) -> Evaluation {
        let started = Instant::now();
        let input = MatchInput::new(call);
        let (category, sensitivity) = self.classify_text(&input);

        let tainted = taint.is_tainted();
        let applicable: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|rule| (!rule.when_tainted || tainted) && rule.matcher.matches(&input))
            .collect();
        let matched_rule_ids = applicable.iter().map(|rule| rule.id.clone()).collect();
        let top = applicable.iter().map(|rule| priority(rule.decision)).max();
        let winner = applicable
            .iter()
            .find(|rule| Some(priority(rule.decision)) == top);

        let (decision, rule_id, severity, reason) = match winner {
            Some(rule) => (
                rule.decision,
                rule.id.clone(),
                rule.severity,
                rule.description.clone(),
            ),
            None => (
                Decision::Allow,
                DEFAULT_ALLOW_RULE_ID.to_string(),
                Severity::Low,
                NO_RULE_MATCHED_REASON.to_string(),
            ),
        };
        Evaluation {
            decision,
            rule_id,
            severity,
            reason,
            category,
            sensitivity,
            matched_rule_ids,
            latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        }
    }

    fn classify_text(&self, input: &MatchInput<'_>) -> (SourceCategory, ArgSensitivity) {
        let sensitive = self.rules.iter().any(|rule| {
            !rule.when_tainted
                && rule.decision == Decision::Deny
                && rule.has_arg_regexes
                && rule.matcher.matches(input)
        });
        let sensitivity = if sensitive {
            ArgSensitivity::Sensitive
        } else {
            ArgSensitivity::Safe
        };
        let category = if self.sources.iter().any(|source| source.matches(input)) {
            SourceCategory::UntrustedSource
        } else if self.rules.iter().any(|rule| {
            rule.when_tainted && rule.decision != Decision::Allow && rule.matcher.matches(input)
        }) {
            SourceCategory::PrivilegedSink
        } else {
            SourceCategory::Benign
        };
        (category, sensitivity)
    }
}

#[cfg(test)]
mod tests;
