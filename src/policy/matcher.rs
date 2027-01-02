use percent_encoding::percent_decode_str;
use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::protocol::{Decision, McpCall, Severity};

use super::PolicyError;

/// Keep the original spelling for policies that explicitly name a Unicode tool.
pub(super) struct ToolName<'a> {
    raw: &'a str,
    normalized: Option<String>,
    confusable: Option<String>,
}

impl<'a> ToolName<'a> {
    pub(super) fn new(raw: &'a str) -> Self {
        let normalized = (!raw.is_ascii()).then(|| raw.nfkc().collect::<String>());
        let confusable = normalized
            .as_deref()
            .filter(|name| !name.is_ascii())
            .map(|name| name.chars().map(ascii_lookalike).collect());
        Self {
            raw,
            normalized,
            confusable,
        }
    }
}

/// Apply single-letter UTS #39 mappings only. A full skeleton also rewrites
/// ordinary ASCII letters (e.g. m to rn), changing the policy's regex input.
fn ascii_lookalike(c: char) -> char {
    if c.is_ascii() {
        return c;
    }
    let mut buf = [0; 4];
    let mut skeleton = unicode_security::skeleton(c.encode_utf8(&mut buf));
    match (skeleton.next(), skeleton.next()) {
        (Some(letter), None) if letter.is_ascii_alphabetic() => letter,
        _ => c,
    }
}

/// Compute alternate path spellings once per call. Never rewrite forwarded arguments.
pub(super) struct MatchInput<'a> {
    tool: ToolName<'a>,
    text: String,
    paths: Vec<String>,
}

impl<'a> MatchInput<'a> {
    pub(super) fn new(call: &'a McpCall) -> Self {
        let text = call.argument_text();
        let mut paths = Vec::new();
        if text.contains('%') {
            paths.push(percent_decode_str(&text).decode_utf8_lossy().into_owned());
        }
        let decoded = paths.first().unwrap_or(&text);
        if decoded.contains("/.") || decoded.contains('\\') || decoded.starts_with("./") {
            // Keep whole paths with spaces as well as paths inside commands.
            let collapsed = collapse_paths(decoded, |c| c == '\n');
            let embedded =
                collapse_paths(decoded, |c| c.is_whitespace() || "'\";|&()<>`=".contains(c));
            let embedded_changed = embedded != *decoded && embedded != collapsed;
            if collapsed != *decoded {
                paths.push(collapsed);
            }
            if embedded_changed {
                paths.push(embedded);
            }
        }
        Self {
            tool: ToolName::new(call.tool_name()),
            text,
            paths,
        }
    }
}

fn collapse_paths(text: &str, boundary: impl Fn(char) -> bool) -> String {
    let mut result = String::with_capacity(text.len());
    let mut start = 0;
    for (end, separator) in text.match_indices(boundary) {
        collapse_path(&text[start..end], &mut result);
        result.push_str(separator);
        start = end + separator.len();
    }
    collapse_path(&text[start..], &mut result);
    result
}

fn collapse_path(mut path: &str, result: &mut String) {
    // A URI's scheme and authority are outside the path and cannot be popped.
    if let Some((_, rest)) = path.split_once("://") {
        let authority = rest.find('/').unwrap_or(rest.len());
        let (prefix, suffix) = path.split_at(path.len() - rest.len() + authority);
        result.push_str(prefix);
        path = suffix;
    }
    if !path.contains("/.") && !path.contains('\\') && !path.starts_with("./") {
        result.push_str(path);
        return;
    }
    let absolute = path.starts_with(['/', '\\']);
    let mut segments = Vec::new();
    for segment in path.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." if !segments.is_empty() && segments.last() != Some(&"..") => {
                segments.pop();
            }
            ".." if absolute => {}
            _ => segments.push(segment),
        }
    }
    if absolute {
        result.push('/');
    }
    result.push_str(&segments.join("/"));
}

/// A tool-name regex with the argument regexes that must also match.
#[derive(Clone, Debug)]
pub(super) struct Matcher {
    tool: Regex,
    args: Vec<Regex>,
    normalize_paths: bool,
}

impl Matcher {
    pub(super) fn compile(
        id: &str,
        tool_regex: &str,
        arg_regexes: &[String],
        normalize_paths: bool,
    ) -> Result<Self, PolicyError> {
        let compile = |pattern: &str| {
            Regex::new(pattern).map_err(|source| PolicyError::Regex {
                rule_id: id.to_string(),
                source,
            })
        };
        Ok(Self {
            tool: compile(tool_regex)?,
            normalize_paths,
            args: arg_regexes
                .iter()
                .map(|pattern| compile(pattern))
                .collect::<Result<_, _>>()?,
        })
    }

    pub(super) fn matches(&self, input: &MatchInput<'_>) -> bool {
        self.matches_tool(&input.tool)
            && (self.args.is_empty()
                || self.args.iter().any(|re| {
                    re.is_match(&input.text)
                        || (self.normalize_paths
                            && input.paths.iter().any(|path| re.is_match(path)))
                }))
    }

    pub(super) fn matches_tool(&self, name: &ToolName<'_>) -> bool {
        self.tool.is_match(name.raw)
            || name
                .normalized
                .as_deref()
                .is_some_and(|s| self.tool.is_match(s))
            || name
                .confusable
                .as_deref()
                .is_some_and(|s| self.tool.is_match(s))
    }
}

#[derive(Clone, Debug)]
pub(super) struct CompiledRule {
    pub(super) id: String,
    pub(super) description: String,
    pub(super) when_tainted: bool,
    pub(super) has_arg_regexes: bool,
    pub(super) decision: Decision,
    pub(super) severity: Severity,
    pub(super) matcher: Matcher,
}

/// Ranks decisions so that deny beats require-approval beats allow.
pub(super) fn priority(decision: Decision) -> u8 {
    match decision {
        Decision::Deny => 3,
        Decision::RequireApproval => 2,
        Decision::Allow => 1,
    }
}
