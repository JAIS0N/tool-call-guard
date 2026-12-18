//! Core data types shared by every check.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// A tool call proposed by an AI agent, before it is executed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    /// Name of the tool the agent wants to invoke.
    pub tool: String,
    /// Arguments, usually a JSON object.
    #[serde(default)]
    pub args: Value,
}

impl ToolCall {
    pub fn new(tool: impl Into<String>, args: Value) -> Self {
        Self {
            tool: tool.into(),
            args,
        }
    }
}

/// How serious a finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        };
        f.write_str(s)
    }
}

/// Which family of check produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Arguments do not match the tool's declared schema.
    Schema,
    /// The call breaks a policy rule (unknown tool, denied pattern, size limit...).
    Policy,
    /// A file path argument points outside the approved folders.
    PathEscape,
    /// Personally identifiable information or a secret was found.
    Pii,
    /// Text looks like an instruction aimed at the model (prompt injection).
    Injection,
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Category::Schema => "schema",
            Category::Policy => "policy",
            Category::PathEscape => "path_escape",
            Category::Pii => "pii",
            Category::Injection => "injection",
        };
        f.write_str(s)
    }
}

/// One problem found by a check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub category: Category,
    pub severity: Severity,
    /// Stable machine-readable rule id, e.g. `schema.required` or `pii.us_ssn`.
    pub rule: String,
    /// Human-readable explanation.
    pub message: String,
    /// Where the problem is: a JSON pointer into the arguments/result (e.g. `/path`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

impl Finding {
    pub fn new(
        category: Category,
        severity: Severity,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            category,
            severity,
            rule: rule.into(),
            message: message.into(),
            location: None,
        }
    }

    pub fn at(mut self, location: impl Into<String>) -> Self {
        let loc = location.into();
        self.location = Some(if loc.is_empty() { "/".to_string() } else { loc });
        self
    }
}

/// What the caller should do with the call or result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Nothing found.
    Allow,
    /// Findings below the block threshold; proceed but log.
    Warn,
    /// The tool is marked as needing a human to approve each call.
    RequireApproval,
    /// At least one finding at or above the block threshold.
    Block,
}

/// The outcome of a check: a decision plus the findings behind it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub findings: Vec<Finding>,
}

impl Verdict {
    /// True if the call or result must not go through.
    pub fn is_blocked(&self) -> bool {
        self.decision == Decision::Block
    }

    /// True if anything at all was found (warn, approval or block).
    pub fn is_flagged(&self) -> bool {
        self.decision != Decision::Allow
    }

    /// The most severe finding, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    /// Build a verdict from findings using a block threshold.
    pub fn from_findings(
        findings: Vec<Finding>,
        block_threshold: Severity,
        needs_approval: bool,
    ) -> Self {
        let decision = match findings.iter().map(|f| f.severity).max() {
            Some(s) if s >= block_threshold => Decision::Block,
            _ if needs_approval => Decision::RequireApproval,
            Some(_) => Decision::Warn,
            None => Decision::Allow,
        };
        Self { decision, findings }
    }
}

/// Errors raised while building a guard from configuration.
#[derive(Debug)]
pub enum GuardError {
    /// A regex in the configuration failed to compile.
    InvalidRegex {
        context: String,
        source: regex::Error,
    },
    /// The configuration is structurally wrong.
    InvalidConfig(String),
    /// The configuration could not be parsed as JSON.
    Json(serde_json::Error),
    /// Reading a configuration file failed.
    Io(std::io::Error),
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuardError::InvalidRegex { context, source } => {
                write!(f, "invalid regex in {context}: {source}")
            }
            GuardError::InvalidConfig(msg) => write!(f, "invalid config: {msg}"),
            GuardError::Json(e) => write!(f, "config is not valid JSON: {e}"),
            GuardError::Io(e) => write!(f, "could not read config: {e}"),
        }
    }
}

impl std::error::Error for GuardError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GuardError::InvalidRegex { source, .. } => Some(source),
            GuardError::Json(e) => Some(e),
            GuardError::Io(e) => Some(e),
            GuardError::InvalidConfig(_) => None,
        }
    }
}

impl From<serde_json::Error> for GuardError {
    fn from(e: serde_json::Error) -> Self {
        GuardError::Json(e)
    }
}

impl From<std::io::Error> for GuardError {
    fn from(e: std::io::Error) -> Self {
        GuardError::Io(e)
    }
}

pub(crate) fn compile_regex(pattern: &str, context: &str) -> Result<regex::Regex, GuardError> {
    regex::Regex::new(pattern).map_err(|source| GuardError::InvalidRegex {
        context: context.to_string(),
        source,
    })
}

/// Escape one JSON pointer segment (RFC 6901).
pub(crate) fn pointer_segment(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}
