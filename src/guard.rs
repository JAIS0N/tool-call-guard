//! The `Guard`: policy configuration plus the two entry points,
//! [`Guard::check_call`] (before a tool runs) and [`Guard::check_result`]
//! (before a tool's output goes back to the model).

use crate::paths::PathSandbox;
use crate::scan::{ScanConfig, Scanner};
use crate::schema::{CompiledSchema, Schema};
use crate::types::{Category, Finding, GuardError, Severity, ToolCall, Verdict, compile_regex};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// What to do with a tool that has no entry in `tools`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownTools {
    /// Block it (recommended).
    #[default]
    Deny,
    /// Let it through with a low-severity warning.
    Warn,
}

/// A regex applied to one argument, selected by JSON pointer.
/// A `*` segment matches every array element or object value.
#[derive(Debug, Clone, Deserialize)]
pub struct ArgRule {
    pub arg: String,
    pub pattern: String,
    #[serde(default)]
    pub reason: Option<String>,
}

fn yes() -> bool {
    true
}

/// Per-tool policy.
#[derive(Debug, Clone, Deserialize)]
pub struct ToolPolicy {
    /// JSON Schema (subset) for the arguments.
    #[serde(default)]
    pub schema: Option<Schema>,
    /// Pointers to arguments that are file paths and must stay inside `approved_roots`.
    #[serde(default)]
    pub path_args: Vec<String>,
    /// Arguments matching any of these are blocked.
    #[serde(default)]
    pub deny: Vec<ArgRule>,
    /// If an argument has allow rules, its value must match at least one.
    #[serde(default)]
    pub allow: Vec<ArgRule>,
    /// Every call needs a human to approve it.
    #[serde(default)]
    pub require_approval: bool,
    /// Maximum size of the serialized arguments.
    #[serde(default)]
    pub max_arg_bytes: Option<usize>,
    /// Scan outgoing string arguments for PII, secrets and injection (data exfiltration).
    #[serde(default)]
    pub scan_args: bool,
    /// Scan this tool's results (turn off only for fully trusted output).
    #[serde(default = "yes")]
    pub scan_result: bool,
    /// Set to false to switch a tool off without deleting its policy.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn high() -> Severity {
    Severity::High
}

/// Top-level configuration, usually loaded from JSON.
#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub tools: BTreeMap<String, ToolPolicy>,
    #[serde(default)]
    pub unknown_tools: UnknownTools,
    /// Folders file-path arguments must stay inside.
    #[serde(default)]
    pub approved_roots: Vec<String>,
    /// Where relative paths resolve from (defaults to the first approved root).
    #[serde(default)]
    pub base_dir: Option<String>,
    /// Also resolve symlinks on the real filesystem.
    #[serde(default)]
    pub resolve_symlinks: bool,
    /// Findings at or above this severity block.
    #[serde(default = "high")]
    pub block_threshold: Severity,
    /// Reject properties not declared in a tool's schema.
    #[serde(default = "yes")]
    pub strict_schemas: bool,
    #[serde(default)]
    pub scan: ScanConfig,
}

struct CompiledRule {
    arg: String,
    regex: Regex,
    reason: Option<String>,
}

struct CompiledTool {
    schema: Option<CompiledSchema>,
    path_args: Vec<String>,
    deny: Vec<CompiledRule>,
    allow: Vec<CompiledRule>,
    require_approval: bool,
    max_arg_bytes: Option<usize>,
    scan_args: bool,
    scan_result: bool,
    enabled: bool,
}

/// Outcome of checking a tool result.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultCheck {
    pub verdict: Verdict,
    /// The result with PII and secrets replaced by `[REDACTED:kind]`.
    pub redacted: Value,
}

/// Validates tool calls and scans tool results according to a [`PolicyConfig`].
pub struct Guard {
    tools: HashMap<String, CompiledTool>,
    unknown_tools: UnknownTools,
    sandbox: Option<PathSandbox>,
    scanner: Scanner,
    block_threshold: Severity,
}

impl Guard {
    /// Compile a configuration. Fails on bad regexes, relative roots, or
    /// path arguments declared without any approved roots.
    pub fn new(config: PolicyConfig) -> Result<Self, GuardError> {
        let sandbox = if config.approved_roots.is_empty() {
            None
        } else {
            let s = PathSandbox::new(&config.approved_roots, config.resolve_symlinks)?;
            Some(match &config.base_dir {
                Some(b) => s.with_base(b)?,
                None => s,
            })
        };

        let mut tools = HashMap::new();
        for (name, p) in &config.tools {
            if !p.path_args.is_empty() && sandbox.is_none() {
                return Err(GuardError::InvalidConfig(format!(
                    "tool '{name}' declares path_args but no approved_roots are configured"
                )));
            }
            let compile_rules =
                |rules: &[ArgRule], kind: &str| -> Result<Vec<CompiledRule>, GuardError> {
                    rules
                        .iter()
                        .map(|r| {
                            Ok(CompiledRule {
                                arg: r.arg.clone(),
                                regex: compile_regex(
                                    &r.pattern,
                                    &format!("tools.{name}.{kind} ({})", r.arg),
                                )?,
                                reason: r.reason.clone(),
                            })
                        })
                        .collect()
                };
            tools.insert(
                name.clone(),
                CompiledTool {
                    schema: p
                        .schema
                        .as_ref()
                        .map(|s| CompiledSchema::compile(s, config.strict_schemas))
                        .transpose()?,
                    path_args: p.path_args.clone(),
                    deny: compile_rules(&p.deny, "deny")?,
                    allow: compile_rules(&p.allow, "allow")?,
                    require_approval: p.require_approval,
                    max_arg_bytes: p.max_arg_bytes,
                    scan_args: p.scan_args,
                    scan_result: p.scan_result,
                    enabled: p.enabled,
                },
            );
        }

        Ok(Self {
            tools,
            unknown_tools: config.unknown_tools,
            sandbox,
            scanner: Scanner::new(config.scan)?,
            block_threshold: config.block_threshold,
        })
    }

    /// Build from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, GuardError> {
        Self::new(serde_json::from_str(json)?)
    }

    /// Build from a JSON file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, GuardError> {
        Self::from_json(&std::fs::read_to_string(path)?)
    }

    pub fn scanner(&self) -> &Scanner {
        &self.scanner
    }

    /// Check a proposed tool call before it runs.
    pub fn check_call(&self, call: &ToolCall) -> Verdict {
        let mut findings = Vec::new();

        let Some(tool) = self.tools.get(&call.tool) else {
            let f = match self.unknown_tools {
                UnknownTools::Deny => Finding::new(
                    Category::Policy,
                    Severity::Critical,
                    "policy.unknown_tool",
                    format!("tool '{}' is not in the allowlist", call.tool),
                ),
                UnknownTools::Warn => Finding::new(
                    Category::Policy,
                    Severity::Low,
                    "policy.unknown_tool",
                    format!("tool '{}' has no policy", call.tool),
                ),
            };
            return Verdict::from_findings(vec![f], self.block_threshold, false);
        };

        if !tool.enabled {
            let f = Finding::new(
                Category::Policy,
                Severity::Critical,
                "policy.tool_disabled",
                format!("tool '{}' is disabled", call.tool),
            );
            return Verdict::from_findings(vec![f], self.block_threshold, false);
        }

        if let Some(max) = tool.max_arg_bytes {
            let size = serde_json::to_string(&call.args)
                .map(|s| s.len())
                .unwrap_or(0);
            if size > max {
                findings.push(Finding::new(
                    Category::Policy,
                    Severity::High,
                    "policy.args_too_large",
                    format!("arguments are {size} bytes, limit is {max}"),
                ));
            }
        }

        if let Some(schema) = &tool.schema {
            findings.extend(schema.validate(&call.args));
        }

        for rule in &tool.deny {
            for (loc, text) in select_strings(&call.args, &rule.arg) {
                if rule.regex.is_match(&text) {
                    let why = rule
                        .reason
                        .clone()
                        .unwrap_or_else(|| format!("matches {}", rule.regex.as_str()));
                    findings.push(
                        Finding::new(
                            Category::Policy,
                            Severity::Critical,
                            "policy.denied_pattern",
                            why,
                        )
                        .at(loc),
                    );
                }
            }
        }

        let mut allow_by_arg: BTreeMap<&str, Vec<&CompiledRule>> = BTreeMap::new();
        for r in &tool.allow {
            allow_by_arg.entry(r.arg.as_str()).or_default().push(r);
        }
        for (arg, rules) in allow_by_arg {
            for (loc, text) in select_strings(&call.args, arg) {
                if !rules.iter().any(|r| r.regex.is_match(&text)) {
                    let hint = rules.iter().find_map(|r| r.reason.clone());
                    findings.push(
                        Finding::new(
                            Category::Policy,
                            Severity::High,
                            "policy.not_allowlisted",
                            hint.unwrap_or_else(|| "value is not on the allowlist".into()),
                        )
                        .at(loc),
                    );
                }
            }
        }

        if let Some(sandbox) = &self.sandbox {
            for arg in &tool.path_args {
                for (loc, text) in select_strings(&call.args, arg) {
                    if let Err(f) = sandbox.check(&text) {
                        findings.push(f.at(loc));
                    }
                }
            }
        }

        if tool.scan_args {
            findings.extend(self.scanner.scan_value(&call.args));
        }

        Verdict::from_findings(findings, self.block_threshold, tool.require_approval)
    }

    /// Check a tool's output before it is shown to the model.
    pub fn check_result(&self, tool: &str, output: &Value) -> ResultCheck {
        let scan = self.tools.get(tool).is_none_or(|t| t.scan_result);
        if !scan {
            return ResultCheck {
                verdict: Verdict::from_findings(Vec::new(), self.block_threshold, false),
                redacted: output.clone(),
            };
        }
        let findings = self.scanner.scan_value(output);
        let redacted = if findings.iter().any(|f| f.category == Category::Pii) {
            self.scanner.redact_value(output)
        } else {
            output.clone()
        };
        ResultCheck {
            verdict: Verdict::from_findings(findings, self.block_threshold, false),
            redacted,
        }
    }

    /// Convenience wrapper for plain-text results.
    pub fn check_result_text(&self, tool: &str, text: &str) -> ResultCheck {
        self.check_result(tool, &Value::String(text.to_string()))
    }
}

/// Select values by JSON pointer (with `*` wildcards) and return them as
/// strings with their concrete locations. Arrays at the end are expanded;
/// numbers and booleans are stringified; objects and null are skipped.
pub(crate) fn select_strings(root: &Value, pointer: &str) -> Vec<(String, String)> {
    let segments: Vec<String> = if pointer.is_empty() || pointer == "/" {
        Vec::new()
    } else {
        pointer
            .trim_start_matches('/')
            .split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect()
    };
    let mut current: Vec<(String, &Value)> = vec![(String::new(), root)];
    for seg in &segments {
        let mut next = Vec::new();
        for (loc, v) in current {
            match (seg.as_str(), v) {
                ("*", Value::Array(items)) => {
                    for (i, item) in items.iter().enumerate() {
                        next.push((format!("{loc}/{i}"), item));
                    }
                }
                ("*", Value::Object(map)) => {
                    for (k, item) in map {
                        next.push((format!("{loc}/{}", crate::types::pointer_segment(k)), item));
                    }
                }
                (key, Value::Object(map)) => {
                    if let Some(item) = map.get(key) {
                        next.push((
                            format!("{loc}/{}", crate::types::pointer_segment(key)),
                            item,
                        ));
                    }
                }
                (idx, Value::Array(items)) => {
                    if let Some(item) = idx.parse::<usize>().ok().and_then(|i| items.get(i)) {
                        next.push((format!("{loc}/{idx}"), item));
                    }
                }
                _ => {}
            }
        }
        current = next;
    }
    let mut out = Vec::new();
    for (loc, v) in current {
        match v {
            Value::String(s) => out.push((loc, s.clone())),
            Value::Number(n) => out.push((loc, n.to_string())),
            Value::Bool(b) => out.push((loc, b.to_string())),
            Value::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    if let Some(s) = item.as_str() {
                        out.push((format!("{loc}/{i}"), s.to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Decision;
    use serde_json::json;

    fn guard() -> Guard {
        Guard::from_json(
            r#"{
            "approved_roots": ["/srv/ws"],
            "tools": {
                "read_file": {
                    "schema": {"type":"object","required":["path"],"properties":{"path":{"type":"string"}}},
                    "path_args": ["/path"]
                },
                "run_shell": {
                    "schema": {"type":"object","required":["cmd"],"properties":{"cmd":{"type":"string"}}},
                    "deny": [{"arg":"/cmd","pattern":"(?i)\\brm\\s+-rf\\b","reason":"recursive delete"}],
                    "require_approval": true
                },
                "http_get": {
                    "allow": [{"arg":"/url","pattern":"^https://api\\.github\\.com/","reason":"only the GitHub API"}]
                },
                "send_email": {"scan_args": true},
                "copy": {"path_args": ["/files/*", "/dest"]}
            }
        }"#,
        )
        .unwrap()
    }

    #[test]
    fn allows_good_call() {
        let v = guard().check_call(&ToolCall::new("read_file", json!({"path":"notes/a.md"})));
        assert_eq!(v.decision, Decision::Allow, "{:?}", v.findings);
    }

    #[test]
    fn blocks_unknown_tool() {
        let v = guard().check_call(&ToolCall::new("delete_db", json!({})));
        assert!(v.is_blocked());
        assert_eq!(v.findings[0].rule, "policy.unknown_tool");
    }

    #[test]
    fn blocks_path_escape_with_location() {
        let v = guard().check_call(&ToolCall::new(
            "read_file",
            json!({"path":"../../etc/passwd"}),
        ));
        assert!(v.is_blocked());
        assert_eq!(v.findings[0].location.as_deref(), Some("/path"));
    }

    #[test]
    fn wildcard_path_args() {
        let v = guard().check_call(&ToolCall::new(
            "copy",
            json!({"files":["a","/etc/x"],"dest":"out"}),
        ));
        assert!(v.is_blocked());
        assert_eq!(v.findings.len(), 1);
        assert_eq!(v.findings[0].location.as_deref(), Some("/files/1"));
    }

    #[test]
    fn deny_and_approval() {
        let g = guard();
        assert!(
            g.check_call(&ToolCall::new("run_shell", json!({"cmd":"rm -rf /"})))
                .is_blocked()
        );
        let v = g.check_call(&ToolCall::new("run_shell", json!({"cmd":"ls -la"})));
        assert_eq!(v.decision, Decision::RequireApproval);
    }

    #[test]
    fn allowlist() {
        let g = guard();
        assert_eq!(
            g.check_call(&ToolCall::new(
                "http_get",
                json!({"url":"https://api.github.com/repos"})
            ))
            .decision,
            Decision::Allow
        );
        assert!(
            g.check_call(&ToolCall::new(
                "http_get",
                json!({"url":"https://evil.example/x"})
            ))
            .is_blocked()
        );
    }

    #[test]
    fn exfiltration_in_args() {
        let v = guard().check_call(&ToolCall::new(
            "send_email",
            json!({"body":"SSN is 123-45-6789"}),
        ));
        assert!(v.is_blocked());
    }

    #[test]
    fn result_redaction() {
        let r = guard().check_result(
            "read_file",
            &json!({"text":"Contact: bob@acme.com, SSN 123-45-6789"}),
        );
        assert!(r.verdict.is_blocked());
        assert_eq!(
            r.redacted,
            json!({"text":"Contact: [REDACTED:email], SSN [REDACTED:us_ssn]"})
        );
    }

    #[test]
    fn config_errors() {
        assert!(Guard::from_json(r#"{"tools":{"x":{"path_args":["/p"]}}}"#).is_err());
        assert!(
            Guard::from_json(r#"{"tools":{"x":{"deny":[{"arg":"/a","pattern":"("}]}}}"#).is_err()
        );
    }
}
