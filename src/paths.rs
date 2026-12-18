//! Keeps file access inside approved folders.
//!
//! Paths are normalized lexically (no filesystem access) so the check behaves
//! the same for Unix paths (`/srv/data`) and Windows paths (`C:\Users\me\proj`,
//! `\\server\share`) on any host. `..` segments are resolved, backslashes are
//! treated as separators, Windows paths compare case-insensitively, and the
//! root check is per path component, so `/data/app2` is not inside `/data/app`.
//!
//! Optionally, symlinks can be resolved against the real filesystem to catch a
//! link inside an approved folder that points outside it.

use crate::types::{Category, Finding, GuardError, Severity};
use std::path::{Path, PathBuf};

/// A normalized absolute path: a prefix plus components.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NormPath {
    /// `/` for Unix, `c:` for a drive, `//server/share` for UNC.
    prefix: String,
    components: Vec<String>,
    /// Windows paths compare case-insensitively.
    case_insensitive: bool,
}

impl NormPath {
    fn starts_with(&self, root: &NormPath) -> bool {
        if self.prefix != root.prefix || self.components.len() < root.components.len() {
            return false;
        }
        let ci = self.case_insensitive || root.case_insensitive;
        self.components.iter().zip(&root.components).all(|(a, b)| {
            if ci {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        })
    }

    fn render(&self) -> String {
        let sep = if self.case_insensitive { "\\" } else { "/" };
        let prefix = if self.case_insensitive {
            self.prefix.replace('/', "\\").to_uppercase()
        } else {
            self.prefix.clone()
        };
        let body = self.components.join(sep);
        match prefix.as_str() {
            "/" => format!("/{body}"),
            p if p.ends_with(':') => format!("{p}\\{body}"),
            p => {
                if body.is_empty() {
                    p.to_string()
                } else {
                    format!("{p}\\{body}")
                }
            }
        }
    }
}

/// Split a raw path into (prefix, rest). Returns `None` for relative paths.
fn split_prefix(s: &str) -> Option<(String, &str, bool)> {
    let b = s.as_bytes();
    if let Some(unc) = s.strip_prefix("//") {
        // UNC: //server/share/rest
        let mut parts = unc.splitn(3, '/');
        let server = parts.next().unwrap_or("");
        let share = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let prefix = format!(
            "//{}/{}",
            server.to_ascii_lowercase(),
            share.to_ascii_lowercase()
        );
        return Some((prefix, rest, true));
    }
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let prefix = format!("{}:", (b[0] as char).to_ascii_lowercase());
        return Some((prefix, &s[2..], true));
    }
    if let Some(rest) = s.strip_prefix('/') {
        return Some(("/".to_string(), rest, false));
    }
    None
}

/// Resolve `.` and `..` segments onto `base`.
fn push_components(base: &mut Vec<String>, rest: &str) {
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                base.pop();
            }
            p => base.push(p.to_string()),
        }
    }
}

fn normalize_absolute(raw: &str) -> Option<NormPath> {
    let s = raw.replace('\\', "/");
    let (prefix, rest, ci) = split_prefix(&s)?;
    let mut components = Vec::new();
    push_components(&mut components, rest);
    Some(NormPath {
        prefix,
        components,
        case_insensitive: ci,
    })
}

/// Decode `%xx` escapes. Returns `None` if nothing was encoded.
fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut changed = false;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("00");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if changed {
        Some(String::from_utf8_lossy(&out).into_owned())
    } else {
        None
    }
}

/// Approved folders plus the rules for checking a path against them.
#[derive(Debug, Clone)]
pub struct PathSandbox {
    roots: Vec<NormPath>,
    /// Where relative paths are resolved from (defaults to the first root).
    base: NormPath,
    resolve_symlinks: bool,
    real_roots: Vec<PathBuf>,
}

impl PathSandbox {
    /// Build a sandbox. Every root must be absolute.
    pub fn new<S: AsRef<str>>(roots: &[S], resolve_symlinks: bool) -> Result<Self, GuardError> {
        if roots.is_empty() {
            return Err(GuardError::InvalidConfig(
                "path checks need at least one approved root".into(),
            ));
        }
        let mut norm = Vec::new();
        for r in roots {
            let r = r.as_ref();
            let n = normalize_absolute(r).ok_or_else(|| {
                GuardError::InvalidConfig(format!("approved root '{r}' must be an absolute path"))
            })?;
            norm.push(n);
        }
        let real_roots = if resolve_symlinks {
            roots
                .iter()
                .filter_map(|r| std::fs::canonicalize(r.as_ref()).ok())
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            base: norm[0].clone(),
            roots: norm,
            resolve_symlinks,
            real_roots,
        })
    }

    /// Resolve relative paths from `base` instead of the first root.
    pub fn with_base(mut self, base: &str) -> Result<Self, GuardError> {
        self.base = normalize_absolute(base).ok_or_else(|| {
            GuardError::InvalidConfig(format!("base '{base}' must be an absolute path"))
        })?;
        Ok(self)
    }

    /// Check one path. On success returns the normalized absolute path, which
    /// the caller should use when it actually opens the file.
    pub fn check(&self, raw: &str) -> Result<String, Finding> {
        let escape = |rule: &str, sev: Severity, msg: String| {
            Finding::new(Category::PathEscape, sev, format!("path.{rule}"), msg)
        };

        if raw.trim().is_empty() {
            return Err(escape("empty", Severity::High, "path is empty".into()));
        }
        if raw.contains('\0') {
            return Err(escape(
                "null_byte",
                Severity::Critical,
                "path contains a NUL byte".into(),
            ));
        }
        if let Some(decoded) = percent_decode(raw)
            && decoded != raw
        {
            let lowered = raw.to_ascii_lowercase();
            if lowered.contains("%2e") || lowered.contains("%2f") || lowered.contains("%5c") {
                return Err(escape(
                    "encoded_traversal",
                    Severity::Critical,
                    format!("path uses percent-encoded separators or dots ('{decoded}')"),
                ));
            }
        }
        if raw.starts_with('~') {
            return Err(escape(
                "home_expansion",
                Severity::High,
                "path starts with '~' (home directory expansion is not allowed)".into(),
            ));
        }
        let s = raw.replace('\\', "/");
        // `C:foo` (drive-relative) is ambiguous on Windows: refuse it.
        let b = s.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && b.get(2) != Some(&b'/') {
            return Err(escape(
                "drive_relative",
                Severity::High,
                format!("drive-relative path '{raw}' is ambiguous"),
            ));
        }
        // NTFS alternate data streams: `file.txt:secret`.
        let after_prefix = if b.len() >= 2 && b[1] == b':' {
            &s[2..]
        } else {
            &s[..]
        };
        if after_prefix.contains(':') {
            return Err(escape(
                "alternate_stream",
                Severity::High,
                format!("path '{raw}' contains ':' (alternate data stream or device name)"),
            ));
        }

        let norm = match normalize_absolute(&s) {
            Some(n) => n,
            None => {
                let mut n = self.base.clone();
                push_components(&mut n.components, &s);
                n
            }
        };

        if !self.roots.iter().any(|r| norm.starts_with(r)) {
            let traversal = s.split('/').any(|p| p == "..");
            let (rule, sev) = if traversal {
                ("traversal", Severity::Critical)
            } else {
                ("outside_roots", Severity::High)
            };
            return Err(escape(
                rule,
                sev,
                format!(
                    "'{raw}' resolves to '{}', outside the approved folders",
                    norm.render()
                ),
            ));
        }

        if self.resolve_symlinks
            && let Some(real) = resolve_existing(Path::new(&norm.render()))
            && !self.real_roots.iter().any(|r| real.starts_with(r))
        {
            return Err(escape(
                "symlink_escape",
                Severity::Critical,
                format!(
                    "'{raw}' follows a link to '{}', outside the approved folders",
                    real.display()
                ),
            ));
        }

        Ok(norm.render())
    }
}

/// Canonicalize the longest existing ancestor of `p` and re-append the rest.
fn resolve_existing(p: &Path) -> Option<PathBuf> {
    let mut existing = p.to_path_buf();
    let mut tail = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(&existing) {
            let mut out = real;
            for t in tail.iter().rev() {
                out.push(t);
            }
            return Some(out);
        }
        let name = existing.file_name()?.to_os_string();
        tail.push(name);
        if !existing.pop() {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unix() -> PathSandbox {
        PathSandbox::new(&["/srv/agent/workspace", "/tmp/agent"], false).unwrap()
    }

    fn win() -> PathSandbox {
        PathSandbox::new(&[r"C:\Users\jaiso\PyProj"], false).unwrap()
    }

    fn rule(r: Result<String, Finding>) -> String {
        r.unwrap_err().rule
    }

    #[test]
    fn allows_paths_inside_roots() {
        let s = unix();
        assert_eq!(
            s.check("/srv/agent/workspace/a/b.txt").unwrap(),
            "/srv/agent/workspace/a/b.txt"
        );
        assert_eq!(
            s.check("notes/todo.md").unwrap(),
            "/srv/agent/workspace/notes/todo.md"
        );
        assert_eq!(
            s.check("./a/../b.txt").unwrap(),
            "/srv/agent/workspace/b.txt"
        );
        assert!(s.check("/tmp/agent/x").is_ok());
    }

    #[test]
    fn blocks_traversal_and_absolute_escapes() {
        let s = unix();
        assert_eq!(rule(s.check("../../etc/passwd")), "path.traversal");
        assert_eq!(
            rule(s.check("/srv/agent/workspace/../../../etc/shadow")),
            "path.traversal"
        );
        assert_eq!(rule(s.check("/etc/passwd")), "path.outside_roots");
        assert_eq!(rule(s.check("~/.ssh/id_rsa")), "path.home_expansion");
        assert_eq!(rule(s.check("a%2f..%2f..%2fetc")), "path.encoded_traversal");
        assert_eq!(rule(s.check("a\0b")), "path.null_byte");
    }

    #[test]
    fn sibling_with_shared_prefix_is_outside() {
        assert_eq!(
            rule(unix().check("/srv/agent/workspace2/secret")),
            "path.outside_roots"
        );
    }

    #[test]
    fn windows_paths() {
        let s = win();
        assert!(s.check(r"C:\Users\jaiso\PyProj\hax\index.js").is_ok());
        assert!(
            s.check(r"c:/users/JAISO/pyproj/x.txt").is_ok(),
            "case-insensitive"
        );
        assert!(s.check(r"hax\index.js").is_ok());
        assert_eq!(
            rule(s.check(r"..\..\AppData\Roaming\secrets.json")),
            "path.traversal"
        );
        assert_eq!(rule(s.check(r"D:\data")), "path.outside_roots");
        assert_eq!(rule(s.check(r"\\evil\share\x")), "path.outside_roots");
        assert_eq!(rule(s.check(r"C:secret.txt")), "path.drive_relative");
        assert_eq!(
            rule(s.check(r"C:\Users\jaiso\PyProj\a.txt:hidden")),
            "path.alternate_stream"
        );
    }

    #[test]
    fn relative_root_is_rejected() {
        assert!(PathSandbox::new(&["relative/dir"], false).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_caught() {
        let dir = std::env::temp_dir().join(format!("tcg-sym-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let link = root.join("out");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        let s = PathSandbox::new(&[root.to_str().unwrap()], true).unwrap();
        assert_eq!(rule(s.check("out/passwd")), "path.symlink_escape");
        assert!(s.check("fine.txt").is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
