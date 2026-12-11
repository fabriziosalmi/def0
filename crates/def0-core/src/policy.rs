//! Strict policy parser (SPEC §5).
//!
//! Unknown keys, duplicate keys, wrong types and out-of-range values are all
//! errors: a security policy that is only partly understood is not applied.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Deserialize;

use crate::model::{ErrorKind, RuleId, SafePath, ScanError, is_clean_rel_path};

/// Hard caps a policy cannot exceed.
pub const CAP_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const CAP_MAX_ENTRIES: u64 = 1_000_000;
pub const CAP_MAX_DEPTH: u32 = 256;

/// Largest policy file accepted.
pub const MAX_POLICY_BYTES: u64 = 1024 * 1024;

const DEFAULT_POLICY: &str = include_str!("../../../policy/default.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_file_bytes: u64,
    /// Directory entries of any kind (files, directories, symlinks).
    pub max_entries: u64,
    pub max_depth: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 8 * 1024 * 1024,
            max_entries: 200_000,
            max_depth: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Allow {
    rule: RuleId,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    limits: Limits,
    allow: Vec<Allow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: u32,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    allow: Vec<RawAllow>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_file_bytes: Option<u64>,
    max_entries: Option<u64>,
    max_depth: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllow {
    rule: String,
    path: String,
    reason: String,
}

fn policy_error(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Policy, detail)
}

fn line_of(text: &str, offset: usize) -> u32 {
    let upto = text.get(..offset).unwrap_or(text);
    u32::try_from(upto.bytes().filter(|&b| b == b'\n').count() + 1).unwrap_or(u32::MAX)
}

fn bounded<T: PartialOrd + Copy>(v: Option<T>, default: T, min: T, max: T) -> Result<T, ScanError> {
    let v = v.unwrap_or(default);
    if v < min || v > max {
        return Err(policy_error("limit out of range"));
    }
    Ok(v)
}

/// A clean relative path; one trailing `/` marks a directory prefix.
fn valid_allow_path(p: &str) -> bool {
    let body = p.strip_suffix('/').unwrap_or(p);
    is_clean_rel_path(body) && !body.contains('\\')
}

impl Policy {
    /// Parses a policy from TOML text.
    ///
    /// # Errors
    /// Any syntax error, unknown or duplicate key, wrong type, unsupported
    /// schema, out-of-range limit or invalid allow entry.
    pub fn parse(text: &str) -> Result<Self, ScanError> {
        let raw: RawPolicy = toml::from_str(text).map_err(|e| {
            let err = policy_error("policy is not valid: syntax, unknown key or wrong type");
            match e.span() {
                Some(span) => err.line(line_of(text, span.start)),
                None => err,
            }
        })?;
        if raw.schema != 1 {
            return Err(policy_error("unsupported policy schema"));
        }
        let d = Limits::default();
        let limits = Limits {
            max_file_bytes: bounded(
                raw.limits.max_file_bytes,
                d.max_file_bytes,
                1,
                CAP_MAX_FILE_BYTES,
            )?,
            max_entries: bounded(raw.limits.max_entries, d.max_entries, 1, CAP_MAX_ENTRIES)?,
            max_depth: bounded(raw.limits.max_depth, d.max_depth, 1, CAP_MAX_DEPTH)?,
        };
        let mut allow = Vec::with_capacity(raw.allow.len());
        for a in raw.allow {
            let rule = RuleId::new(&a.rule)
                .ok_or_else(|| policy_error("allow.rule is not a valid rule id"))?;
            if !valid_allow_path(&a.path) {
                return Err(policy_error("allow.path must be a clean relative path")
                    .at(SafePath::new(a.path)));
            }
            if a.reason.trim().is_empty() {
                return Err(policy_error("allow.reason is required"));
            }
            allow.push(Allow { rule, path: a.path });
        }
        Ok(Self { limits, allow })
    }

    /// The policy embedded in the binary (`policy/default.toml`).
    ///
    /// # Errors
    /// Only if the embedded file is broken, which a unit test rules out.
    pub fn embedded_default() -> Result<Self, ScanError> {
        Self::parse(DEFAULT_POLICY)
    }

    /// Reads and parses a policy file, refusing files above [`MAX_POLICY_BYTES`]
    /// and non-UTF-8 content.
    ///
    /// # Errors
    /// I/O errors, oversized or non-UTF-8 files, and every parse error.
    pub fn load(path: &Path) -> Result<Self, ScanError> {
        let shown = SafePath::new(path.to_string_lossy());
        // Opening a FIFO would block before any check could run.
        if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
            return Err(
                ScanError::new(ErrorKind::Io, "policy path is not a regular file").at(shown),
            );
        }
        let file = File::open(path).map_err(|_| {
            ScanError::new(ErrorKind::Io, "cannot open policy file").at(shown.clone())
        })?;
        let mut buf = Vec::new();
        file.take(MAX_POLICY_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|_| {
                ScanError::new(ErrorKind::Io, "cannot read policy file").at(shown.clone())
            })?;
        if buf.len() as u64 > MAX_POLICY_BYTES {
            return Err(policy_error("policy file too large").at(shown));
        }
        let text = String::from_utf8(buf)
            .map_err(|_| policy_error("policy file is not UTF-8").at(shown.clone()))?;
        Self::parse(&text).map_err(|e| e.at(shown))
    }

    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// True when an allow entry covers this rule at this raw relative path.
    /// Only `FLAG` and `BLOCK` findings can be allowed; errors never reach here.
    #[must_use]
    pub fn allows(&self, rule: &RuleId, raw_path: &str) -> bool {
        self.allow.iter().any(|a| {
            &a.rule == rule
                && if a.path.ends_with('/') {
                    raw_path.starts_with(&a.path)
                } else {
                    raw_path == a.path
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_default_parses_and_matches_limits_default() {
        let p = Policy::embedded_default().unwrap();
        assert_eq!(p.limits(), Limits::default());
    }

    #[test]
    fn full_policy_parses() {
        let p = Policy::parse(
            r#"
schema = 1
[limits]
max_file_bytes = 1024
[[allow]]
rule = "D0-NET-002"
path = "docs/"
reason = "reviewed"
[[allow]]
rule = "D0-AI-001"
path = "CLAUDE.md"
reason = "reviewed"
"#,
        )
        .unwrap();
        assert_eq!(p.limits().max_file_bytes, 1024);
        assert_eq!(p.limits().max_entries, Limits::default().max_entries);
        let net = RuleId::new("D0-NET-002").unwrap();
        let ai = RuleId::new("D0-AI-001").unwrap();
        assert!(p.allows(&net, "docs/a/b.md"));
        assert!(!p.allows(&net, "docsx/a.md"));
        assert!(!p.allows(&net, "src/docs/a.md"));
        assert!(p.allows(&ai, "CLAUDE.md"));
        assert!(!p.allows(&ai, "CLAUDE.md.bak"));
        assert!(!p.allows(&net, "CLAUDE.md"));
    }

    fn rejects(text: &str) {
        let err = Policy::parse(text).expect_err(text);
        assert_eq!(err.kind(), ErrorKind::Policy, "{text}");
    }

    #[test]
    fn rejects_hostile_or_broken_policies() {
        rejects("");
        rejects("schema = 2");
        rejects("schema = 1\nschema = 1");
        rejects("schema = 1\nunknown = true");
        rejects("schema = 1\n[limits]\nmax_entries = -1");
        rejects("schema = 1\n[limits]\nmax_entries = 0");
        rejects("schema = 1\n[limits]\nmax_file_bytes = 67108865");
        rejects("schema = 1\n[limits]\nmax_depth = 257");
        rejects("schema = 1\n[limits]\nmax_depth = \"64\"");
        rejects("schema = 1\n[limits]\nmax_depth = 64\nfollow_symlinks = true");
        let allow = |rule: &str, path: &str, reason: &str| {
            format!(
                "schema = 1\n[[allow]]\nrule = \"{rule}\"\npath = \"{path}\"\nreason = \"{reason}\""
            )
        };
        rejects(&allow("D0-NET-02", "docs/", "r"));
        rejects(&allow("D0-NET-002", "../etc/", "r"));
        rejects(&allow("D0-NET-002", "/etc/passwd", "r"));
        rejects(&allow("D0-NET-002", "docs/../src/", "r"));
        rejects(&allow("D0-NET-002", "./docs", "r"));
        rejects(&allow("D0-NET-002", "", "r"));
        rejects(&allow("D0-NET-002", "/", "r"));
        rejects(&allow("D0-NET-002", "docs//a", "r"));
        rejects(&allow("D0-NET-002", "docs/", "  "));
        rejects("schema = 1\n[[allow]]\nrule = \"D0-NET-002\"\npath = \"docs/\"");
    }

    #[test]
    fn parse_error_reports_a_line_number() {
        let err = Policy::parse("schema = 1\n\n[limits]\nbogus = 1\n").unwrap_err();
        assert_eq!(err.line_number(), Some(4));
    }
}
