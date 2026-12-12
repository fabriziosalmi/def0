//! Domain model (SPEC §4).

use std::borrow::Cow;
use std::fmt;

use serde::{Serialize, Serializer};

use crate::sanitize::{DEFAULT_MAX_CHARS, sanitize_for_agent};

/// Outcome of a scan. Ordered: `Clean < Flag < Block < Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    Clean,
    Flag,
    Block,
    Error,
}

impl Verdict {
    /// Process exit code (SPEC §2).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Flag => 1,
            Self::Block => 2,
            Self::Error => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "CLEAN",
            Self::Flag => "FLAG",
            Self::Block => "BLOCK",
            Self::Error => "ERROR",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Verdict {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

/// The verdict a single finding can carry. `Clean` and `Error` are not finding verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Flag,
    Block,
}

impl From<Level> for Verdict {
    fn from(level: Level) -> Self {
        match level {
            Level::Flag => Self::Flag,
            Level::Block => Self::Block,
        }
    }
}

/// Rule id `D0-<FAMILY>-<NNN>`: FAMILY is 2 to 5 uppercase ASCII letters, NNN exactly 3 digits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId(Cow<'static, str>);

/// Rule id used in the verdict file when the scan ended in `ERROR`.
pub const ERROR_RULE_ID: &str = "D0-ERR-000";

const fn valid_rule_id(b: &[u8]) -> bool {
    if b.len() < 3 + 2 + 1 + 3 || b[0] != b'D' || b[1] != b'0' || b[2] != b'-' {
        return false;
    }
    let mut i = 3;
    while i < b.len() && b[i].is_ascii_uppercase() {
        i += 1;
    }
    let family = i - 3;
    if family < 2 || family > 5 || i >= b.len() || b[i] != b'-' {
        return false;
    }
    i += 1;
    if b.len() - i != 3 {
        return false;
    }
    while i < b.len() {
        if !b[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

impl RuleId {
    /// Validates and builds a rule id; `None` when `s` does not match `D0-<FAMILY>-<NNN>`.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        valid_rule_id(s.as_bytes()).then(|| Self(Cow::Owned(s.to_owned())))
    }

    /// Builds a rule id from a literal. Use it in a `const`: an invalid id is
    /// then a compile error, never a runtime panic.
    #[must_use]
    #[allow(clippy::panic)] // evaluated at compile time when used in a const
    pub const fn from_static(s: &'static str) -> Self {
        if !valid_rule_id(s.as_bytes()) {
            panic!("invalid rule id literal");
        }
        Self(Cow::Borrowed(s))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

/// A path taken from untrusted input (a repository, a diff, a policy).
///
/// The raw form is kept for matching. Every output path ([`fmt::Display`],
/// [`Serialize`], [`SafePath::shown`]) is the sanitized form, so a reporter
/// cannot print the raw path by accident.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafePath {
    raw: String,
    shown: String,
    matched: String,
}

/// `name` with the non-ASCII letters that a case-insensitive file system
/// takes for ASCII ones folded to them: APFS folds `ſ` (U+017F) to `s` and the
/// Kelvin sign (U+212A) to `k`; NTFS upcases `ı` (U+0131) to `I` (D-018).
#[must_use]
pub fn fold_name(name: &str) -> Cow<'_, str> {
    if !name.contains(['\u{17f}', '\u{212a}', '\u{131}']) {
        return Cow::Borrowed(name);
    }
    Cow::Owned(
        name.chars()
            .map(|c| match c {
                '\u{17f}' => 's',
                '\u{212a}' => 'k',
                '\u{131}' => 'i',
                c => c,
            })
            .collect(),
    )
}

impl SafePath {
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        let raw = raw.into();
        let shown = sanitize_for_agent(&raw, DEFAULT_MAX_CHARS);
        let matched = fold_name(&raw).into_owned();
        Self {
            raw,
            shown,
            matched,
        }
    }

    /// The name rules match on: the raw form with [`fold_name`] applied, so a
    /// look-alike of a watched name that the file system opens as that name
    /// is judged as it. NEVER print it.
    #[must_use]
    pub fn as_match(&self) -> &str {
        &self.matched
    }

    /// Sanitized form, safe for any output.
    #[must_use]
    pub fn shown(&self) -> &str {
        &self.shown
    }

    /// Raw form, for matching rules and policy entries only. NEVER print it.
    #[must_use]
    pub fn as_raw(&self) -> &str {
        &self.raw
    }
}

impl fmt::Display for SafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.shown)
    }
}

impl Serialize for SafePath {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.shown)
    }
}

/// One rule hit. `message` is static remediation text compiled into the binary:
/// the type makes it impossible to carry file content (SPEC §4, D-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    rule_id: RuleId,
    verdict: Verdict,
    path: SafePath,
    line: u32,
    column: u32,
    message: &'static str,
}

impl Finding {
    /// `line` and `column` are 1-based; `0` means "whole file".
    #[must_use]
    pub fn new(
        rule_id: RuleId,
        level: Level,
        path: SafePath,
        line: u32,
        column: u32,
        message: &'static str,
    ) -> Self {
        Self {
            rule_id,
            verdict: level.into(),
            path,
            line,
            column,
            message,
        }
    }

    #[must_use]
    pub fn rule_id(&self) -> &RuleId {
        &self.rule_id
    }
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        self.verdict
    }
    #[must_use]
    pub fn path(&self) -> &SafePath {
        &self.path
    }
    #[must_use]
    pub fn line(&self) -> u32 {
        self.line
    }
    #[must_use]
    pub fn column(&self) -> u32 {
        self.column
    }
    #[must_use]
    pub fn message(&self) -> &'static str {
        self.message
    }

    /// The same finding at `<prefix>/<path>`: `scan-history` and `scan-pr`
    /// name the commit a finding comes from (SPEC §16).
    #[must_use]
    pub fn under(mut self, prefix: &str) -> Self {
        self.path = SafePath::new(format!("{prefix}/{}", self.path.as_raw()));
        self
    }

    /// Re-targets the finding to another line (fragment mode maps fragment lines to file lines).
    pub(crate) fn set_line(&mut self, line: u32) {
        self.line = line;
    }

    fn sort_key(&self) -> (&str, u32, u32, &str) {
        (
            self.path.as_raw(),
            self.line,
            self.column,
            self.rule_id.as_str(),
        )
    }
}

/// A relative path with `/` separators: no leading `/`, no empty, `.` or `..`
/// components, no control characters. Used for diff paths and policy entries.
#[must_use]
pub fn is_clean_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.bytes().any(|b| b < 0x20 || b == 0x7f)
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

/// Category of a fail-closed error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Io,
    SymlinkEscape,
    SpecialFile,
    LimitExceeded,
    NonUtf8Path,
    Policy,
    Diff,
    Journal,
    Output,
    /// A security-critical file (IDE or toolchain config) a rule could not parse.
    Unparseable,
    /// Input the scanner refuses: an empty patch or text, an unclean `scan-text` name.
    Input,
    /// A git command failed, timed out or printed what def0 cannot read (SPEC §16).
    Git,
    /// A GitHub request failed, was refused or answered in an unexpected shape (SPEC §16).
    Network,
}

/// A fail-closed error. Its text is static, plus a sanitized path and a line number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScanError {
    kind: ErrorKind,
    path: Option<SafePath>,
    line: Option<u32>,
    detail: &'static str,
}

impl ScanError {
    #[must_use]
    pub fn new(kind: ErrorKind, detail: &'static str) -> Self {
        Self {
            kind,
            path: None,
            line: None,
            detail,
        }
    }

    #[must_use]
    pub fn at(mut self, path: SafePath) -> Self {
        self.path = Some(path);
        self
    }

    #[must_use]
    pub fn line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    /// The same error at `<prefix>/<path>`, or at `<prefix>` when it has no path.
    #[must_use]
    pub fn under(mut self, prefix: &str) -> Self {
        let p = match &self.path {
            Some(p) => format!("{prefix}/{}", p.as_raw()),
            None => prefix.to_owned(),
        };
        self.path = Some(SafePath::new(p));
        self
    }

    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    #[must_use]
    pub fn path(&self) -> Option<&SafePath> {
        self.path.as_ref()
    }
    #[must_use]
    pub fn line_number(&self) -> Option<u32> {
        self.line
    }
    #[must_use]
    pub fn detail(&self) -> &'static str {
        self.detail
    }
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)?;
        if let Some(p) = &self.path {
            write!(f, " [{p}]")?;
        }
        if let Some(l) = self.line {
            write!(f, " (line {l})")?;
        }
        Ok(())
    }
}

/// Result of a scan. The verdict is derived, never stored, so it cannot drift
/// from the findings and errors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    findings: Vec<Finding>,
    errors: Vec<ScanError>,
    files_scanned: u64,
    left_out: Option<u64>,
}

impl Report {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_finding(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn push_error(&mut self, error: ScanError) {
        self.errors.push(error);
    }

    pub fn set_files_scanned(&mut self, n: u64) {
        self.files_scanned = n;
    }

    /// Marks the report as one of a scan restricted to the files git tracks,
    /// which left `n` files of the tree out (D-049).
    pub fn set_left_out(&mut self, n: u64) {
        self.left_out = Some(n);
    }

    fn add_left_out(&mut self, other: Option<u64>) {
        if let Some(n) = other {
            self.left_out = Some(self.left_out.unwrap_or(0).saturating_add(n));
        }
    }

    /// Adds another report's findings, errors and file count, each path put
    /// under `prefix` (SPEC §16).
    pub fn absorb(&mut self, other: Report, prefix: &str) {
        self.add_left_out(other.left_out);
        self.findings
            .extend(other.findings.into_iter().map(|f| f.under(prefix)));
        self.errors
            .extend(other.errors.into_iter().map(|e| e.under(prefix)));
        self.files_scanned = self.files_scanned.saturating_add(other.files_scanned);
    }

    /// Adds another report's findings, errors and file count, paths unchanged.
    pub fn merge(&mut self, other: Report) {
        self.add_left_out(other.left_out);
        self.findings.extend(other.findings);
        self.errors.extend(other.errors);
        self.files_scanned = self.files_scanned.saturating_add(other.files_scanned);
    }

    /// Sorts findings by `(path, line, column, rule_id)` for deterministic output.
    pub fn sort(&mut self) {
        self.findings
            .sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    }

    #[must_use]
    pub fn verdict(&self) -> Verdict {
        if !self.errors.is_empty() {
            return Verdict::Error;
        }
        self.findings
            .iter()
            .map(Finding::verdict)
            .max()
            .unwrap_or(Verdict::Clean)
    }

    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
    #[must_use]
    pub fn errors(&self) -> &[ScanError] {
        &self.errors
    }
    #[must_use]
    pub fn files_scanned(&self) -> u64 {
        self.files_scanned
    }
    /// `None` for a full scan; the number of files left out of a scan
    /// restricted to the files git tracks.
    #[must_use]
    pub fn left_out(&self) -> Option<u64> {
        self.left_out
    }

    /// Sorted, unique rule ids of the findings; `D0-ERR-000` first when the verdict is `ERROR`.
    #[must_use]
    pub fn rule_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .findings
            .iter()
            .map(|f| f.rule_id.as_str().to_owned())
            .collect();
        ids.sort();
        ids.dedup();
        if self.verdict() == Verdict::Error {
            ids.retain(|id| id != ERROR_RULE_ID);
            ids.insert(0, ERROR_RULE_ID.to_owned());
        }
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(Verdict::Clean.exit_code(), 0);
        assert_eq!(Verdict::Flag.exit_code(), 1);
        assert_eq!(Verdict::Block.exit_code(), 2);
        assert_eq!(Verdict::Error.exit_code(), 3);
        assert!(Verdict::Clean < Verdict::Flag && Verdict::Block < Verdict::Error);
    }

    #[test]
    fn rule_id_accepts_only_the_spec_format() {
        for ok in ["D0-BYTE-001", "D0-AI-004", "D0-ERR-000", "D0-ABCDE-999"] {
            assert!(RuleId::new(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "OG-BYTE-001",
            "D0-byte-001",
            "D0-B-001",
            "D0-ABCDEF-001",
            "D0-BYTE-01",
            "D0-BYTE-0001",
            "D0-BYTE-00A",
            "D0-BYTE-001 ",
            "D0-BY TE-001",
            "D0-BYTE",
            "D0-ÄB-001",
        ] {
            assert!(RuleId::new(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn verdict_is_the_maximum_and_errors_win() {
        let id = |s| RuleId::new(s).unwrap_or_else(|| unreachable!());
        let mut r = Report::new();
        assert_eq!(r.verdict(), Verdict::Clean);
        r.push_finding(Finding::new(
            id("D0-AI-001"),
            Level::Flag,
            SafePath::new("a"),
            1,
            1,
            "m",
        ));
        assert_eq!(r.verdict(), Verdict::Flag);
        r.push_finding(Finding::new(
            id("D0-AI-002"),
            Level::Block,
            SafePath::new("b"),
            1,
            1,
            "m",
        ));
        assert_eq!(r.verdict(), Verdict::Block);
        r.push_error(ScanError::new(ErrorKind::Io, "boom"));
        assert_eq!(r.verdict(), Verdict::Error);
        assert_eq!(r.rule_ids(), vec!["D0-ERR-000", "D0-AI-001", "D0-AI-002"]);
    }

    #[test]
    fn a_restricted_scan_stays_marked_when_reports_are_joined() {
        let mut part = Report::new();
        part.set_left_out(2);
        let mut r = Report::new();
        r.merge(Report::new());
        assert_eq!(r.left_out(), None);
        r.merge(part.clone());
        r.absorb(part, "x");
        assert_eq!(r.left_out(), Some(4));
    }

    #[test]
    fn safe_path_never_displays_raw() {
        let p = SafePath::new("evil\u{202E}txt.exe");
        assert_eq!(p.to_string(), "evil\\u{202E}txt.exe");
        assert_eq!(
            serde_json::to_string(&p).unwrap_or_default(),
            "\"evil\\\\u{202E}txt.exe\""
        );
        assert_eq!(p.as_raw(), "evil\u{202E}txt.exe");
    }

    #[test]
    fn names_fold_as_case_insensitive_file_systems_fold_them() {
        let p = SafePath::new(".claude/\u{17f}ettings.json");
        assert_eq!(p.as_match(), ".claude/settings.json");
        assert_eq!(p.as_raw(), ".claude/\u{17f}ettings.json");
        assert_eq!(fold_name("\u{212a}\u{131}t.md"), "kit.md");
        assert!(matches!(fold_name("caf\u{e9}.md"), Cow::Borrowed(_)));
    }
}
