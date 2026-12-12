//! Reporters (SPEC §9). They only ever see the fields of the model, so no
//! format can carry file content; paths are always the sanitized form.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use serde::Serialize;
use serde_json::{Value, json};

use crate::model::{ErrorKind, Finding, Report, ScanError, Verdict};

/// Max rule ids in a verdict file (the quarantine workflow rejects more).
pub const MAX_VERDICT_RULE_IDS: usize = 64;

#[must_use]
pub fn text(report: &Report) -> String {
    let mut out = String::new();
    for f in report.findings() {
        let _ = writeln!(
            out,
            "{}:{}:{}: {} {} {}",
            f.path(),
            f.line(),
            f.column(),
            f.verdict(),
            f.rule_id(),
            f.message()
        );
    }
    for e in report.errors() {
        let _ = writeln!(out, "ERROR {e}");
    }
    let _ = write!(
        out,
        "def0: {} ({} files scanned, {} findings, {} errors",
        report.verdict(),
        report.files_scanned(),
        report.findings().len(),
        report.errors().len()
    );
    if let Some(n) = report.left_out() {
        let _ = write!(out, "; git-tracked files only, {n} files left out");
    }
    out.push_str(")\n");
    out
}

/// What a restricted scan covered. A full scan has no scope field.
#[derive(Serialize)]
struct JsonScope {
    only: &'static str,
    files_left_out: u64,
}

fn scope(report: &Report) -> Option<JsonScope> {
    report.left_out().map(|files_left_out| JsonScope {
        only: "git-tracked",
        files_left_out,
    })
}

#[derive(Serialize)]
struct JsonReport<'a> {
    schema: u32,
    verdict: Verdict,
    files_scanned: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<JsonScope>,
    findings: &'a [Finding],
    errors: &'a [ScanError],
}

/// # Errors
/// Only if serialization fails, which the model's types rule out in practice.
pub fn json(report: &Report) -> Result<String, ScanError> {
    serde_json::to_string_pretty(&JsonReport {
        schema: 1,
        verdict: report.verdict(),
        files_scanned: report.files_scanned(),
        scope: scope(report),
        findings: report.findings(),
        errors: report.errors(),
    })
    .map_err(|_| ScanError::new(ErrorKind::Output, "cannot serialize JSON report"))
}

/// Percent-encodes everything outside `[A-Za-z0-9._~/-]` for a SARIF URI.
fn uri(shown: &str) -> String {
    let mut out = String::with_capacity(shown.len());
    for b in shown.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// # Errors
/// Only if serialization fails.
pub fn sarif(report: &Report, tool_version: &str) -> Result<String, ScanError> {
    let mut rules: Vec<(&str, &str)> = report
        .findings()
        .iter()
        .map(|f| (f.rule_id().as_str(), f.message()))
        .collect();
    rules.sort_unstable();
    rules.dedup_by(|a, b| a.0 == b.0);
    let rules: Vec<Value> = rules
        .iter()
        .map(|(id, msg)| json!({"id": id, "shortDescription": {"text": msg}}))
        .collect();

    let results: Vec<Value> = report
        .findings()
        .iter()
        .map(|f| {
            let mut phys = json!({"artifactLocation": {"uri": uri(f.path().shown())}});
            if f.line() > 0 {
                let mut region = json!({"startLine": f.line()});
                if f.column() > 0 {
                    region["startColumn"] = json!(f.column());
                }
                phys["region"] = region;
            }
            json!({
                "ruleId": f.rule_id().as_str(),
                "level": if f.verdict() == Verdict::Block { "error" } else { "warning" },
                "message": {"text": f.message()},
                "locations": [{"physicalLocation": phys}],
            })
        })
        .collect();

    let mut notifications: Vec<Value> = report
        .errors()
        .iter()
        .map(|e| json!({"level": "error", "message": {"text": e.to_string()}}))
        .collect();

    let scope = scope(report);
    if let Some(s) = &scope {
        let text = format!(
            "Git-tracked files only: {} files of the tree were left out and not scanned.",
            s.files_left_out
        );
        notifications.push(json!({"level": "note", "message": {"text": text}}));
    }

    let mut doc = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "def0",
                "version": tool_version,
                "informationUri": "https://github.com/fabriziosalmi/def0",
                "rules": rules,
            }},
            "invocations": [{
                "executionSuccessful": report.errors().is_empty(),
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }],
    });
    if let Some(s) = scope {
        doc["runs"][0]["properties"] = json!({"scope": s});
    }
    serde_json::to_string_pretty(&doc)
        .map_err(|_| ScanError::new(ErrorKind::Output, "cannot serialize SARIF report"))
}

/// The minimal verdict file consumed by the sticky quarantine workflow.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct VerdictFile {
    schema: u32,
    pr_number: u64,
    head_sha: String,
    verdict: Verdict,
    rule_ids: Vec<String>,
}

impl VerdictFile {
    /// # Errors
    /// `pr_number` is 0, `head_sha` is not 40 lowercase hex characters, or
    /// there are more than [`MAX_VERDICT_RULE_IDS`] rule ids.
    pub fn new(pr_number: u64, head_sha: &str, report: &Report) -> Result<Self, ScanError> {
        let bad = |d| ScanError::new(ErrorKind::Output, d);
        if pr_number == 0 {
            return Err(bad("--pr-number must be a positive integer"));
        }
        if head_sha.len() != 40
            || !head_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad("--head-sha must be 40 lowercase hex characters"));
        }
        let rule_ids = report.rule_ids();
        if rule_ids.len() > MAX_VERDICT_RULE_IDS {
            return Err(bad("too many rule ids for the verdict file"));
        }
        Ok(Self {
            schema: 1,
            pr_number,
            head_sha: head_sha.to_owned(),
            verdict: report.verdict(),
            rule_ids,
        })
    }

    /// Writes the file atomically (see [`write_atomic`]).
    ///
    /// # Errors
    /// Any I/O failure.
    pub fn write_atomic(&self, path: &Path) -> Result<(), ScanError> {
        let mut body = serde_json::to_vec(self)
            .map_err(|_| ScanError::new(ErrorKind::Output, "cannot serialize verdict"))?;
        body.push(b'\n');
        write_atomic(path, &body)
    }
}

/// Writes `body` to `path` atomically: a new temporary file in the same
/// directory, fsync, rename. A symlink at `path` is replaced, not followed.
///
/// # Errors
/// Any I/O failure; the temporary file is removed on a best-effort basis.
pub fn write_atomic(path: &Path, body: &[u8]) -> Result<(), ScanError> {
    let out = |d| ScanError::new(ErrorKind::Output, d);
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| out("output path has no file name"))?;
    let tmp = dir.join(format!(
        ".{}.def0-tmp-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| out("cannot create temporary output file"))?;
        f.write_all(body)
            .map_err(|_| out("cannot write output file"))?;
        f.sync_all().map_err(|_| out("cannot sync output file"))?;
        fs::rename(&tmp, path).map_err(|_| out("cannot move output file into place"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Level, RuleId, SafePath};

    const MARKER: &str = "DEF0_CANARY_7f3a";

    fn sample() -> Report {
        let mut r = Report::new();
        r.push_finding(Finding::new(
            RuleId::new("D0-AI-003").unwrap(),
            Level::Block,
            SafePath::new("docs/evil\u{202E}fdp.md"),
            3,
            7,
            "Hidden instruction pattern; remove it.",
        ));
        r.push_finding(Finding::new(
            RuleId::new("D0-AI-001").unwrap(),
            Level::Flag,
            SafePath::new("whole file.md"),
            0,
            0,
            "Agent rules file changed; review it.",
        ));
        r.set_files_scanned(2);
        r.sort();
        r
    }

    #[test]
    fn json_is_valid_and_paths_are_sanitized() {
        let s = json(&sample()).unwrap();
        let v: Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["verdict"], "BLOCK");
        assert_eq!(v["findings"][0]["path"], "docs/evil\\u{202E}fdp.md");
        assert!(!s.contains('\u{202E}'));
    }

    #[test]
    fn sarif_has_the_expected_shape() {
        let v: Value = serde_json::from_str(&sarif(&sample(), "0.1.0").unwrap()).unwrap();
        assert_eq!(v["version"], "2.1.0");
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        let block = results.iter().find(|r| r["ruleId"] == "D0-AI-003").unwrap();
        assert_eq!(block["level"], "error");
        assert_eq!(
            block["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "docs/evil%5Cu%7B202E%7Dfdp.md"
        );
        assert_eq!(
            block["locations"][0]["physicalLocation"]["region"]["startLine"],
            3
        );
        let flag = results.iter().find(|r| r["ruleId"] == "D0-AI-001").unwrap();
        assert_eq!(flag["level"], "warning");
        assert!(
            flag["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
        assert_eq!(
            v["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(v["runs"][0]["invocations"][0]["executionSuccessful"], true);
    }

    #[test]
    fn text_has_one_line_per_finding_and_a_summary() {
        let t = text(&sample());
        assert_eq!(t.lines().count(), 3);
        assert!(t.ends_with("def0: BLOCK (2 files scanned, 2 findings, 0 errors)\n"));
        assert!(!t.contains(MARKER));
    }

    #[test]
    fn verdict_file_validates_inputs() {
        let r = sample();
        let sha = "0123456789abcdef0123456789abcdef01234567";
        let v = VerdictFile::new(7, sha, &r).unwrap();
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            format!(
                "{{\"schema\":1,\"pr_number\":7,\"head_sha\":\"{sha}\",\"verdict\":\"BLOCK\",\"rule_ids\":[\"D0-AI-001\",\"D0-AI-003\"]}}"
            )
        );
        assert!(VerdictFile::new(0, sha, &r).is_err());
        assert!(VerdictFile::new(1, &sha.to_uppercase(), &r).is_err());
        assert!(VerdictFile::new(1, &sha[..39], &r).is_err());
        assert!(VerdictFile::new(1, "g123456789abcdef0123456789abcdef01234567", &r).is_err());
    }

    #[test]
    fn verdict_file_is_written_atomically() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("verdict.json");
        let v = VerdictFile::new(1, &"a".repeat(40), &Report::new()).unwrap();
        v.write_atomic(&p).unwrap();
        let back: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        assert_eq!(back["verdict"], "CLEAN");
        assert_eq!(
            fs::read_dir(t.path()).unwrap().count(),
            1,
            "no temp file left behind"
        );
        let missing_dir = t.path().join("nope/verdict.json");
        assert!(v.write_atomic(&missing_dir).is_err());
    }
}
