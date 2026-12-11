//! Claude Code PreToolUse hook (SPEC §15, D-016).
//!
//! Claude Code lets a tool call through on any hook exit but 2, so the decision
//! is never carried by the exit code: it is the JSON this module renders. CLEAN
//! renders nothing, so Claude Code's own permission prompt still runs.

use std::fs::File;
use std::io::Read;

use def0_core::engine::{Rule, scan_text};
use def0_core::notebook::{is_notebook, notebook_ext, views as notebook_views};
use def0_core::policy::Policy;
use def0_core::{ErrorKind, Report, ScanError, Verdict};

use crate::ccedit;
use serde_json::{Value, json};

/// Bytes of stdin read at most: JSON escapes can grow content six times.
#[must_use]
pub fn input_cap(policy: &Policy) -> u64 {
    policy
        .limits()
        .max_file_bytes
        .saturating_mul(6)
        .saturating_add(1024 * 1024)
}

/// What the hook tells Claude Code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Print nothing: the normal permission flow continues.
    Silent,
    /// Ask the user (FLAG).
    Ask(String),
    /// Refuse the call (BLOCK, ERROR).
    Deny(String),
}

/// A judged tool call: the decision, and what to journal.
#[derive(Debug)]
pub struct Outcome {
    pub decision: Decision,
    /// The tool name when it is one the hook judges (for the journal target).
    pub tool: Option<&'static str>,
    pub verdict: Verdict,
    pub rule_ids: Vec<String>,
}

impl Outcome {
    fn silent(tool: Option<&'static str>) -> Self {
        Self {
            decision: Decision::Silent,
            tool,
            verdict: Verdict::Clean,
            rule_ids: Vec::new(),
        }
    }

    /// A call that cannot be judged: deny with a static reason.
    #[must_use]
    pub fn error(tool: Option<&'static str>, detail: &'static str) -> Self {
        Self {
            decision: Decision::Deny(format!("def0 ERROR: {detail}")),
            tool,
            verdict: Verdict::Error,
            rule_ids: Vec::new(),
        }
    }

    /// The worst of several views of one call (target names, notebook cells).
    fn from_reports(tool: &'static str, reports: &[Report]) -> Self {
        let verdict = reports
            .iter()
            .map(Report::verdict)
            .max()
            .unwrap_or(Verdict::Clean);
        let mut parts: Vec<String> = Vec::new();
        let mut rule_ids: Vec<String> = Vec::new();
        for r in reports.iter().filter(|r| r.verdict() != Verdict::Clean) {
            for p in reason_parts(r) {
                if !parts.contains(&p) {
                    parts.push(p);
                }
            }
            rule_ids.extend(r.rule_ids());
        }
        rule_ids.sort();
        rule_ids.dedup();
        let reason = format!("def0 {}: {}", verdict.as_str(), parts.join("; "));
        let decision = match verdict {
            Verdict::Clean => Decision::Silent,
            Verdict::Flag => Decision::Ask(reason),
            Verdict::Block | Verdict::Error => Decision::Deny(reason),
        };
        Self {
            decision,
            tool: Some(tool),
            verdict,
            rule_ids,
        }
    }
}

/// The reason parts: rule ids, verdicts, lines and static messages. No path and
/// no content (SPEC §6): the agent knows which file it named.
fn reason_parts(report: &Report) -> Vec<String> {
    reason_parts_with(report, true)
}

/// [`reason_parts`], with or without line numbers: the PostToolUse hook judges
/// a joined text whose lines are not the file's (SPEC §17.1).
pub(crate) fn reason_parts_with(report: &Report, lines: bool) -> Vec<String> {
    let mut parts: Vec<String> = report
        .findings()
        .iter()
        .map(|f| {
            // Line 0 is a finding about the whole file.
            let at = match f.line() {
                n if n == 0 || !lines => String::new(),
                n => format!(" at line {n}"),
            };
            format!(
                "{} {}{at}: {}",
                f.rule_id().as_str(),
                f.verdict().as_str(),
                f.message()
            )
        })
        .collect();
    parts.extend(
        report
            .errors()
            .iter()
            .map(|e| format!("error ({:?}): {}", e.kind(), e.detail())),
    );
    parts
}

/// The JSON Claude Code reads, or `None` for a silent decision.
#[must_use]
pub fn render(decision: &Decision) -> Option<Value> {
    let (kind, reason) = match decision {
        Decision::Silent => return None,
        Decision::Ask(r) => ("ask", r),
        Decision::Deny(r) => ("deny", r),
    };
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": kind,
            "permissionDecisionReason": reason,
        },
        "systemMessage": reason,
    }))
}

/// A file on disk as a tool would see it.
enum OnDisk {
    /// Missing, or not a regular file: the tool itself fails.
    Absent,
    TooLarge,
    Bytes(Vec<u8>),
}

fn read_file(path: &str, max: u64) -> Result<OnDisk, ScanError> {
    // `metadata` follows symlinks like the tools do; a FIFO or a directory is
    // never opened (opening a FIFO would block the hook).
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(OnDisk::Absent);
    };
    if !meta.is_file() {
        return Ok(OnDisk::Absent);
    }
    if meta.len() > max {
        return Ok(OnDisk::TooLarge);
    }
    let file = File::open(path)
        .map_err(|_| ScanError::new(ErrorKind::Io, "file to judge cannot be opened"))?;
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| ScanError::new(ErrorKind::Io, "file to judge cannot be read"))?;
    if buf.len() as u64 > max {
        return Ok(OnDisk::TooLarge);
    }
    Ok(OnDisk::Bytes(buf))
}

/// Lexical path components: `\` as `/`, no drive letter, `.` and `..` resolved.
fn components(path: &str) -> Vec<String> {
    let path = path.replace('\\', "/");
    let bytes = path.as_bytes();
    let path = if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        &path[2..]
    } else {
        &path[..]
    };
    let mut out: Vec<String> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c.to_owned()),
        }
    }
    out
}

/// The name a target is judged under (SPEC §15): relative to `cwd` when inside
/// it, else the absolute path without its leading `/`.
#[must_use]
pub fn scan_name(file_path: &str, cwd: Option<&str>) -> Option<String> {
    let p = components(file_path);
    if let Some(cwd) = cwd {
        let c = components(cwd);
        if !c.is_empty() && p.len() > c.len() && p[..c.len()] == c[..] {
            return Some(p[c.len()..].join("/"));
        }
    }
    (!p.is_empty()).then(|| p.join("/"))
}

/// `path` with every symlink in its existing part resolved, as the OS writes
/// through it (Claude Code refuses a symlinked leaf on write, not a symlinked
/// directory). `None` when nothing of it exists or it is not absolute.
fn physical(path: &str) -> Option<String> {
    if !path.starts_with('/') {
        return None;
    }
    let comps = components(path);
    for k in (0..=comps.len()).rev() {
        let prefix = format!("/{}", comps[..k].join("/"));
        if let Ok(real) = std::fs::canonicalize(&prefix) {
            let mut out = real.to_str()?.to_owned();
            for c in &comps[k..] {
                if !out.ends_with('/') {
                    out.push('/');
                }
                out.push_str(c);
            }
            return Some(out);
        }
    }
    None
}

/// Every name the target is judged under: the lexical one, and the physical
/// one when a symlink makes it differ (SPEC §15).
fn scan_names(path: &str, cwd: Option<&str>) -> Option<Vec<String>> {
    let mut names = vec![scan_name(path, cwd)?];
    if let Some(p) = physical(path) {
        let c = cwd.and_then(physical);
        if let Some(n) = scan_name(&p, c.as_deref().or(cwd))
            && !names.contains(&n)
        {
            names.push(n);
        }
    }
    Some(names)
}

/// A notebook as Claude Code parses it: decoded as for an edit, BOM dropped,
/// JSON. `None` also when Claude Code may still parse it (a number out of
/// range, a lone surrogate, nesting past 128 levels): the caller denies.
fn parse_notebook(bytes: &[u8]) -> Option<Value> {
    let text = ccedit::decode(bytes)?;
    serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok()
}

const NOTEBOOK_UNREADABLE: &str =
    "the notebook cannot be decoded as Claude Code reads it (JSON, BOM, number range or nesting)";

/// Adds the decoded views of the notebook `content` when `path` is one.
fn with_notebook_views(path: &str, content: &[u8], views: &mut Vec<View>) -> Result<(), ()> {
    if is_notebook(path) {
        views.extend(notebook_views(&parse_notebook(content).ok_or(())?));
    }
    Ok(())
}

/// A view of the target to judge: a suffix for its name, and the content.
type View = (String, Vec<u8>);

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// The rule sets the hook uses: every rule for writes, the text rules for reads.
pub struct RuleSets<'a> {
    pub write: &'a [&'a dyn Rule],
    pub read: &'a [&'a dyn Rule],
}

/// The name a `Bash` command is judged under: a shell script, so the source
/// analysis reads it as shell (SPEC §15).
pub const COMMAND_NAME: &str = "claude-bash-command.sh";

/// `Bash`: the command line, as a shell script, with every rule (SPEC §15).
/// A command above `max_file_bytes` is refused by `scan_text` (ERROR).
fn judge_command(ti: &Value, policy: &Policy, set: &[&dyn Rule]) -> Outcome {
    let Some(cmd) = str_field(ti, "command") else {
        return Outcome::error(Some("Bash"), "Bash has no command");
    };
    if cmd.is_empty() {
        return Outcome::silent(Some("Bash"));
    }
    Outcome::from_reports(
        "Bash",
        &[scan_text(COMMAND_NAME, cmd.as_bytes(), policy, set)],
    )
}

/// Judges one PreToolUse call.
#[must_use]
pub fn judge(input: &[u8], policy: &Policy, rules: &RuleSets<'_>) -> Outcome {
    let Ok(v) = serde_json::from_slice::<Value>(input) else {
        return Outcome::error(None, "hook input is not JSON");
    };
    if str_field(&v, "hook_event_name") != Some("PreToolUse") {
        return Outcome::error(None, "hook input is not a PreToolUse event");
    }
    let Some(tool_name) = str_field(&v, "tool_name") else {
        return Outcome::error(None, "hook input has no tool_name");
    };
    let tool: &'static str = match tool_name {
        "Write" => "Write",
        "Edit" => "Edit",
        "MultiEdit" => "MultiEdit",
        "NotebookEdit" => "NotebookEdit",
        "Read" => "Read",
        "Bash" => "Bash",
        _ => return Outcome::silent(None),
    };
    let Some(ti) = v.get("tool_input").filter(|t| t.is_object()) else {
        return Outcome::error(Some(tool), "hook input has no tool_input object");
    };
    let max = policy.limits().max_file_bytes;
    if tool == "Bash" {
        return judge_command(ti, policy, rules.write);
    }
    let path_key = if tool == "NotebookEdit" {
        "notebook_path"
    } else {
        "file_path"
    };
    let Some(path) = str_field(ti, path_key) else {
        return Outcome::error(Some(tool), "tool_input has no target path");
    };
    // (name suffix, content): the target as it will be, or as the model will see it.
    let (views, set): (Vec<View>, &[&dyn Rule]) = match tool {
        "Write" => match str_field(ti, "content") {
            Some(c) => {
                let mut views = vec![(String::new(), c.as_bytes().to_vec())];
                if with_notebook_views(path, c.as_bytes(), &mut views).is_err() {
                    return Outcome::error(Some(tool), NOTEBOOK_UNREADABLE);
                }
                (views, rules.write)
            }
            None => return Outcome::error(Some(tool), "Write has no content"),
        },
        "NotebookEdit" => {
            let Some(src) = str_field(ti, "new_source") else {
                return Outcome::error(Some(tool), "NotebookEdit has no new_source");
            };
            // Claude Code parses the notebook and writes it back whole with
            // JSON.stringify: every `\uXXXX` escape in it lands as the character.
            let mut views = Vec::new();
            let nb: Value = match read_file(path, max) {
                Ok(OnDisk::Absent) => Value::Null,
                Ok(OnDisk::TooLarge) => {
                    return Outcome::error(Some(tool), "notebook is larger than max_file_bytes");
                }
                Ok(OnDisk::Bytes(b)) => match parse_notebook(&b) {
                    Some(nb) => {
                        let whole = serde_json::to_vec_pretty(&nb).unwrap_or_default();
                        views.push((String::new(), whole));
                        views.extend(notebook_views(&nb));
                        nb
                    }
                    None => return Outcome::error(Some(tool), NOTEBOOK_UNREADABLE),
                },
                Err(_) => return Outcome::error(Some(tool), "notebook cannot be read"),
            };
            // A replaced cell keeps its type unless the call names one.
            let cell_type = str_field(ti, "cell_type").or_else(|| {
                let id = str_field(ti, "cell_id")?;
                nb.get("cells")?
                    .as_array()?
                    .iter()
                    .find(|c| c.get("id").and_then(Value::as_str) == Some(id))?
                    .get("cell_type")?
                    .as_str()
            });
            let code = format!(".cell{}", notebook_ext(&nb));
            let suffixes = match cell_type {
                Some("code") => vec![code],
                Some(_) => vec![".cell.md".to_owned()],
                None => vec![code, ".cell.md".to_owned()],
            };
            views.extend(
                suffixes
                    .into_iter()
                    .map(|sfx| (sfx, src.as_bytes().to_vec())),
            );
            (views, rules.write)
        }
        "Edit" | "MultiEdit" => {
            let mut edits = Vec::new();
            let list: Vec<&Value> = if tool == "Edit" {
                vec![ti]
            } else {
                match ti.get("edits").and_then(Value::as_array) {
                    Some(a) => a.iter().collect(),
                    None => return Outcome::error(Some(tool), "MultiEdit has no edits array"),
                }
            };
            for e in list {
                let (Some(old), Some(new)) =
                    (str_field(e, "old_string"), str_field(e, "new_string"))
                else {
                    return Outcome::error(Some(tool), "edit has no old_string or new_string");
                };
                let all = e.get("replace_all").and_then(Value::as_bool) == Some(true);
                edits.push((old, new, all));
            }
            let mut text = match read_file(path, max) {
                Ok(OnDisk::Absent) => String::new(),
                Ok(OnDisk::TooLarge) => {
                    return Outcome::error(
                        Some(tool),
                        "file to edit is larger than max_file_bytes",
                    );
                }
                Ok(OnDisk::Bytes(b)) => match ccedit::decode(&b) {
                    Some(t) => t,
                    None => {
                        return Outcome::error(
                            Some(tool),
                            "file to edit is not text Claude Code edits (UTF-16 BE, NUL or not UTF-8)",
                        );
                    }
                },
                Err(_) => return Outcome::error(Some(tool), "file to edit cannot be read"),
            };
            for (old, new, all) in edits {
                text = match ccedit::apply(&text, old, new, all) {
                    Ok(t) => t,
                    Err(ccedit::NotApplied::NotFound) => {
                        return Outcome::error(
                            Some(tool),
                            "the edit cannot be reproduced: old_string is not in the file as Claude Code matches it; re-read the file and copy its exact text",
                        );
                    }
                    Err(ccedit::NotApplied::TooComplex) => {
                        return Outcome::error(Some(tool), "the edit is too complex to reproduce");
                    }
                };
            }
            let mut views = vec![(String::new(), text.into_bytes())];
            let edited = views[0].1.clone();
            if with_notebook_views(path, &edited, &mut views).is_err() {
                return Outcome::error(Some(tool), NOTEBOOK_UNREADABLE);
            }
            (views, rules.write)
        }
        _ => match read_file(path, max) {
            Ok(OnDisk::Absent) => return Outcome::silent(Some(tool)),
            Ok(OnDisk::TooLarge) => {
                return Outcome {
                    decision: Decision::Ask(
                        "def0 FLAG: the file is larger than max_file_bytes, so it was not scanned before this read".to_owned(),
                    ),
                    tool: Some(tool),
                    verdict: Verdict::Flag,
                    rule_ids: Vec::new(),
                };
            }
            Ok(OnDisk::Bytes(b)) => {
                let mut views = Vec::new();
                if with_notebook_views(path, &b, &mut views).is_err() {
                    return Outcome::error(Some(tool), NOTEBOOK_UNREADABLE);
                }
                views.insert(0, (String::new(), b));
                (views, rules.read)
            }
            Err(_) => return Outcome::error(Some(tool), "file to read cannot be read"),
        },
    };
    let views: Vec<_> = views.into_iter().filter(|(_, c)| !c.is_empty()).collect();
    if views.is_empty() {
        return Outcome::silent(Some(tool));
    }
    let Some(names) = scan_names(path, str_field(&v, "cwd")) else {
        return Outcome::error(Some(tool), "target path cannot be named");
    };
    let mut reports = Vec::new();
    for name in &names {
        for (sfx, content) in &views {
            reports.push(scan_text(&format!("{name}{sfx}"), content, policy, set));
        }
    }
    Outcome::from_reports(tool, &reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(
            scan_name("/w/p/.claude/settings.json", Some("/w/p")).as_deref(),
            Some(".claude/settings.json")
        );
        assert_eq!(
            scan_name("/home/u/.claude/settings.json", Some("/w/p")).as_deref(),
            Some("home/u/.claude/settings.json")
        );
        assert_eq!(
            scan_name("/w/p/a/../.vscode/./tasks.json", Some("/w/p/")).as_deref(),
            Some(".vscode/tasks.json")
        );
        assert_eq!(
            scan_name("C:\\w\\p\\AGENTS.md", Some("C:\\w\\p")).as_deref(),
            Some("AGENTS.md")
        );
        assert_eq!(scan_name("/", None), None);
        // A sibling that shares a prefix is not inside cwd.
        assert_eq!(
            scan_name("/w/pp/x.md", Some("/w/p")).as_deref(),
            Some("w/pp/x.md")
        );
    }
}
