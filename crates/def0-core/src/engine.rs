//! Scan engine: walk, read with bounds, run rules, apply the policy.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::diff::Status;
use crate::model::{ErrorKind, Finding, Report, SafePath, ScanError};
use crate::policy::Policy;
use crate::walk::{Entry, Scope, own_git_dir, walk, walk_scoped};

/// Git mode of a symlink.
const SYMLINK_MODE: u32 = 0o120_000;

/// How much of the file a rule sees (SPEC §13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputMode {
    /// The whole file, from `scan`.
    Whole,
    /// Only the added lines of a patch, from `scan-patch`.
    Fragment,
}

/// What a rule sees of one file.
#[derive(Debug, Clone, Copy)]
pub struct FileInput<'a> {
    pub path: &'a SafePath,
    /// Patch mode: the path before a rename, copy or deletion. `None` in `Whole` mode.
    pub old_path: Option<&'a SafePath>,
    pub size: u64,
    /// `None` when the file was not read: larger than `max_file_bytes`, or a symlink.
    pub content: Option<&'a [u8]>,
    pub mode: InputMode,
    /// The path is a symlink (an in-tree link in `scan`, mode 120000 in a patch).
    /// Its target is never followed; `content` is `None` in `scan`.
    pub symlink: bool,
    /// New-file line number of the first byte of `content`: 1 in `Whole` mode,
    /// the first added line in `Fragment` mode, 0 when there is no added line.
    pub first_line: u32,
    /// The input comes from a patch (`scan-patch`), where an added file is also
    /// read `Whole`; `false` in `scan`.
    pub patch: bool,
}

/// A deterministic rule. Implementations live in `def0-rules`.
pub trait Rule: Send + Sync {
    /// Adds findings for `file`.
    ///
    /// # Errors
    /// When the rule cannot judge a security-critical file (for example an
    /// unparseable `.vscode/tasks.json`): the scan verdict becomes `ERROR`.
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError>;

    /// Fresh per-scan state for a rule that judges files together (SPEC §13,
    /// D-026). When it returns one, the engine shows every file of the scan
    /// to that state instead of calling [`Rule::check`], then calls
    /// [`ScanState::finish`].
    fn scan_state(&self) -> Option<Box<dyn ScanState>> {
        None
    }
}

/// The state of one scan for a rule that judges files together.
pub trait ScanState {
    /// Sees one file, as [`Rule::check`] would, and may add its findings.
    ///
    /// # Errors
    /// As [`Rule::check`]; also when the state outgrows its bound.
    fn file(&mut self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError>;

    /// After the last file: findings that need several files. A finding's
    /// line is a line of the content this state was shown for its path.
    ///
    /// # Errors
    /// When the state cannot judge what it collected.
    fn finish(self: Box<Self>, out: &mut Vec<Finding>) -> Result<(), ScanError>;
}

/// The rules of one scan, with the state of those that keep one.
struct Runner<'r> {
    rules: &'r [&'r dyn Rule],
    states: Vec<Option<Box<dyn ScanState>>>,
}

impl<'r> Runner<'r> {
    fn new(rules: &'r [&'r dyn Rule]) -> Self {
        Self {
            rules,
            states: rules.iter().map(|r| r.scan_state()).collect(),
        }
    }

    fn one(&mut self, input: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        for (rule, state) in self.rules.iter().zip(self.states.iter_mut()) {
            match state {
                Some(s) => s.file(input, out)?,
                None => rule.check(input, out)?,
            }
        }
        Ok(())
    }

    /// Judges `input`, and a notebook also by its decoded views (SPEC §13):
    /// returns the paths of the views shown.
    fn file(
        &mut self,
        input: &FileInput<'_>,
        out: &mut Vec<Finding>,
    ) -> Result<Vec<SafePath>, ScanError> {
        self.one(input, out)?;
        let Some(content) = input.content else {
            return Ok(Vec::new());
        };
        if input.symlink || content.is_empty() || !crate::notebook::is_notebook(input.path.as_raw())
        {
            return Ok(Vec::new());
        }
        let views = match input.mode {
            InputMode::Whole => {
                let nb = crate::notebook::parse(content).ok_or_else(|| {
                    ScanError::new(
                        ErrorKind::Unparseable,
                        "notebook is not JSON in UTF-8 or UTF-16",
                    )
                    .at(input.path.clone())
                })?;
                crate::notebook::views(&nb)
            }
            InputMode::Fragment => crate::notebook::fragment_views(content),
        };
        let mut shown = Vec::new();
        for (suffix, bytes) in views {
            let path = SafePath::new(format!("{}{suffix}", input.path.as_raw()));
            let view = FileInput {
                path: &path,
                size: bytes.len() as u64,
                content: Some(&bytes),
                ..*input
            };
            self.one(&view, out)?;
            shown.push(path);
        }
        Ok(shown)
    }

    fn finish(self, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        for state in self.states.into_iter().flatten() {
            state.finish(out)?;
        }
        Ok(())
    }
}

/// Reads at most `max` bytes; `Ok(None)` when the file is larger.
fn read_bounded(abs: &Path, rel: &SafePath, max: u64) -> Result<Option<Vec<u8>>, ScanError> {
    let io = |detail| ScanError::new(ErrorKind::Io, detail).at(rel.clone());
    let file = File::open(abs).map_err(|_| io("cannot open file"))?;
    // The walker saw a regular file; refuse anything else that appeared since.
    if !file
        .metadata()
        .map_err(|_| io("cannot stat file"))?
        .is_file()
    {
        return Err(
            ScanError::new(ErrorKind::SpecialFile, "file changed type during scan").at(rel.clone()),
        );
    }
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| io("cannot read file"))?;
    Ok((buf.len() as u64 <= max).then_some(buf))
}

/// Scans the tree under `root`. Never fails: every problem becomes an error
/// entry in the report, which makes the verdict `ERROR`.
#[must_use]
pub fn scan_tree(root: &Path, policy: &Policy, rules: &[&dyn Rule]) -> Report {
    let mut report = Report::new();
    let limits = policy.limits();
    let entries = match walk(root, &limits) {
        Ok(e) => e,
        Err(e) => {
            report.push_error(e);
            return report;
        }
    };
    scan_entries(report, &entries, policy, rules)
}

/// [`scan_tree`] restricted to `scope` (SPEC §7, D-049): the report says how
/// many files it left out. Never fails, as [`scan_tree`].
#[must_use]
pub fn scan_tree_scoped(
    root: &Path,
    scope: &Scope,
    policy: &Policy,
    rules: &[&dyn Rule],
) -> Report {
    let mut report = Report::new();
    match walk_scoped(root, &policy.limits(), scope) {
        Ok(found) => {
            report.set_left_out(found.left_out);
            scan_entries(report, &found.entries, policy, rules)
        }
        Err(e) => {
            report.push_error(e);
            report
        }
    }
}

/// One kind of file in the root `.git` that makes git run a command.
fn git_dir_entry(abs: PathBuf, rel: String) -> Result<Option<Entry>, ScanError> {
    let rel = SafePath::new(rel);
    let meta = match std::fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ScanError::new(ErrorKind::Io, "cannot stat file").at(rel)),
    };
    let ft = meta.file_type();
    if ft.is_dir() {
        return Ok(None);
    }
    if !ft.is_file() && !ft.is_symlink() {
        return Err(ScanError::new(ErrorKind::SpecialFile, "special file in .git").at(rel));
    }
    Ok(Some(Entry {
        rel,
        abs,
        size: if ft.is_symlink() { 0 } else { meta.len() },
        symlink: ft.is_symlink(),
    }))
}

/// The files of the folder's own `.git` that make git run a command, which
/// `scan` does not walk (SPEC §7, §17.4): `config`, `config.worktree`, every
/// hook, and the configuration of every submodule under `modules/`. They are
/// judged under their `.git/...` path, as a nested repository is.
/// Never fails: a `.git` that is not a plain directory is an error entry.
#[must_use]
pub fn scan_git_dir(root: &Path, policy: &Policy, rules: &[&dyn Rule]) -> Report {
    let mut report = Report::new();
    let collect = || -> Result<Vec<Entry>, ScanError> {
        let Some(git) = own_git_dir(root)? else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for name in ["config", "config.worktree"] {
            entries.extend(git_dir_entry(git.join(name), format!(".git/{name}"))?);
        }
        let hooks = git.join("hooks");
        if hooks.is_dir() && !hooks.is_symlink() {
            let read = std::fs::read_dir(&hooks)
                .map_err(|_| ScanError::new(ErrorKind::Io, "cannot read .git/hooks"))?;
            for item in read {
                let item =
                    item.map_err(|_| ScanError::new(ErrorKind::Io, "cannot read .git/hooks"))?;
                let name = item.file_name();
                let name = name.to_str().ok_or_else(|| {
                    ScanError::new(ErrorKind::Input, "a hook name is not UTF-8")
                        .at(SafePath::new(".git/hooks"))
                })?;
                entries.extend(git_dir_entry(item.path(), format!(".git/hooks/{name}"))?);
            }
        } else if hooks.is_symlink() {
            return Err(
                ScanError::new(ErrorKind::SymlinkEscape, ".git/hooks is a symlink")
                    .at(SafePath::new(".git/hooks")),
            );
        }
        let modules = git.join("modules");
        if std::fs::symlink_metadata(&modules).is_ok() {
            for e in walk(&modules, &policy.limits()).map_err(|e| e.under(".git/modules"))? {
                let last = e.rel.as_raw().rsplit('/').next().unwrap_or_default();
                if last == "config" || last == "config.worktree" {
                    entries.push(Entry {
                        rel: SafePath::new(format!(".git/modules/{}", e.rel.as_raw())),
                        ..e
                    });
                }
            }
        }
        entries.sort_by(|a, b| a.rel.as_raw().cmp(b.rel.as_raw()));
        Ok(entries)
    };
    match collect() {
        Ok(entries) => scan_entries(report, &entries, policy, rules),
        Err(e) => {
            report.push_error(e);
            report
        }
    }
}

/// Reads and judges `entries` (each bounded by `max_file_bytes`).
fn scan_entries(
    mut report: Report,
    entries: &[Entry],
    policy: &Policy,
    rules: &[&dyn Rule],
) -> Report {
    let limits = policy.limits();
    let mut scanned = 0u64;
    let mut found = Vec::new();
    let mut runner = Runner::new(rules);
    for entry in entries {
        let content = if entry.symlink {
            None
        } else {
            match read_bounded(&entry.abs, &entry.rel, limits.max_file_bytes) {
                Ok(c) => c,
                Err(e) => {
                    report.push_error(e);
                    return report;
                }
            }
        };
        let input = FileInput {
            path: &entry.rel,
            old_path: None,
            size: entry.size,
            content: content.as_deref(),
            mode: InputMode::Whole,
            symlink: entry.symlink,
            first_line: 1,
            patch: false,
        };
        if let Err(e) = runner.file(&input, &mut found) {
            report.push_error(e);
            return report;
        }
        scanned += 1;
    }
    if let Err(e) = runner.finish(&mut found) {
        report.push_error(e);
        return report;
    }
    finish(report, found, policy, scanned)
}

/// Scans `input` as if it were the file `name` (SPEC §11 `scan-text`): rules
/// choose by name, so `--as .claude/settings.json` judges an agent config.
/// Never fails: an unclean name, empty input or input above `max_file_bytes`
/// is an error entry, which makes the verdict `ERROR`.
#[must_use]
/// A name that means the same file on every platform: Windows folds a backslash
/// into `/`, drops trailing spaces and dots, and reads `:` as a stream separator, so
/// those would let a caller name a watched file without matching it.
fn portable_name(name: &str) -> bool {
    !name.contains(['\\', ':']) && name.split('/').all(|c| c == c.trim() && !c.ends_with('.'))
}

pub fn scan_text(name: &str, input: &[u8], policy: &Policy, rules: &[&dyn Rule]) -> Report {
    let mut report = Report::new();
    let refuse = |mut r: Report, kind, detail| {
        r.push_error(ScanError::new(kind, detail));
        r
    };
    if !crate::model::is_clean_rel_path(name) || !portable_name(name) {
        return refuse(
            report,
            ErrorKind::Input,
            "scan-text name is not a clean, portable relative path",
        );
    }
    if input.is_empty() {
        return refuse(report, ErrorKind::Input, "empty input: nothing was scanned");
    }
    if input.len() as u64 > policy.limits().max_file_bytes {
        return refuse(
            report,
            ErrorKind::LimitExceeded,
            "input larger than max_file_bytes",
        );
    }
    let path = SafePath::new(name);
    let file = FileInput {
        path: &path,
        old_path: None,
        size: input.len() as u64,
        content: Some(input),
        mode: InputMode::Whole,
        symlink: false,
        first_line: 1,
        patch: false,
    };
    let mut found = Vec::new();
    let mut runner = Runner::new(rules);
    if let Err(e) = runner
        .file(&file, &mut found)
        .and_then(|_| runner.finish(&mut found))
    {
        report.push_error(e);
        return report;
    }
    finish(report, found, policy, 1)
}

fn finish(mut report: Report, found: Vec<Finding>, policy: &Policy, scanned: u64) -> Report {
    for f in found {
        if !policy.allows(f.rule_id(), f.path().as_raw()) {
            report.push_finding(f);
        }
    }
    report.set_files_scanned(scanned);
    report.sort();
    report
}

/// Scans a unified diff without git (SPEC §11, §13): rules see each file's
/// added lines as a `Fragment`, and findings carry new-file line numbers.
/// Deleted files are presented with their old path and no content, so path
/// rules still see them.
#[must_use]
pub fn scan_patch(input: &[u8], policy: &Policy, rules: &[&dyn Rule]) -> Report {
    let mut report = Report::new();
    let files = match crate::diff::parse(input) {
        Ok(f) => f,
        Err(e) => {
            report.push_error(e);
            return report;
        }
    };
    let mut found = Vec::new();
    let mut scanned = 0u64;
    let mut runner = Runner::new(rules);
    // Fragment line to file line, per path, for findings made at the end.
    let mut maps: std::collections::HashMap<SafePath, Vec<u32>> = std::collections::HashMap::new();
    for fd in &files {
        let Some(shown) = fd.new_path.as_ref().or(fd.old_path.as_ref()) else {
            continue;
        };
        let path = SafePath::new(shown.clone());
        let old = fd.old_path.as_ref().map(|p| SafePath::new(p.clone()));
        let mut content = Vec::new();
        let mut line_map = Vec::new();
        for hunk in &fd.hunks {
            for added in &hunk.added {
                content.extend_from_slice(added.content);
                content.push(b'\n');
                line_map.push(added.line);
            }
        }
        // An added file is complete in the patch: rules read it whole (D-011).
        let mode = if fd.status == Status::Added {
            InputMode::Whole
        } else {
            InputMode::Fragment
        };
        let input = FileInput {
            path: &path,
            old_path: old.as_ref(),
            size: content.len() as u64,
            content: Some(&content),
            mode,
            symlink: fd.new_mode == Some(SYMLINK_MODE),
            first_line: line_map.first().copied().unwrap_or(0),
            patch: true,
        };
        let mut file_found = Vec::new();
        let views = match runner.file(&input, &mut file_found) {
            Ok(v) => v,
            Err(e) => {
                report.push_error(e);
                return report;
            }
        };
        for mut f in file_found {
            map_line(&mut f, &line_map);
            found.push(f);
        }
        for v in views {
            maps.insert(v, line_map.clone());
        }
        maps.insert(path, line_map);
        scanned += 1;
    }
    let mut late = Vec::new();
    if let Err(e) = runner.finish(&mut late) {
        report.push_error(e);
        return report;
    }
    for mut f in late {
        let map = maps.get(f.path()).map_or(&[][..], Vec::as_slice);
        map_line(&mut f, map);
        found.push(f);
    }
    finish(report, found, policy, scanned)
}

/// Moves a finding from its line in the added lines to its line in the file.
fn map_line(f: &mut Finding, line_map: &[u32]) {
    let l = f.line();
    if l > 0 {
        let mapped = usize::try_from(l - 1)
            .ok()
            .and_then(|i| line_map.get(i).copied())
            .unwrap_or(0);
        f.set_line(mapped);
    }
}
