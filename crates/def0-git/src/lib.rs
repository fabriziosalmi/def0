//! def0 git and GitHub (SPEC §16, EPIC 5): the safe git runner and the scans
//! built on it. Network is allowed only in this crate, and only for `scan-pr`,
//! `audit-fleet` and the clone of `safe-clone` and `safe-pr` (D-036).
#![forbid(unsafe_code)]

pub mod clone;
pub mod fleet;
pub mod github;
pub mod pr;
pub mod runner;

use std::path::Path;

use def0_core::engine::{Rule, scan_patch, scan_tree_scoped};
use def0_core::policy::Policy;
use def0_core::{Report, ScanError};

pub use runner::{Git, Sha};

/// Default `--max-commits` of `scan-history`.
pub const MAX_HISTORY_COMMITS: usize = 10_000;

fn error_report(e: ScanError) -> Report {
    let mut r = Report::new();
    r.push_error(e);
    r
}

/// `scan-diff`: what the commits from the merge base of `base` and `HEAD` to
/// `HEAD` add, scanned as a patch (SPEC §16).
#[must_use]
pub fn scan_diff(repo: &Path, base: &str, policy: &Policy, rules: &[&dyn Rule]) -> Report {
    let run = || -> Result<Report, ScanError> {
        let git = Git::new()?;
        let base = git.resolve(repo, base)?;
        let head = git.resolve(repo, "HEAD")?;
        let mb = git.merge_base(repo, &base, &head)?;
        let diff = git.diff(repo, &mb, &head)?;
        Ok(scan_patch(&diff, policy, rules))
    };
    run().unwrap_or_else(error_report)
}

/// `scan --tracked-only`: the files of the work tree at `root` that its git
/// index tracks, as they are on disk (SPEC §16, D-049).
#[must_use]
pub fn scan_tracked(root: &Path, policy: &Policy, rules: &[&dyn Rule]) -> Report {
    match Git::new().and_then(|git| git.tracked(root)) {
        Ok(scope) => scan_tree_scoped(root, &scope, policy, rules),
        Err(e) => error_report(e),
    }
}

/// Scans one commit against its first parent (the empty tree for a root
/// commit), with every path under `commit/<sha>/`.
///
/// # Errors
/// ERROR when git fails.
pub fn scan_commit(
    git: &Git,
    repo: &Path,
    commit: &Sha,
    parent: Option<&Sha>,
    policy: &Policy,
    rules: &[&dyn Rule],
    empty: &Sha,
) -> Result<Report, ScanError> {
    let base = parent.unwrap_or(empty);
    let diff = git.diff(repo, base, commit)?;
    Ok(scan_patch(&diff, policy, rules))
}

/// `scan-history`: every commit reachable from `HEAD` and not from `since`,
/// oldest first, each against its first parent (SPEC §16).
#[must_use]
pub fn scan_history(
    repo: &Path,
    since: Option<&str>,
    max_commits: usize,
    policy: &Policy,
    rules: &[&dyn Rule],
) -> Report {
    let run = || -> Result<Report, ScanError> {
        let git = Git::new()?;
        // A shallow clone cuts the history: a partial scan is not CLEAN.
        if git.is_shallow(repo)? {
            return Err(def0_core::ScanError::new(
                def0_core::ErrorKind::Input,
                "the repository is shallow: its history is incomplete",
            ));
        }
        let head = git.resolve(repo, "HEAD")?;
        let not = match since {
            Some(s) => vec![git.resolve(repo, s)?],
            None => Vec::new(),
        };
        let commits = git.commits(repo, &[head], &not, max_commits)?;
        let empty = git.empty_tree(repo)?;
        let mut report = Report::new();
        for (commit, parent) in &commits {
            let prefix = format!("commit/{commit}");
            match scan_commit(&git, repo, commit, parent.as_ref(), policy, rules, &empty) {
                Ok(r) => report.absorb(r, &prefix),
                Err(e) => report.push_error(e.under(&prefix)),
            }
        }
        report.sort();
        Ok(report)
    };
    run().unwrap_or_else(error_report)
}
