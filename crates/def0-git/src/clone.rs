//! `safe-clone` and `safe-pr` (SPEC §17.3, D-036).
//!
//! The clone goes into a private staging directory beside the target, under
//! the safe runner: no user or system configuration, no template hooks, no
//! submodules. The checkout runs in that repository, whose configuration is
//! def0's own, so the tree's `.gitattributes` names no driver that exists.
//! The tree is scanned, and moved to the target only when it passes.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use def0_core::engine::{Rule, scan_tree};
use def0_core::policy::Policy;
use def0_core::{ErrorKind, Report, ScanError, Verdict};

use crate::github::Token;
use crate::runner::{FETCH_TIMEOUT, Git, Sha, TIMEOUT};

/// Longest URL accepted.
pub const MAX_URL: usize = 512;

/// Settings of the clone command: no redirect to another host, and git
/// checks every object it receives.
const CLONE_SETTINGS: [&str; 2] = ["http.followRedirects=false", "transfer.fsckObjects=true"];

/// Settings of the checkout, the one command that writes a working tree.
const CHECKOUT_SETTINGS: [&str; 6] = [
    "core.protectNTFS=true",
    "core.protectHFS=true",
    "core.symlinks=true",
    "core.autocrlf=false",
    "core.fsmonitor=false",
    "submodule.recurse=false",
];

fn input_err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Input, detail)
}

fn io_err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Io, detail)
}

/// `https://HOST[:PORT]/PATH` as SPEC §17.3 accepts it; `None` otherwise.
/// Returns the host.
#[must_use]
pub fn url_host(url: &str) -> Option<&str> {
    if url.len() > MAX_URL {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest.split_once('/')?;
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let port_ok =
        port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    let path_ok = !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~/-".contains(&b))
        && path.split('/').all(|seg| seg != "." && seg != "..");
    (host_ok && port_ok && path_ok).then_some(host)
}

/// Where the clone will land: `dir`, which must not exist, in `parent`,
/// which must be a directory.
#[derive(Debug)]
pub struct Target {
    parent: PathBuf,
    dir: PathBuf,
}

impl Target {
    /// # Errors
    /// ERROR when `dir` exists (even as a broken symlink), has no final name,
    /// its name starts with `.`, or its parent is not a directory.
    pub fn new(dir: &Path) -> Result<Self, ScanError> {
        let Some(Component::Normal(name)) = dir.components().next_back() else {
            return Err(input_err("the target directory has no name"));
        };
        // `.git`, `.claude`, `.vscode`...: the clone would configure the
        // folder it lands in, through paths the scan judged as plain files
        // (D-047).
        if name.as_encoded_bytes().starts_with(b".") {
            return Err(input_err(
                "the target directory's name starts with `.`: it would configure the folder it is in",
            ));
        }
        let parent = match dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        // `parent/name`, not `dir`: a trailing `/` or `/.` would make the
        // checks below and the final rename follow a symlink at `name`.
        let dir = parent.join(name);
        if dir.symlink_metadata().is_ok() {
            return Err(input_err("the target directory already exists"));
        }
        if !parent.is_dir() {
            return Err(input_err("the target's parent is not a directory"));
        }
        Ok(Self { parent, dir })
    }
}

/// The private staging directory beside the target, removed when dropped.
struct Staging {
    dir: tempfile::TempDir,
}

impl Staging {
    fn new(target: &Target) -> Result<Self, ScanError> {
        let dir = tempfile::Builder::new()
            .prefix(".def0-safe-clone-")
            .tempdir_in(&target.parent)
            .map_err(|_| io_err("cannot make the staging directory"))?;
        std::fs::create_dir(dir.path().join("template"))
            .map_err(|_| io_err("cannot make the staging directory"))?;
        Ok(Self { dir })
    }

    fn repo(&self) -> PathBuf {
        self.dir.path().join("repo")
    }
}

fn args(settings: &[&str], rest: &[&str]) -> Vec<OsString> {
    let mut v = Vec::new();
    for s in settings {
        v.push(OsString::from("-c"));
        v.push(OsString::from(s));
    }
    v.extend(rest.iter().map(OsString::from));
    v
}

fn clone(git: &Git, staging: &Staging, url: &str) -> Result<(), ScanError> {
    let mut a = args(
        &CLONE_SETTINGS,
        &[
            "clone",
            "--no-checkout",
            "--no-recurse-submodules",
            "--quiet",
        ],
    );
    let mut template = OsString::from("--template=");
    template.push(staging.dir.path().join("template"));
    a.push(template);
    a.extend(["--", url, "repo"].map(OsString::from));
    git.run(staging.dir.path(), &a, FETCH_TIMEOUT, 1 << 20)
        .map(|_| ())
}

/// Points `HEAD` at `head` on the branch `def0-pr-<number>`, fetched by SHA.
fn fetch_head(git: &Git, repo: &Path, head: &Sha, number: u64) -> Result<(), ScanError> {
    git.run(
        repo,
        &[
            "fetch",
            "--no-tags",
            "--quiet",
            "--no-recurse-submodules",
            "origin",
            head.as_str(),
        ],
        FETCH_TIMEOUT,
        1 << 20,
    )?;
    let branch = format!("refs/heads/def0-pr-{number}");
    git.run(
        repo,
        &["update-ref", &branch, head.as_str()],
        TIMEOUT,
        1 << 20,
    )?;
    git.run(repo, &["symbolic-ref", "HEAD", &branch], TIMEOUT, 1 << 20)
        .map(|_| ())
}

fn checkout(git: &Git, repo: &Path) -> Result<(), ScanError> {
    let a = args(&CHECKOUT_SETTINGS, &["reset", "--hard", "-q"]);
    git.run(repo, &a, FETCH_TIMEOUT, 1 << 20)?;
    // Two names of the commit that are one file here (case, Unicode
    // normalization) leave only the last one written on disk: the scan would
    // judge that one and the commit would still hold the other (D-038).
    let a = args(
        &CHECKOUT_SETTINGS,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
    );
    let out = git.run(repo, &a, FETCH_TIMEOUT, 1 << 20)?;
    if out.is_empty() {
        Ok(())
    } else {
        Err(input_err(
            "the checked-out files differ from the commit: names that are one file on this filesystem",
        ))
    }
}

/// What one clone is: where from, which head, and how its tree is reported.
pub struct Plan<'a> {
    pub url: &'a str,
    /// `safe-pr`: the head to check out, and the pull request number.
    pub head: Option<(&'a Sha, u64)>,
    /// `safe-pr`: the tree's findings go under this prefix.
    pub tree_prefix: Option<&'a str>,
    pub accept_flag: bool,
}

/// Clones, checks out and scans into staging, then calls `settle` (the
/// journal) and moves the tree to the target only when the verdict passes.
/// `report` holds what was found before (`scan-pr`).
fn clone_scan_place(
    git: &Git,
    target: &Target,
    plan: &Plan<'_>,
    mut report: Report,
    policy: &Policy,
    rules: &[&dyn Rule],
    settle: &mut dyn FnMut(&mut Report),
) -> Report {
    let staged = (|| -> Result<(Staging, Report), ScanError> {
        let staging = Staging::new(target)?;
        clone(git, &staging, plan.url)?;
        let repo = staging.repo();
        if let Some((head, number)) = plan.head {
            fetch_head(git, &repo, head, number)?;
        }
        checkout(git, &repo)?;
        let tree = scan_tree(&repo, policy, rules);
        Ok((staging, tree))
    })();
    let staging = match staged {
        Ok((staging, tree)) => {
            match plan.tree_prefix {
                Some(p) => report.absorb(tree, p),
                None => report.merge(tree),
            }
            Some(staging)
        }
        Err(e) => {
            report.push_error(e);
            None
        }
    };
    report.sort();
    settle(&mut report);
    let pass = match report.verdict() {
        Verdict::Clean => true,
        Verdict::Flag => plan.accept_flag,
        Verdict::Block | Verdict::Error => false,
    };
    if pass && let Some(staging) = staging {
        let placed = if target.dir.symlink_metadata().is_ok() {
            Err(input_err("the target directory appeared during the clone"))
        } else {
            std::fs::rename(staging.repo(), &target.dir)
                .map_err(|_| io_err("the clone cannot be moved to the target directory"))
        };
        if let Err(e) = placed {
            report.push_error(e);
        }
    }
    report
}

/// Debug builds only: `DEF0_TEST_FILE_REMOTES` lets tests use a local
/// `file://` repository as the remote. A release binary has no such switch.
fn test_file_remote(git: &mut Git, url: &str) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("DEF0_TEST_FILE_REMOTES").is_some() && url.starts_with("file:///") {
        git.allow_file_remotes();
        return true;
    }
    let _ = (git, url);
    false
}

fn error_report(e: ScanError) -> Report {
    let mut r = Report::new();
    r.push_error(e);
    r
}

/// `safe-clone <URL> <DIR>` (SPEC §17.3). `settle` runs once, before the
/// tree is placed (the caller's journal: a journal that cannot be written
/// makes the verdict ERROR, and nothing is placed).
#[must_use]
pub fn safe_clone(
    url: &str,
    dir: &Path,
    accept_flag: bool,
    policy: &Policy,
    rules: &[&dyn Rule],
    settle: &mut dyn FnMut(&mut Report),
) -> Report {
    let setup = (|| -> Result<(Git, Target), ScanError> {
        let mut git = Git::new()?;
        let host = if test_file_remote(&mut git, url) {
            ""
        } else {
            url_host(url)
                .ok_or_else(|| input_err("the URL is not https://HOST/PATH as def0 accepts it"))?
        };
        let target = Target::new(dir)?;
        git.allow_https();
        // The token goes to github.com only, and only when one is set.
        if host == "github.com"
            && let Ok(token) = Token::from_env()
        {
            git.set_env_config(
                "http.https://github.com/.extraheader",
                &token.basic_header(),
            );
        }
        Ok((git, target))
    })();
    match setup {
        Ok((git, target)) => {
            let plan = Plan {
                url,
                head: None,
                tree_prefix: None,
                accept_flag,
            };
            clone_scan_place(&git, &target, &plan, Report::new(), policy, rules, settle)
        }
        Err(e) => {
            let mut r = error_report(e);
            settle(&mut r);
            r
        }
    }
}

/// `safe-pr <OWNER/REPO> <N> <DIR>` (SPEC §17.3): `scan-pr`, then a safe
/// clone checked out at the head it read, the tree's findings under `tree/`.
/// Returns the report and the head.
/// A pull request: `OWNER/REPO` and its number.
#[derive(Debug, Clone, Copy)]
pub struct PullRequest<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub number: u64,
}

#[must_use]
pub fn safe_pr(
    pr: PullRequest<'_>,
    dir: &Path,
    accept_flag: bool,
    policy: &Policy,
    rules: &[&dyn Rule],
    settle: &mut dyn FnMut(&mut Report),
) -> (Report, Option<Sha>) {
    let target = match Target::new(dir) {
        Ok(t) => t,
        Err(e) => {
            let mut r = error_report(e);
            settle(&mut r);
            return (r, None);
        }
    };
    let PullRequest {
        owner,
        repo,
        number,
    } = pr;
    let (report, head) = crate::pr::scan_pr(owner, repo, number, policy, rules);
    let head = match head {
        Some(h) if report.verdict() != Verdict::Error => h,
        other => {
            let mut r = report;
            settle(&mut r);
            return (r, other);
        }
    };
    let setup = (|| -> Result<Git, ScanError> {
        let token = Token::from_env()?;
        let mut git = Git::new()?;
        git.allow_https();
        git.set_env_config(
            "http.https://github.com/.extraheader",
            &token.basic_header(),
        );
        Ok(git)
    })();
    let git = match setup {
        Ok(g) => g,
        Err(e) => {
            let mut r = report;
            r.push_error(e);
            settle(&mut r);
            return (r, Some(head));
        }
    };
    let url = format!("https://github.com/{owner}/{repo}.git");
    let plan = Plan {
        url: &url,
        head: Some((&head, number)),
        tree_prefix: Some("tree"),
        accept_flag,
    };
    let r = clone_scan_place(&git, &target, &plan, report, policy, rules, settle);
    (r, Some(head))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn url_rules() {
        for (url, host) in [
            ("https://github.com/o/r.git", Some("github.com")),
            (
                "https://gitlab.example.net:8443/g/s/r",
                Some("gitlab.example.net"),
            ),
            ("https://h.io/a_b~c-d.e", Some("h.io")),
            ("http://github.com/o/r", None),
            ("https://u@github.com/o/r", None),
            ("https://github.com/o/r?x", None),
            ("https://github.com/o/./r", None),
            ("https://github.com/o/../r", None),
            ("https://github.com/", None),
            ("https://github.com", None),
            ("https://.x/o", None),
            ("https://x:/o", None),
            ("https://x:123456/o", None),
            ("https://x/o r", None),
            ("https://x/o%20r", None),
            ("https://x\u{0430}.com/o", None),
        ] {
            assert_eq!(url_host(url), host, "{url}");
        }
        let long = format!("https://h/{}", "a".repeat(MAX_URL));
        assert_eq!(url_host(&long), None);
    }

    fn g(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// A forge whose pull request head is on no branch (GitHub serves it by
    /// SHA). Returns (dir, head).
    fn forge(pr_file: &str) -> (tempfile::TempDir, Sha) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        g(r, &["init", "-q", "-b", "main", "."]);
        g(r, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(r.join("a.txt"), "base DEF0CANARY7Q\n").unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "base"]);
        g(r, &["checkout", "-qb", "pr"]);
        std::fs::write(r.join("b.py"), pr_file).unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "pr"]);
        let head = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["checkout", "-q", "main"]);
        g(r, &["branch", "-D", "pr"]);
        (d, head)
    }

    fn pr_clone(pr_file: &str) -> (tempfile::TempDir, Report, PathBuf, Sha) {
        let (f, head) = forge(pr_file);
        let url = format!("file://{}", f.path().to_str().unwrap());
        let mut git = Git::new().unwrap();
        git.allow_file_remotes();
        let p = tempfile::tempdir().unwrap();
        let dir = p.path().join("pr");
        let target = Target::new(&dir).unwrap();
        let plan = Plan {
            url: &url,
            head: Some((&head, 7)),
            tree_prefix: Some("tree"),
            accept_flag: false,
        };
        let rules = def0_rules::ALL;
        let policy = Policy::embedded_default().unwrap();
        let mut settled = 0;
        let r = clone_scan_place(
            &git,
            &target,
            &plan,
            Report::new(),
            &policy,
            rules,
            &mut |_| settled += 1,
        );
        assert_eq!(settled, 1, "settle runs once");
        drop(f);
        (p, r, dir, head)
    }

    #[test]
    fn safe_pr_checks_out_the_head_on_its_own_branch() {
        let (_p, r, dir, head) = pr_clone("print('DEF0CANARY7Q')\n");
        assert_eq!(r.verdict(), Verdict::Clean, "{r:?}");
        assert_eq!(r.files_scanned(), 2);
        assert_eq!(g(&dir, &["rev-parse", "HEAD"]), head.as_str());
        assert_eq!(g(&dir, &["symbolic-ref", "HEAD"]), "refs/heads/def0-pr-7");
        assert!(dir.join("b.py").is_file());
    }

    #[test]
    fn safe_pr_tree_findings_are_under_tree_and_block_placement() {
        let (p, r, dir, _) = pr_clone("import base64\nexec(base64.b64decode(B))\n");
        assert_eq!(r.verdict(), Verdict::Block);
        assert!(
            r.findings()
                .iter()
                .all(|f| f.path().as_raw().starts_with("tree/")),
            "{r:?}"
        );
        assert!(!dir.exists());
        assert_eq!(
            std::fs::read_dir(p.path()).unwrap().count(),
            0,
            "no staging left"
        );
    }

    /// The argument lists git gets, one per call, recorded by a stand-in `git`.
    fn calls_of(f: impl Fn(&Git, &Path)) -> Vec<Vec<String>> {
        let d = tempfile::tempdir().unwrap();
        let log = d.path().join("argv");
        let bin = d.path().join("git");
        std::fs::write(
            &bin,
            format!(
                "#!/bin/sh\n{{ echo @@call; for a in \"$@\"; do printf '%s\\n' \"$a\"; done; }} >> '{}'\n",
                log.display()
            ),
        )
        .unwrap();
        let st = std::process::Command::new("chmod")
            .arg("+x")
            .arg(&bin)
            .status()
            .unwrap();
        assert!(st.success());
        let git = Git::with_bin(bin, OsString::from("/usr/bin:/bin")).unwrap();
        f(&git, d.path());
        let mut calls: Vec<Vec<String>> = Vec::new();
        for line in std::fs::read_to_string(&log).unwrap().lines() {
            if line == "@@call" {
                calls.push(Vec::new());
            } else {
                calls.last_mut().unwrap().push(line.to_owned());
            }
        }
        calls
    }

    /// `-c key=value` pairs, in order.
    fn pins(argv: &[String]) -> Vec<&str> {
        argv.windows(2)
            .filter(|w| w[0] == "-c")
            .map(|w| w[1].as_str())
            .collect()
    }

    #[test]
    fn clone_and_checkout_carry_every_pin() {
        let calls = calls_of(|git, d| {
            let target = Target::new(&d.join("t")).unwrap();
            let staging = Staging::new(&target).unwrap();
            clone(git, &staging, "https://h/o/r").unwrap();
        });
        assert_eq!(calls.len(), 1);
        let a = &calls[0];
        // Named here, not read from the constants a change would edit.
        let p = pins(a);
        for want in ["http.followRedirects=false", "transfer.fsckObjects=true"] {
            assert!(p.contains(&want), "{want} missing: {a:?}");
        }
        let at = a.iter().position(|x| x == "clone").unwrap();
        let tail: Vec<&str> = a[at..].iter().map(String::as_str).collect();
        assert_eq!(
            &tail[..4],
            [
                "clone",
                "--no-checkout",
                "--no-recurse-submodules",
                "--quiet"
            ]
        );
        assert!(tail[4].starts_with("--template=") && tail[4].ends_with("template"));
        assert_eq!(&tail[5..], ["--", "https://h/o/r", "repo"]);

        // The checkout, then the status that compares it with the commit
        // (D-038): both under every pin.
        let calls = calls_of(|git, d| checkout(git, d).unwrap());
        assert_eq!(calls.len(), 2, "{calls:?}");
        for a in &calls {
            let p = pins(a);
            for want in [
                "core.protectNTFS=true",
                "core.protectHFS=true",
                "core.symlinks=true",
                "core.autocrlf=false",
                "core.fsmonitor=false",
                "submodule.recurse=false",
            ] {
                assert!(p.contains(&want), "{want} missing: {a:?}");
            }
        }
        assert!(calls[0].ends_with(&["reset".to_owned(), "--hard".to_owned(), "-q".to_owned()]));
        let at = calls[1].iter().position(|x| x == "status").unwrap();
        assert_eq!(
            &calls[1][at..],
            [
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=no",
                "--ignore-submodules=all"
            ]
        );
    }

    #[test]
    fn a_target_that_appears_during_the_clone_is_not_replaced() {
        let (f, head) = forge("print(1)\n");
        let url = format!("file://{}", f.path().to_str().unwrap());
        let mut git = Git::new().unwrap();
        git.allow_file_remotes();
        let p = tempfile::tempdir().unwrap();
        let dir = p.path().join("pr");
        let target = Target::new(&dir).unwrap();
        let plan = Plan {
            url: &url,
            head: Some((&head, 7)),
            tree_prefix: Some("tree"),
            accept_flag: false,
        };
        let policy = Policy::embedded_default().unwrap();
        // The settle step runs between the scan and the move: the target
        // appears there, as another process would make it.
        let r = clone_scan_place(
            &git,
            &target,
            &plan,
            Report::new(),
            &policy,
            def0_rules::ALL,
            &mut |_| {
                std::fs::create_dir(&dir).unwrap();
            },
        );
        assert_eq!(r.verdict(), Verdict::Error);
        assert!(
            r.errors().iter().any(|e| e.detail().contains("appeared")),
            "{r:?}"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the new directory is untouched"
        );
    }

    #[test]
    fn an_unserved_head_is_error() {
        let (f, _) = forge("print(1)\n");
        let url = format!("file://{}", f.path().to_str().unwrap());
        let mut git = Git::new().unwrap();
        git.allow_file_remotes();
        let p = tempfile::tempdir().unwrap();
        let dir = p.path().join("pr");
        let target = Target::new(&dir).unwrap();
        let missing = Sha::new(&"e".repeat(40)).unwrap();
        let plan = Plan {
            url: &url,
            head: Some((&missing, 7)),
            tree_prefix: Some("tree"),
            accept_flag: true,
        };
        let policy = Policy::embedded_default().unwrap();
        let r = clone_scan_place(
            &git,
            &target,
            &plan,
            Report::new(),
            &policy,
            def0_rules::ALL,
            &mut |_| {},
        );
        assert_eq!(r.verdict(), Verdict::Error);
        assert!(!dir.exists());
    }
}
