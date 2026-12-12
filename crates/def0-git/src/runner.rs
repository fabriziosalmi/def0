//! The safe git runner (SPEC §16, D-030).
//!
//! git runs as the system binary, found once on `PATH`, with the environment
//! cleared and fixed options, and only between commits or on the index: the
//! working tree is never read, so no filter, hook, pager, external diff or textconv that a
//! repository configures has anything to run.

use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use def0_core::diff::MAX_DIFF_BYTES;
use def0_core::model::is_clean_rel_path;
use def0_core::walk::Scope;
use def0_core::{ErrorKind, ScanError};

/// Time limit of one git command (`fetch` has its own, [`FETCH_TIMEOUT`]).
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// Time limit of one `fetch`.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(600);
/// Output limit of one git command: the diff limit of SPEC §8.
pub const MAX_OUTPUT: usize = MAX_DIFF_BYTES;

/// Settings every command gets on its command line, where they win over
/// the repository's own `.git/config`. The commands never touch the working
/// tree, so filters and hooks have nothing to run, and the
/// diff's prefixes, renames and relative paths are fixed by its own options.
/// Set here: what changes the text def0 reads, what makes git reach the
/// network on its own (a promisor remote's lazy fetch, D-033), what runs a
/// program through a submodule's diff or when git reads the index
/// (`core.fsmonitor`, D-049), and what lets a repository show git
/// another history than its objects hold (a commit-graph).
/// Each transport is pinned by name: a repository's own
/// `protocol.<name>.allow` is more specific than `protocol.allow` and would
/// win over it.
const FIXED: [&str; 13] = [
    "core.quotePath=true",
    "diff.suppressBlankEmpty=false",
    "protocol.allow=never",
    "protocol.file.allow=never",
    "protocol.git.allow=never",
    "protocol.ssh.allow=never",
    "protocol.ext.allow=never",
    "protocol.http.allow=never",
    "protocol.https.allow=never",
    "credential.helper=",
    "diff.submodule=short",
    "core.commitGraph=false",
    "core.fsmonitor=false",
];

/// A full commit or object id: 40 (SHA-1) or 64 (SHA-256) lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha(String);

impl Sha {
    /// `None` unless `s` is 40 or 64 lowercase hex digits.
    #[must_use]
    pub fn new(s: &str) -> Option<Self> {
        let ok = matches!(s.len(), 40 | 64)
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| Self(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Sha {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn git_err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Git, detail)
}

/// The checkout `repo` is in: the nearest directory, from `repo` up, that has
/// a `.git` entry. git refuses to commit an entry of that name, so content
/// that was merged cannot fake one.
fn checkout_of(repo: &Path) -> Option<PathBuf> {
    let repo = std::fs::canonicalize(repo).ok()?;
    repo.ancestors()
        .find(|d| d.join(".git").symlink_metadata().is_ok())
        .map(Path::to_path_buf)
}

/// The git binary and the private directories its commands run with.
pub struct Git {
    bin: PathBuf,
    path_env: OsString,
    /// `HOME` and `XDG_CONFIG_HOME`: empty, so no user configuration loads.
    home: tempfile::TempDir,
    /// `core.hooksPath`: an empty directory, so no hook runs.
    hooks: PathBuf,
    /// Extra environment for every command (the GitHub token header).
    extra_env: Vec<(String, String)>,
    /// `scan-pr` only: fetch over HTTPS into its own staging repository.
    https: bool,
    /// Tests only: `file://` remotes stand in for GitHub. Debug builds only,
    /// so a release binary cannot reach a local path as a remote.
    #[cfg(any(test, debug_assertions))]
    allow_file: bool,
}

impl Git {
    /// Finds `git` on `PATH` and makes the private directories.
    ///
    /// # Errors
    /// ERROR when there is no `git` on `PATH` or the directories cannot be made.
    pub fn new() -> Result<Self, ScanError> {
        let path_env = std::env::var_os("PATH").unwrap_or_default();
        let bin = std::env::split_paths(&path_env)
            .filter(|d| d.is_absolute())
            .map(|d| d.join("git"))
            .find(|p| p.is_file())
            .ok_or_else(|| git_err("git is not on PATH"))?;
        Self::with_bin(bin, path_env)
    }

    pub(crate) fn with_bin(bin: PathBuf, path_env: OsString) -> Result<Self, ScanError> {
        let home = tempfile::Builder::new()
            .prefix("def0-git-")
            .tempdir()
            .map_err(|_| git_err("cannot make a private directory for git"))?;
        let hooks = home.path().join("hooks");
        std::fs::create_dir(&hooks)
            .map_err(|_| git_err("cannot make a private directory for git"))?;
        Ok(Self {
            bin,
            path_env,
            home,
            hooks,
            extra_env: Vec::new(),
            https: false,
            #[cfg(any(test, debug_assertions))]
            allow_file: false,
        })
    }

    /// Adds `key=value` to git's configuration through the environment
    /// (`GIT_CONFIG_COUNT`), never through the command line, where every local
    /// user could read it.
    pub fn set_env_config(&mut self, key: &str, value: &str) {
        let n = self.extra_env.len() / 2;
        self.extra_env
            .push((format!("GIT_CONFIG_KEY_{n}"), key.to_owned()));
        self.extra_env
            .push((format!("GIT_CONFIG_VALUE_{n}"), value.to_owned()));
    }

    /// Lets `fetch` use HTTPS. Only `scan-pr` calls it, for its own fresh
    /// staging repository; the commands on a user's repository never reach
    /// the network (invariant 4).
    pub fn allow_https(&mut self) {
        self.https = true;
    }

    /// Refuses a git that the checkout itself provides: `npm run` and direnv
    /// put directories of the checkout on `PATH`, and def0 never runs what it
    /// judges (D-049). Both where the entry is and what it points to count.
    fn not_from(&self, checkout: &Path) -> Result<(), ScanError> {
        let entry = self.bin.parent().map(std::fs::canonicalize);
        let resolved = [entry, Some(std::fs::canonicalize(&self.bin))];
        for p in resolved.into_iter().flatten() {
            if p.map_err(|_| git_err("cannot resolve the git on PATH"))?
                .starts_with(checkout)
            {
                return Err(git_err(
                    "the git on PATH is inside the checkout it would judge",
                ));
            }
        }
        Ok(())
    }

    fn command(&self, repo: &Path) -> Result<Command, ScanError> {
        let checkout = checkout_of(repo);
        if let Some(checkout) = &checkout {
            self.not_from(checkout)?;
        }
        let mut c = Command::new(&self.bin);
        c.env_clear()
            .env("PATH", &self.path_env)
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            // No lazy fetch of missing objects from a promisor remote, no
            // replace refs, no grafts: git reads the objects as they are.
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", self.home.path().join("no-grafts"))
            .env("GIT_PROTOCOL_FROM_USER", "0")
            .env("LC_ALL", "C");
        if !self.extra_env.is_empty() {
            c.env("GIT_CONFIG_COUNT", (self.extra_env.len() / 2).to_string());
            for (k, v) in &self.extra_env {
                c.env(k, v);
            }
        }
        c.arg("--no-pager").arg("-C").arg(repo);
        let mut hooks = OsString::from("core.hooksPath=");
        hooks.push(&self.hooks);
        c.arg("-c").arg(hooks);
        for kv in FIXED {
            c.arg("-c").arg(kv);
        }
        if self.https {
            c.arg("-c").arg("protocol.https.allow=always");
        } else if checkout.is_some() {
            // A folder of the checkout can hold the files of a bare
            // repository, committed like any other: git would take its index
            // and history for those of the checkout.
            c.arg("-c").arg("safe.bareRepository=explicit");
        }
        #[cfg(any(test, debug_assertions))]
        if self.allow_file {
            c.arg("-c").arg("protocol.file.allow=always");
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        Ok(c)
    }

    /// Runs `git <args>` in `repo` and returns its standard output.
    ///
    /// # Errors
    /// ERROR when git cannot start, exits non-zero, runs past `timeout`, or
    /// prints more than `cap` bytes.
    pub fn run<S: AsRef<OsStr>>(
        &self,
        repo: &Path,
        args: &[S],
        timeout: Duration,
        cap: usize,
    ) -> Result<Vec<u8>, ScanError> {
        let mut cmd = self.command(repo)?;
        cmd.args(args);
        let mut child = cmd.spawn().map_err(|_| git_err("git cannot start"))?;
        let deadline = Instant::now() + timeout;
        let Some(mut out) = child.stdout.take() else {
            kill(&mut child);
            return Err(git_err("git cannot start"));
        };
        let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let r = (&mut out).take(limit).read_to_end(&mut buf);
            let _ = tx.send(r.map(|_| buf));
        });
        let buf = loop {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(Ok(buf)) => break buf,
                Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    kill(&mut child);
                    return Err(git_err("cannot read git's output"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= deadline => {
                    kill(&mut child);
                    return Err(ScanError::new(
                        ErrorKind::LimitExceeded,
                        "git ran longer than def0 allows",
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        };
        if buf.len() > cap {
            kill(&mut child);
            return Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "git printed more than def0 reads",
            ));
        }
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) if Instant::now() >= deadline => {
                    kill(&mut child);
                    return Err(ScanError::new(
                        ErrorKind::LimitExceeded,
                        "git ran longer than def0 allows",
                    ));
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Err(_) => {
                    kill(&mut child);
                    return Err(git_err("cannot wait for git"));
                }
            }
        };
        if !status.success() {
            return Err(git_err("git failed"));
        }
        Ok(buf)
    }

    fn line(&self, repo: &Path, args: &[&str]) -> Result<String, ScanError> {
        let out = self.run(repo, args, TIMEOUT, 1 << 20)?;
        let s = String::from_utf8(out).map_err(|_| git_err("git printed non-UTF-8 text"))?;
        Ok(s.trim_end_matches('\n').to_owned())
    }

    /// Whether the repository is shallow (its history is cut).
    ///
    /// # Errors
    /// ERROR when git fails or answers something else than true or false.
    pub fn is_shallow(&self, repo: &Path) -> Result<bool, ScanError> {
        match self
            .line(repo, &["rev-parse", "--is-shallow-repository"])?
            .as_str()
        {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(git_err("git did not say whether the repository is shallow")),
        }
    }

    /// The commit a user-given revision names, resolved once to a full id.
    /// A short name that more than one ref answers to (a tag `origin/main`
    /// beside the remote branch) is ERROR: git would pick by its own order,
    /// and whoever can push a tag would choose the base (D-033).
    ///
    /// # Errors
    /// ERROR when the revision is ambiguous or does not name a commit.
    pub fn resolve(&self, repo: &Path, rev: &str) -> Result<Sha, ScanError> {
        let name = rev.split(['~', '^', '@', ':']).next().unwrap_or("");
        if name.is_empty() {
            return Err(ScanError::new(
                ErrorKind::Input,
                "the revision does not start with a name or a commit id",
            ));
        }
        if name != "HEAD" && !name.starts_with("refs/") {
            let refs = self.run(
                repo,
                &["for-each-ref", "--format=%(refname)"],
                TIMEOUT,
                MAX_OUTPUT,
            )?;
            let refs =
                String::from_utf8(refs).map_err(|_| git_err("git printed non-UTF-8 text"))?;
            let candidates = [
                format!("refs/{name}"),
                format!("refs/tags/{name}"),
                format!("refs/heads/{name}"),
                format!("refs/remotes/{name}"),
                format!("refs/remotes/{name}/HEAD"),
            ];
            let hits = refs
                .lines()
                .filter(|l| candidates.iter().any(|c| c == l))
                .count();
            if hits > 1 {
                return Err(ScanError::new(
                    ErrorKind::Input,
                    "the revision names more than one ref; give the full ref name",
                ));
            }
        }
        let spec = format!("{rev}^{{commit}}");
        let s = self.line(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &spec,
            ],
        )?;
        Sha::new(&s).ok_or_else(|| git_err("git did not name a commit"))
    }

    /// The best common ancestor of two commits.
    ///
    /// # Errors
    /// ERROR when they have none.
    pub fn merge_base(&self, repo: &Path, a: &Sha, b: &Sha) -> Result<Sha, ScanError> {
        let s = self.line(repo, &["merge-base", a.as_str(), b.as_str()])?;
        Sha::new(&s).ok_or_else(|| git_err("git did not name a merge base"))
    }

    /// Commits reachable from `tips` and not from `not`, oldest first, with
    /// each commit's first parent (`None` for a root commit). More than `max`
    /// is ERROR.
    ///
    /// # Errors
    /// ERROR when git fails or more than `max` commits are reachable.
    pub fn commits(
        &self,
        repo: &Path,
        tips: &[Sha],
        not: &[Sha],
        max: usize,
    ) -> Result<Vec<(Sha, Option<Sha>)>, ScanError> {
        let limit = max.saturating_add(1).to_string();
        let mut args: Vec<String> = vec![
            "rev-list".into(),
            "--topo-order".into(),
            "--parents".into(),
            "--max-count".into(),
            limit,
        ];
        args.extend(tips.iter().map(|s| s.as_str().to_owned()));
        if !not.is_empty() {
            args.push("--not".into());
            args.extend(not.iter().map(|s| s.as_str().to_owned()));
        }
        let out = self.run(repo, &args, TIMEOUT, MAX_OUTPUT)?;
        let text = String::from_utf8(out).map_err(|_| git_err("git printed non-UTF-8 text"))?;
        let mut list = Vec::new();
        for line in text.lines() {
            let mut ids = line.split(' ');
            let commit = ids
                .next()
                .and_then(Sha::new)
                .ok_or_else(|| git_err("git printed an unexpected commit list"))?;
            let parent = match ids.next() {
                Some(p) => Some(
                    Sha::new(p).ok_or_else(|| git_err("git printed an unexpected commit list"))?,
                ),
                None => None,
            };
            list.push((commit, parent));
        }
        if list.len() > max {
            return Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "more commits than def0 scans in one run",
            ));
        }
        // `--topo-order` lists children first; scan oldest first.
        list.reverse();
        Ok(list)
    }

    /// The empty tree of the repository's object format (a root commit's base).
    ///
    /// # Errors
    /// ERROR when git fails.
    pub fn empty_tree(&self, repo: &Path) -> Result<Sha, ScanError> {
        let s = self.line(repo, &["hash-object", "-t", "tree", "/dev/null"])?;
        Sha::new(&s).ok_or_else(|| git_err("git did not name the empty tree"))
    }

    /// The diff from `a` to `b` in the shape the diff parser reads (SPEC §8):
    /// two object ids, never the working tree.
    ///
    /// # Errors
    /// ERROR when git fails or the diff is above the diff limit.
    pub fn diff(&self, repo: &Path, a: &Sha, b: &Sha) -> Result<Vec<u8>, ScanError> {
        self.run(
            repo,
            &[
                "diff",
                "--text",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--no-renames",
                "--no-relative",
                a.as_str(),
                b.as_str(),
                "--",
            ],
            TIMEOUT,
            MAX_OUTPUT,
        )
    }

    /// The paths `b` modifies from `a` (not added or deleted; renames are
    /// split, as in [`Self::diff`]). A path that is not UTF-8 is ERROR.
    ///
    /// # Errors
    /// ERROR when git fails or a path is not UTF-8.
    pub fn modified_paths(&self, repo: &Path, a: &Sha, b: &Sha) -> Result<Vec<String>, ScanError> {
        let out = self.run(
            repo,
            &[
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--no-relative",
                "--diff-filter=M",
                a.as_str(),
                b.as_str(),
                "--",
            ],
            TIMEOUT,
            MAX_OUTPUT,
        )?;
        out.split(|&c| c == 0)
            .filter(|p| !p.is_empty())
            .map(|p| {
                String::from_utf8(p.to_vec()).map_err(|_| git_err("a modified path is not UTF-8"))
            })
            .collect()
    }

    /// The diff from `a` to `b` limited to `paths`, read literally (no glob
    /// or magic), in the shape of [`Self::diff`].
    ///
    /// # Errors
    /// ERROR when git fails or the diff is above the diff limit.
    pub fn diff_paths(
        &self,
        repo: &Path,
        a: &Sha,
        b: &Sha,
        paths: &[String],
    ) -> Result<Vec<u8>, ScanError> {
        let mut args: Vec<&str> = vec![
            "--literal-pathspecs",
            "diff",
            "--text",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--no-renames",
            "--no-relative",
            a.as_str(),
            b.as_str(),
            "--",
        ];
        args.extend(paths.iter().map(String::as_str));
        self.run(repo, &args, TIMEOUT, MAX_OUTPUT)
    }

    /// What the index of the repository at `root` tracks: its files, and its
    /// submodules as directories (the index names only their commit).
    /// `root` must be the top directory of its work tree: git would otherwise
    /// answer for a repository around it, where `root` may be untracked.
    ///
    /// # Errors
    /// ERROR when `root` is not such a directory, the index cannot be read or
    /// tracks nothing (git reads a missing index as an empty one), or a path
    /// is not a clean UTF-8 relative path.
    pub fn tracked(&self, root: &Path) -> Result<Scope, ScanError> {
        // Asked first and without git: a git older than 2.38 ignores
        // `safe.bareRepository`.
        if root.join(".git").symlink_metadata().is_err() {
            return Err(ScanError::new(
                ErrorKind::Input,
                "the path is not the top directory of a git work tree",
            ));
        }
        let top = self.run(root, &["rev-parse", "--show-toplevel"], TIMEOUT, 1 << 20)?;
        let top = top.strip_suffix(b"\n").unwrap_or(&top);
        let top = std::str::from_utf8(top)
            .ok()
            .and_then(|t| std::fs::canonicalize(t).ok());
        if top.is_none() || top != std::fs::canonicalize(root).ok() {
            return Err(ScanError::new(
                ErrorKind::Input,
                "the path is not the top directory of a git work tree",
            ));
        }
        let out = self.run(root, &["ls-files", "--stage", "-z"], TIMEOUT, MAX_OUTPUT)?;
        let mut scope = Scope::default();
        // `<mode> <id> <stage>\t<path>\0`; a conflicted path has several stages.
        for line in out.split(|&c| c == 0).filter(|l| !l.is_empty()) {
            let (mode, path) = std::str::from_utf8(line)
                .ok()
                .and_then(|l| l.split_once('\t'))
                .and_then(|(meta, path)| Some((meta.split_once(' ')?.0, path)))
                .filter(|(_, path)| is_clean_rel_path(path))
                .ok_or_else(|| git_err("git listed a tracked path def0 cannot read"))?;
            match mode {
                "100644" | "100755" | "120000" => scope.files.insert(path.to_owned()),
                "160000" => scope.dirs.insert(path.to_owned()),
                _ => return Err(git_err("git listed a tracked file of an unknown mode")),
            };
        }
        if scope == Scope::default() {
            return Err(ScanError::new(
                ErrorKind::Input,
                "the git index tracks no file: nothing was scanned",
            ));
        }
        Ok(scope)
    }

    /// Lets `file://` remotes stand in for a forge, in tests. Debug builds
    /// and unit tests only: a release binary has no such switch.
    #[cfg(any(test, debug_assertions))]
    pub fn allow_file_remotes(&mut self) {
        self.allow_file = true;
    }

    /// The private directory commands run with (staging lives next to it).
    #[must_use]
    pub fn private_dir(&self) -> &Path {
        self.home.path()
    }
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// A stand-in `git` that runs `script` (a POSIX shell body).
    fn fake(script: &str) -> (tempfile::TempDir, Git) {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("git");
        std::fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
        let st = Command::new("chmod").arg("+x").arg(&bin).status().unwrap();
        assert!(st.success());
        let git = Git::with_bin(bin, OsString::from("/usr/bin:/bin")).unwrap();
        (d, git)
    }

    #[test]
    fn slow_loud_or_failing_git_is_an_error() {
        let here = Path::new(".");
        let (_d, g) = fake("sleep 5");
        let e = g
            .run(here, &["x"], Duration::from_millis(200), 100)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
        // Silent, then a long wait after closing its output. The window is
        // wide enough for the shell to close its output first even on a busy
        // machine, so this case reaches the wait, not the read.
        let (_d, g) = fake("exec >&-; sleep 5");
        let e = g
            .run(here, &["x"], Duration::from_millis(1500), 100)
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
        let (_d, g) = fake("head -c 5000 /dev/zero");
        let e = g.run(here, &["x"], TIMEOUT, 100).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
        let (_d, g) = fake("echo ok; exit 1");
        let e = g.run(here, &["x"], TIMEOUT, 100).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Git);
        let (_d, g) = fake("echo ok");
        assert_eq!(g.run(here, &["x"], TIMEOUT, 100).unwrap(), b"ok\n");
    }

    #[test]
    fn git_gets_a_cleared_environment_and_fixed_settings() {
        let (_d, mut g) = fake("env | sort; printf '%s\\n' \"$@\"");
        g.set_env_config("http.extraHeader", "x");
        let out =
            String::from_utf8(g.run(Path::new("."), &["diff"], TIMEOUT, 1 << 20).unwrap()).unwrap();
        for want in [
            "GIT_CONFIG_NOSYSTEM=1",
            "GIT_CONFIG_GLOBAL=/dev/null",
            "GIT_ATTR_NOSYSTEM=1",
            "GIT_TERMINAL_PROMPT=0",
            "GIT_CONFIG_COUNT=1",
            "GIT_CONFIG_KEY_0=http.extraHeader",
            "--no-pager",
            "core.quotePath=true",
            "protocol.allow=never",
            "GIT_NO_LAZY_FETCH=1",
            "GIT_NO_REPLACE_OBJECTS=1",
            "GIT_GRAFT_FILE=",
            "GIT_PROTOCOL_FROM_USER=0",
        ] {
            assert!(
                out.lines().any(|l| l == want || l.starts_with(want)),
                "{want}: {out}"
            );
        }
        assert!(
            out.lines().any(|l| l.starts_with("core.hooksPath=")),
            "{out}"
        );
        // Nothing of the caller's environment but PATH.
        assert!(
            !out.lines()
                .any(|l| l.starts_with("GIT_DIR=") || l.starts_with("SSH_AUTH_SOCK="))
        );
    }

    /// Each pin wins over a repository that sets the opposite, on the real
    /// git: one layer at a time, so none hides behind another.
    #[test]
    fn every_pin_wins_over_the_repository_config() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let plain = |args: &[&str]| {
            let st = Command::new("git")
                .current_dir(r)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .status()
                .unwrap();
            assert!(st.success());
        };
        plain(&["init", "-q", "."]);
        let hostile = [
            ("protocol.allow", "always"),
            ("protocol.file.allow", "always"),
            ("protocol.git.allow", "always"),
            ("protocol.ssh.allow", "always"),
            ("protocol.ext.allow", "always"),
            ("protocol.http.allow", "always"),
            ("protocol.https.allow", "always"),
            ("credential.helper", "!touch pwned"),
            ("diff.submodule", "diff"),
            ("core.commitGraph", "true"),
            ("core.fsmonitor", "touch pwned"),
            ("core.quotePath", "false"),
            ("diff.suppressBlankEmpty", "true"),
        ];
        for (k, v) in hostile {
            plain(&["config", k, v]);
        }
        let mut git = Git::new().unwrap();
        let get = |git: &Git, k: &str| {
            let out = git
                .run(r, &["config", "--get", k], TIMEOUT, 1 << 10)
                .unwrap_or_default();
            String::from_utf8(out).unwrap().trim().to_owned()
        };
        // Written out, not read from FIXED: a pin dropped from FIXED must
        // fail here.
        for (k, want) in [
            ("protocol.allow", "never"),
            ("protocol.file.allow", "never"),
            ("protocol.git.allow", "never"),
            ("protocol.ssh.allow", "never"),
            ("protocol.ext.allow", "never"),
            ("protocol.http.allow", "never"),
            ("protocol.https.allow", "never"),
            ("credential.helper", ""),
            ("diff.submodule", "short"),
            ("core.commitGraph", "false"),
            ("core.fsmonitor", "false"),
            ("core.quotePath", "true"),
            ("diff.suppressBlankEmpty", "false"),
        ] {
            assert_eq!(get(&git, k), want, "{k}");
        }
        assert_eq!(get(&git, "protocol.https.allow"), "never");
        git.allow_https();
        assert_eq!(get(&git, "protocol.https.allow"), "always");
        assert_eq!(get(&git, "protocol.ext.allow"), "never");
    }

    #[test]
    fn sha_accepts_only_full_lowercase_ids() {
        assert!(Sha::new(&"a".repeat(40)).is_some());
        assert!(Sha::new(&"0".repeat(64)).is_some());
        for bad in [
            "",
            "abc",
            &"A".repeat(40),
            &"g".repeat(40),
            &"a".repeat(41),
            "-a",
        ] {
            assert!(Sha::new(bad).is_none(), "{bad}");
        }
    }
}
