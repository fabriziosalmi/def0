//! `scan-diff` and `scan-history` through the safe git runner (SPEC §16, EPIC 5).
//!
//! Repositories are built with the system git; every fixture plants the
//! marker, which must never reach the output (SPEC §6).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::{Command, Output};

const MARKER: &str = "DEF0CANARY7Q";

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .args(args)
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?}");
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

fn def0(args: &[&str], path_env: Option<&str>) -> (i32, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_def0"));
    c.args(args);
    if let Some(p) = path_env {
        c.env("PATH", p);
    }
    let Output {
        status,
        stdout,
        stderr,
    } = c.output().unwrap();
    let mut out = String::from_utf8_lossy(&stdout).into_owned();
    out.push_str(&String::from_utf8_lossy(&stderr));
    (status.code().unwrap(), out)
}

const PAYLOAD: &str = "import base64\nexec(base64.b64decode(B))\n";

/// main: a benign file. pr: adds a payload, removes it, then a benign change.
fn repo_with_hidden_payload(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main", "."]);
    write(dir, "a.py", &format!("# {MARKER}\n\nprint(1)\n"));
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "base"]);
    git(dir, &["checkout", "-qb", "pr"]);
    write(dir, "evil.py", &format!("# {MARKER}\n{PAYLOAD}"));
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "add"]);
    git(dir, &["rm", "-q", "evil.py"]);
    git(dir, &["commit", "-qm", "clean"]);
    // A blank context line: `diff.suppressBlankEmpty` would print it empty.
    write(dir, "a.py", &format!("# {MARKER}\n\nprint(2)\n"));
    git(dir, &["commit", "-qam", "ok"]);
}

#[test]
fn scan_diff_blocks_what_the_branch_adds_and_is_clean_otherwise() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    git(r, &["init", "-q", "-b", "main", "."]);
    write(r, "a.py", "print(1)\n");
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "base"]);
    git(r, &["checkout", "-qb", "pr"]);
    write(r, "b.py", &format!("# {MARKER}\nprint(2)\n"));
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "benign"]);
    let repo = r.to_str().unwrap();
    let (code, out) = def0(&["scan-diff", repo, "--base", "main"], None);
    assert_eq!(code, 0, "{out}");
    // Nothing since the base: CLEAN, not an empty-patch ERROR.
    let (code, out) = def0(&["scan-diff", repo, "--base", "HEAD"], None);
    assert_eq!(code, 0, "{out}");
    write(r, "evil.py", &format!("# {MARKER}\n{PAYLOAD}"));
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "payload"]);
    let (code, out) = def0(
        &["scan-diff", repo, "--base", "main", "--format", "json"],
        None,
    );
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("D0-OBF-003"), "{out}");
    assert!(!out.contains(MARKER), "{out}");
}

#[test]
fn scan_history_finds_a_payload_that_a_later_commit_removed() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    repo_with_hidden_payload(r);
    let repo = r.to_str().unwrap();
    // The branch's final diff no longer has it.
    let (code, out) = def0(&["scan-diff", repo, "--base", "main"], None);
    assert_eq!(code, 0, "{out}");
    let (code, out) = def0(&["scan-history", repo], None);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("D0-OBF-003") && out.contains("/evil.py"),
        "{out}"
    );
    assert!(out.contains("commit/"), "{out}");
    assert!(!out.contains(MARKER), "{out}");
    // Only the commits after main: the payload is still in range.
    let (code, out) = def0(&["scan-history", repo, "--since", "main"], None);
    assert_eq!(code, 2, "{out}");
    // Before the payload: CLEAN.
    let (code, out) = def0(&["scan-history", repo, "--since", "HEAD"], None);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_hostile_repository_config_runs_nothing() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("repo");
    std::fs::create_dir(&r).unwrap();
    repo_with_hidden_payload(&r);
    // A non-ASCII name: `core.quotePath=false` would print it unquoted.
    write(&r, "caff\u{e8}.py", &format!("# {MARKER}\n{PAYLOAD}"));
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "name"]);
    let pwned = d.path().join("pwned");
    let p = pwned.to_str().unwrap();
    for (k, v) in [
        ("core.fsmonitor", format!("touch {p}-fsmonitor")),
        ("core.pager", format!("touch {p}-pager")),
        ("diff.external", format!("touch {p}-external")),
        ("diff.evil.textconv", format!("touch {p}-textconv")),
        ("diff.evil.command", format!("touch {p}-command")),
        ("diff.noprefix", "true".to_owned()),
        ("diff.suppressBlankEmpty", "true".to_owned()),
        ("diff.renames", "copies".to_owned()),
        ("diff.relative", "true".to_owned()),
        ("core.quotePath", "false".to_owned()),
    ] {
        git(&r, &["config", k, &v]);
    }
    // Attributes in the working tree and in .git/info: a textconv driver, and
    // `-diff` that would print "Binary files differ" without --text.
    write(&r, ".gitattributes", "* diff=evil\n");
    // .git/info/attributes wins over the working tree: the payload is
    // `-diff`, the file the last commit changes has the textconv driver.
    std::fs::write(
        r.join(".git/info/attributes"),
        "evil.py -diff\na.py diff=evil\n",
    )
    .unwrap();
    let hook = r.join(".git/hooks/reference-transaction");
    std::fs::write(&hook, format!("#!/bin/sh\ntouch {p}-hook\n")).unwrap();
    // From here on only def0 runs git in this repository.
    std::process::Command::new("chmod")
        .args(["+x", hook.to_str().unwrap()])
        .status()
        .unwrap();
    let repo = r.to_str().unwrap();
    let (code, out) = def0(&["scan-history", repo], None);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("D0-OBF-003"), "{out}");
    let (code, out) = def0(&["scan-diff", repo, "--base", "main"], None);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("caff") && out.contains("D0-OBF-003"), "{out}");
    let left: Vec<_> = std::fs::read_dir(d.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("pwned"))
        .collect();
    assert!(
        left.is_empty(),
        "a repository-configured program ran: {left:?}"
    );
}

#[test]
fn git_failures_and_limits_are_errors() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("repo");
    std::fs::create_dir(&r).unwrap();
    repo_with_hidden_payload(&r);
    let repo = r.to_str().unwrap();
    // A base that names no commit, and one that looks like an option.
    for base in ["no-such-ref", "--output=/tmp/def0-x"] {
        let (code, out) = def0(&["scan-diff", repo, "--base", base], None);
        assert_eq!(code, 3, "{base}: {out}");
    }
    // Not a repository.
    let empty = d.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let (code, out) = def0(&["scan-history", empty.to_str().unwrap()], None);
    assert_eq!(code, 3, "{out}");
    // More commits than allowed: ERROR, not a partial scan.
    let (code, out) = def0(&["scan-history", repo, "--max-commits", "3"], None);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("LimitExceeded"), "{out}");
    // No git on PATH.
    let (code, out) = def0(&["scan-history", repo], Some("/nonexistent"));
    assert_eq!(code, 3, "{out}");
    assert!(!out.contains(MARKER), "{out}");
}

#[test]
fn a_commit_git_cannot_diff_is_an_error_not_a_skip() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("repo");
    std::fs::create_dir(&r).unwrap();
    repo_with_hidden_payload(&r);
    // Remove the payload's blob: the commits and trees are still there.
    let out = Command::new("git")
        .current_dir(&r)
        .args(["rev-parse", "HEAD~2:evil.py"])
        .output()
        .unwrap();
    let blob = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    std::fs::remove_file(r.join(".git/objects").join(&blob[..2]).join(&blob[2..])).unwrap();
    let (code, out) = def0(&["scan-history", r.to_str().unwrap()], None);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("commit/"), "{out}");
}

#[test]
fn verdict_file_and_journal_follow_the_scan() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("repo");
    std::fs::create_dir(&r).unwrap();
    repo_with_hidden_payload(&r);
    let verdict = d.path().join("verdict.json");
    let journal = d.path().join("j.jsonl");
    let sha = "a".repeat(40);
    let (code, out) = def0(
        &[
            "scan-history",
            r.to_str().unwrap(),
            "--verdict-out",
            verdict.to_str().unwrap(),
            "--pr-number",
            "7",
            "--head-sha",
            &sha,
            "--journal",
            journal.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code, 2, "{out}");
    let v = std::fs::read_to_string(&verdict).unwrap();
    assert!(v.contains("\"BLOCK\"") && v.contains("D0-OBF-003"), "{v}");
    let j = std::fs::read_to_string(&journal).unwrap();
    assert!(j.contains("scan-history") && !j.contains(MARKER), "{j}");
}

#[test]
fn scan_pr_refuses_bad_input_before_any_request() {
    // No case has a usable token, so none can reach GitHub; each must fail
    // on its own check, which the static message names.
    let run = |args: &[&str], token: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_def0"));
        c.arg("scan-pr")
            .args(args)
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN");
        if let Some(t) = token {
            c.env("GH_TOKEN", t);
        }
        let o = c.output().unwrap();
        let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
        s.push_str(&String::from_utf8_lossy(&o.stderr));
        (o.status.code().unwrap(), s)
    };
    for (args, token, why) in [
        (&["fabriziosalmi/def0", "1"][..], None, "no GitHub token"),
        (
            &["fabriziosalmi/def0", "1"][..],
            Some("ghp_ DEF0CANARY7Q"),
            "not a plausible token",
        ),
        (&["fabriziosalmi/def0", "0"][..], None, "not positive"),
        (&["fabriziosalmi/..", "1"][..], None, "not OWNER/REPO"),
        (&["a/b/c", "1"][..], None, "not OWNER/REPO"),
    ] {
        let (code, out) = run(args, token);
        assert_eq!(code, 3, "{args:?}: {out}");
        assert!(out.contains(why), "{args:?}: {out}");
        assert!(!out.contains(MARKER), "{args:?}: {out}");
    }
}

#[test]
fn audit_fleet_refuses_bad_input_before_any_request() {
    let d = tempfile::tempdir().unwrap();
    let script = d.path().join("fix.sh");
    for (owner, why, written) in [
        ("fabriziosalmi", "no GitHub token", true),
        ("a/b", "not a GitHub user", false),
        ("-x;echo DEF0CANARY7Q", "not a GitHub user", false),
    ] {
        let _ = std::fs::remove_file(&script);
        let o = Command::new(env!("CARGO_BIN_EXE_def0"))
            .args(["audit-fleet", "--remediation-out"])
            .arg(&script)
            .arg("--")
            .arg(owner)
            .env_remove("GH_TOKEN")
            .env_remove("GITHUB_TOKEN")
            .output()
            .unwrap();
        let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
        out.push_str(&String::from_utf8_lossy(&o.stderr));
        assert_eq!(o.status.code(), Some(3), "{owner}: {out}");
        assert!(out.contains(why), "{owner}: {out}");
        assert!(!out.contains(MARKER), "{owner}: {out}");
        // A valid owner gets a script (with no call: nothing was audited);
        // an invalid one never reaches the script.
        assert_eq!(script.exists(), written, "{owner}");
        if written {
            let s = std::fs::read_to_string(&script).unwrap();
            assert!(!s.contains("gh api"), "{s}");
        }
    }
}

fn out_of(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}");
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

/// main: M1 then M2. feat: M1 then P, which adds the payload. Returns
/// (M1, M2, P); HEAD is feat.
fn forked_payload(dir: &Path) -> (String, String, String) {
    git(dir, &["init", "-q", "-b", "main", "."]);
    write(dir, "a.py", &format!("# {MARKER}\nprint(1)\n"));
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "m1"]);
    let m1 = out_of(dir, &["rev-parse", "HEAD"]);
    git(dir, &["checkout", "-qb", "feat"]);
    write(dir, "evil.py", &format!("# {MARKER}\n{PAYLOAD}"));
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "p"]);
    let p = out_of(dir, &["rev-parse", "HEAD"]);
    git(dir, &["checkout", "-q", "main"]);
    write(dir, "a.py", &format!("# {MARKER}\nprint(2)\n"));
    git(dir, &["commit", "-qam", "m2"]);
    let m2 = out_of(dir, &["rev-parse", "HEAD"]);
    git(dir, &["checkout", "-q", "feat"]);
    (m1, m2, p)
}

/// Rewrites the commit-graph so that `target` gets `parent2` as a second
/// parent (the objects stay as they are).
fn forge_commit_graph(dir: &Path, target: &str, parent2: &str) {
    git(dir, &["commit-graph", "write", "--reachable"]);
    let path = dir.join(".git/objects/info/commit-graph");
    let mut b = std::fs::read(&path).unwrap();
    assert_eq!(&b[..4], b"CGPH");
    let chunks = usize::from(b[6]);
    let mut off = std::collections::HashMap::new();
    for i in 0..=chunks {
        let id = b[8 + 12 * i..12 + 12 * i].to_vec();
        let o = u64::from_be_bytes(b[12 + 12 * i..20 + 12 * i].try_into().unwrap());
        off.insert(id, usize::try_from(o).unwrap());
    }
    let (oidl, cdat) = (off[&b"OIDL".to_vec()], off[&b"CDAT".to_vec()]);
    let n = (cdat - oidl) / 20;
    let hex = |i: usize| {
        b[oidl + 20 * i..oidl + 20 * i + 20]
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    let ids: Vec<String> = (0..n).map(hex).collect();
    let t = ids.iter().position(|x| x == target).unwrap();
    let p = u32::try_from(ids.iter().position(|x| x == parent2).unwrap()).unwrap();
    let e = cdat + 36 * t;
    b[e + 24..e + 28].copy_from_slice(&p.to_be_bytes());
    let g = u64::from_be_bytes(b[e + 28..e + 36].try_into().unwrap());
    let g = (((g >> 34) + 5) << 34) | (g & ((1 << 34) - 1));
    b[e + 28..e + 36].copy_from_slice(&g.to_be_bytes());
    let mut perm = std::fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(&path, perm).unwrap();
    std::fs::write(&path, b).unwrap();
}

#[test]
fn a_repository_cannot_show_git_another_history() {
    // Each variant makes main's M2 look like a child of the payload commit,
    // so the merge base would be P and the diff empty.
    for variant in ["replace", "grafts", "commit-graph"] {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let (m1, m2, p) = forked_payload(r);
        match variant {
            "replace" => git(r, &["replace", "--graft", &m2, &m1, &p]),
            "grafts" => write(r, ".git/info/grafts", &format!("{m2} {m1} {p}\n")),
            _ => forge_commit_graph(r, &m2, &p),
        }
        // The forgery works on a plain git.
        assert_eq!(out_of(r, &["merge-base", "main", "feat"]), p, "{variant}");
        let (code, out) = def0(&["scan-diff", r.to_str().unwrap(), "--base", "main"], None);
        assert_eq!(code, 2, "{variant}: {out}");
        let (code, out) = def0(
            &["scan-history", r.to_str().unwrap(), "--since", "main"],
            None,
        );
        assert_eq!(code, 2, "{variant}: {out}");
        assert!(!out.contains(MARKER));
    }
}

#[test]
fn a_promisor_remote_never_fetches_and_no_credential_helper_runs() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    let (_, _, _) = forked_payload(r);
    // The payload blob is missing: git would fetch it from the promisor.
    let blob = out_of(r, &["rev-parse", "feat:evil.py"]);
    std::fs::remove_file(r.join(format!(".git/objects/{}/{}", &blob[..2], &blob[2..]))).unwrap();
    let pwned = d.path().join("PWNED");
    for (k, v) in [
        ("core.repositoryformatversion", "1"),
        ("extensions.partialClone", "origin"),
        ("remote.origin.promisor", "true"),
        ("remote.origin.url", "https://127.0.0.1:9/x.git"),
        ("http.proactiveAuth", "basic"),
    ] {
        git(r, &["config", k, v]);
    }
    git(
        r,
        &[
            "config",
            "credential.helper",
            &format!("!touch {}", pwned.display()),
        ],
    );
    for args in [
        vec!["scan-diff", r.to_str().unwrap(), "--base", "main"],
        vec!["scan-history", r.to_str().unwrap()],
    ] {
        let (code, out) = def0(&args, None);
        assert_eq!(code, 3, "{args:?}: {out}");
        assert!(!pwned.exists(), "{args:?}: the credential helper ran");
    }
}

#[test]
fn a_submodule_diff_runs_nothing_the_submodule_configures() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    let pwned = d.path().join("PWNED");
    git(r, &["init", "-q", "-b", "main", "."]);
    let sub = r.join("vendor");
    std::fs::create_dir(&sub).unwrap();
    git(&sub, &["init", "-q", "-b", "main", "."]);
    write(&sub, "x.py", "print(1)\n");
    git(&sub, &["add", "."]);
    git(&sub, &["commit", "-qm", "s1"]);
    git(
        &sub,
        &[
            "config",
            "diff.external",
            &format!("touch {}", pwned.display()),
        ],
    );
    git(r, &["config", "diff.submodule", "diff"]);
    write(r, "a.py", &format!("# {MARKER}\nprint(1)\n"));
    git(r, &["add", "a.py", "vendor"]);
    git(r, &["commit", "-qm", "base"]);
    git(r, &["checkout", "-qb", "feat"]);
    write(&sub, "x.py", "print(2)\n");
    git(&sub, &["commit", "-qam", "s2"]);
    git(r, &["add", "vendor"]);
    git(r, &["commit", "-qm", "bump"]);
    let (code, out) = def0(&["scan-diff", r.to_str().unwrap(), "--base", "main"], None);
    assert!(!pwned.exists(), "the submodule's external diff ran");
    assert_eq!(code, 0, "{out}");
}

#[test]
fn an_ambiguous_base_or_a_shallow_history_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    let (_, m2, p) = forked_payload(r);
    // A tag named like the remote branch, pointing at the payload.
    git(r, &["update-ref", "refs/remotes/origin/main", &m2]);
    git(r, &["tag", "origin/main", &p]);
    let path = r.to_str().unwrap();
    for args in [
        vec!["scan-diff", path, "--base", "origin/main"],
        vec!["scan-diff", path, "--base", "origin/main~0"],
        vec!["scan-history", path, "--since", "origin/main"],
    ] {
        let (code, out) = def0(&args, None);
        assert_eq!(code, 3, "{args:?}: {out}");
        assert!(out.contains("more than one ref"), "{args:?}: {out}");
    }
    // A revision that starts with no name (`@{-1}` is the branch checked
    // out before, which the repository's reflog decides).
    let (code, out) = def0(&["scan-diff", path, "--base", "@{-1}"], None);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("does not start with a name"), "{out}");
    // The full name is not ambiguous.
    let (code, out) = def0(
        &["scan-diff", path, "--base", "refs/remotes/origin/main"],
        None,
    );
    assert_eq!(code, 2, "{out}");
    // A shallow clone of a history that hid a payload.
    let full = d.path().join("full");
    std::fs::create_dir(&full).unwrap();
    repo_with_hidden_payload(&full);
    let shallow = d.path().join("shallow");
    git(
        d.path(),
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            &format!("file://{}", full.display()),
            shallow.to_str().unwrap(),
        ],
    );
    let (code, out) = def0(&["scan-history", shallow.to_str().unwrap()], None);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("shallow"), "{out}");
}
