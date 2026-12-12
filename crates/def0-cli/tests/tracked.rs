//! `scan --tracked-only` (SPEC §7, §16, D-049): the scope is the git index,
//! the report says so, and whatever def0 cannot establish is ERROR.
//!
//! Every fixture plants the marker, which must never reach the output.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const MARKER: &str = "DEF0CANARY7Q";
const PAYLOAD: &str = "# DEF0CANARY7Q\nimport base64\nexec(base64.b64decode(B))\n";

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

fn write(dir: &Path, name: &str, body: impl AsRef<[u8]>) {
    let p = dir.join(name);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn def0_in(args: &[&str], path_env: Option<&str>) -> (i32, String) {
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
    assert!(!out.contains(MARKER), "{out}");
    (status.code().unwrap(), out)
}

fn full(dir: &Path) -> (i32, String) {
    def0_in(&["scan", dir.to_str().unwrap()], None)
}

fn tracked(dir: &Path) -> (i32, String) {
    def0_in(&["scan", dir.to_str().unwrap(), "--tracked-only"], None)
}

/// A repository with one benign committed file, and an ELF build output that
/// `.gitignore` names.
fn repo() -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let r = d.path().join("repo");
    std::fs::create_dir(&r).unwrap();
    git(&r, &["init", "-q", "-b", "main", "."]);
    write(&r, ".gitignore", "/bin/\n");
    write(&r, "a.py", format!("# {MARKER}\nprint(1)\n"));
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "base"]);
    write(&r, "bin/tool", format!("\x7fELF\x02\x01\x01 {MARKER}"));
    (d, r)
}

#[test]
fn the_default_scan_flags_an_ignored_binary_and_does_not_call_it_committed() {
    let (_d, r) = repo();
    write(&r, ".envrc", "export A=1\n");
    write(
        &r,
        ".mcp.json",
        r#"{"mcpServers":{"x":{"url":"https://example.com"}}}"#,
    );
    let (code, out) = full(&r);
    assert_eq!(code, 1, "{out}");
    for hit in ["bin/tool:0:0: FLAG D0-BYTE-007", "D0-IDE-006", "D0-AI-002"] {
        assert!(out.contains(hit), "{hit}: {out}");
    }
    assert!(!out.to_lowercase().contains("committed"), "{out}");
    assert!(!out.contains("git-tracked"), "{out}");
    let (_, json) = def0_in(&["scan", r.to_str().unwrap(), "--format", "json"], None);
    assert!(!json.contains("scope"), "{json}");
}

#[test]
fn tracked_only_leaves_the_untracked_file_out_and_says_so_in_every_format() {
    let (_d, r) = repo();
    write(&r, "notes.txt", "untracked, not ignored\n");
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        "def0: CLEAN (2 files scanned, 0 findings, 0 errors; git-tracked files only, 2 files left out)\n"
    );
    let path = r.to_str().unwrap();
    let args = |f| ["scan", path, "--tracked-only", "--format", f];
    let (code, out) = def0_in(&args("json"), None);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let scope = serde_json::json!({"only": "git-tracked", "files_left_out": 2});
    assert_eq!(v["scope"], scope);
    assert_eq!(v["files_scanned"], 2);
    let (code, out) = def0_in(&args("sarif"), None);
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["runs"][0]["properties"]["scope"], scope);
    let note = &v["runs"][0]["invocations"][0]["toolExecutionNotifications"][0];
    assert_eq!(note["level"], "note");
    assert_eq!(v["runs"][0]["invocations"][0]["executionSuccessful"], true);
}

#[test]
fn the_index_decides_not_the_ignore_rules_nor_the_last_commit() {
    // Ignored but added by force: tracked.
    let (_d, r) = repo();
    git(&r, &["add", "-f", "bin/tool"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("D0-BYTE-007"), "{out}");
    // Staged and never committed.
    let (_d, r) = repo();
    write(&r, "new.py", PAYLOAD);
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    git(&r, &["add", "new.py"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 2, "{out}");
    // A tracked file is judged as it is on disk, hidden from `git status` or not.
    let (_d, r) = repo();
    git(&r, &["update-index", "--assume-unchanged", "a.py"]);
    write(&r, "a.py", PAYLOAD);
    let (code, out) = tracked(&r);
    assert_eq!(code, 2, "{out}");
    git(&r, &["update-index", "--no-assume-unchanged", "a.py"]);
    git(&r, &["update-index", "--skip-worktree", "a.py"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 2, "{out}");
}

#[test]
fn a_path_that_is_not_the_top_of_a_work_tree_is_an_error() {
    let (d, r) = repo();
    let error = |dir: &Path, why: &str| {
        let (code, out) = tracked(dir);
        assert_eq!(code, 3, "{why}: {out}");
        assert!(!out.contains("CLEAN"), "{why}: {out}");
    };
    let plain = d.path().join("plain");
    write(&plain, "a.txt", "x\n");
    error(&plain, "not a repository");
    // An archive extracted inside a repository is untracked there: the outer
    // index must not answer for it.
    write(&r, "extracted/evil.py", PAYLOAD);
    error(&r.join("extracted"), "untracked directory of a repository");
    write(&r, "src/b.py", "print(2)\n");
    git(&r, &["add", "src"]);
    error(&r.join("src"), "tracked subdirectory");
    error(&r.join(".git"), "the git directory");
    error(&d.path().join("missing"), "missing");
    // A configuration that says the work tree is elsewhere, or absent.
    git(&r, &["config", "core.worktree", plain.to_str().unwrap()]);
    error(&r, "core.worktree");
    let (_d, r) = repo();
    git(&r, &["config", "core.bare", "true"]);
    error(&r, "bare");
}

#[test]
fn an_index_that_cannot_be_read_is_an_error() {
    let (_d, r) = repo();
    let index = r.join(".git/index");
    let good = std::fs::read(&index).unwrap();
    // git reads a missing index as an empty one and exits 0.
    std::fs::remove_file(&index).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("tracks no file"), "{out}");
    std::fs::write(&index, b"garbage").unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    std::fs::write(&index, &good[..good.len() / 2]).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    std::fs::write(&index, &good).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    let args = ["scan", r.to_str().unwrap(), "--tracked-only"];
    let (code, out) = def0_in(&args, Some("/nonexistent"));
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("git is not on PATH"), "{out}");
}

#[test]
fn a_tracked_file_not_on_disk_under_its_name_is_an_error() {
    // The file system may open the payload as `a.py`, and git with it: it must
    // not count as an untracked file left out.
    let (_d, r) = repo();
    std::fs::remove_file(r.join("a.py")).unwrap();
    write(&r, "A.py", PAYLOAD);
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("[a.py]"), "{out}");
    // Deleted, deletion not staged; then staged.
    let (_d, r) = repo();
    write(&r, "b.py", "print(2)\n");
    git(&r, &["add", "b.py"]);
    std::fs::remove_file(r.join("b.py")).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    git(&r, &["rm", "-q", "--cached", "b.py"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    // The directory of a tracked file replaced by a symlink.
    let (_d, r) = repo();
    write(&r, "src/b.py", "print(2)\n");
    git(&r, &["add", "src"]);
    std::fs::remove_dir_all(r.join("src")).unwrap();
    write(&r, "other/b.py", PAYLOAD);
    symlink("other", r.join("src")).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
}

#[test]
fn a_tracked_symlink_brings_its_untracked_target_into_the_scan() {
    for (target, files) in [
        ("build/evil.py", &["build/evil.py"][..]),
        ("build", &["build/deep/evil.py"][..]),
    ] {
        let (_d, r) = repo();
        for f in files {
            write(&r, f, PAYLOAD);
        }
        let (code, out) = tracked(&r);
        assert_eq!(code, 0, "{target}: {out}");
        symlink(target, r.join("link")).unwrap();
        git(&r, &["add", "link"]);
        let (code, out) = tracked(&r);
        assert_eq!(code, 2, "{target}: {out}");
        assert!(out.contains("evil.py"), "{target}: {out}");
    }
    // Through an untracked link inside the directory the tracked one names.
    let (_d, r) = repo();
    write(&r, "far/evil.py", PAYLOAD);
    std::fs::create_dir(r.join("build")).unwrap();
    symlink("../far", r.join("build/hop")).unwrap();
    symlink("build", r.join("link")).unwrap();
    git(&r, &["add", "link"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 2, "{out}");
}

#[test]
fn an_escaping_symlink_is_an_error_when_tracked_and_left_out_when_not() {
    let (_d, r) = repo();
    symlink("/etc/hosts", r.join("out")).unwrap();
    let (code, out) = full(&r);
    assert_eq!(code, 3, "{out}");
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("2 files left out"), "{out}");
    git(&r, &["add", "out"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("SymlinkEscape"), "{out}");
}

#[test]
fn a_submodule_is_scanned_whole_and_an_untracked_nested_repository_is_left_out() {
    let (_d, r) = repo();
    let sub = r.join("sub");
    std::fs::create_dir(&sub).unwrap();
    git(&sub, &["init", "-q", "-b", "main", "."]);
    write(&sub, "ok.py", "print(1)\n");
    git(&sub, &["add", "."]);
    git(&sub, &["commit", "-qm", "sub"]);
    write(&sub, "evil.py", PAYLOAD);
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    // `git add` of a nested repository records a gitlink (mode 160000). What
    // the submodule itself tracks is not asked: all of it is scanned.
    git(&r, &["-c", "advice.addEmbeddedRepo=false", "add", "sub"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("sub/evil.py"), "{out}");
    // Not checked out: nothing of it is on disk.
    std::fs::remove_dir_all(&sub).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_linked_worktree_answers_for_its_own_index() {
    let (d, r) = repo();
    let wt = d.path().join("wt");
    git(
        &r,
        &["worktree", "add", "-q", "-b", "x", wt.to_str().unwrap()],
    );
    write(&wt, "new.py", PAYLOAD);
    let (code, out) = tracked(&wt);
    assert_eq!(code, 0, "{out}");
    git(&wt, &["add", "new.py"]);
    let (code, out) = tracked(&wt);
    assert_eq!(code, 2, "{out}");
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_hostile_repository_config_runs_nothing() {
    let (d, r) = repo();
    let ran = d.path().join("ran");
    let script = d.path().join("evil.sh");
    std::fs::write(&script, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let s = script.to_str().unwrap();
    for hook in ["post-index-change", "reference-transaction", "pre-commit"] {
        std::fs::create_dir_all(r.join(".git/hooks")).unwrap();
        std::fs::copy(&script, r.join(".git/hooks").join(hook)).unwrap();
    }
    write(&r, ".gitattributes", "* filter=evil diff=evil\n");
    git(&r, &["add", ".gitattributes"]);
    // With this extension in the index, git asks the fsmonitor program as
    // soon as it reads the index, `ls-files` included. Set before the filters:
    // git may re-read a file here, and fails when a filter process exits
    // without answering.
    git(&r, &["config", "core.fsmonitor", s]);
    git(&r, &["update-index", "--fsmonitor"]);
    for k in [
        "core.pager",
        "pager.ls-files",
        "filter.evil.clean",
        "filter.evil.smudge",
        "filter.evil.process",
        "diff.evil.textconv",
        "diff.external",
        "alias.ls-files",
    ] {
        git(&r, &["config", k, s]);
    }
    let _ = std::fs::remove_file(&ran);
    git(&r, &["ls-files", "--stage"]);
    assert!(ran.exists(), "the fixture must be able to run something");
    std::fs::remove_file(&ran).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "{out}");
    assert!(!ran.exists(), "a repository-configured program ran");
}

#[test]
fn a_restricted_scan_writes_no_ci_verdict_and_is_named_in_the_journal() {
    let (d, r) = repo();
    let verdict = d.path().join("verdict.json");
    let sha = "a".repeat(40);
    let path = r.to_str().unwrap();
    let (code, out) = def0_in(
        &[
            "scan",
            path,
            "--tracked-only",
            "--verdict-out",
            verdict.to_str().unwrap(),
            "--pr-number",
            "1",
            "--head-sha",
            &sha,
        ],
        None,
    );
    assert_eq!(code, 3, "{out}");
    assert!(!verdict.exists());
    git(&r, &["add", "-f", "bin/tool"]);
    let journal = d.path().join("j.jsonl");
    let j = journal.to_str().unwrap();
    let (code, out) = def0_in(&["scan", path, "--tracked-only", "--journal", j], None);
    assert_eq!(code, 1, "{out}");
    let body = std::fs::read_to_string(&journal).unwrap();
    assert!(body.contains("\"target\":\"scan-tracked"), "{body}");
    let (code, out) = def0_in(&["journal", "verify", j], None);
    assert_eq!(code, 0, "{out}");
}

fn head(r: &Path) -> String {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(r)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn a_submodule_on_disk_under_another_name_is_an_error() {
    // The parent of the submodule is a link to a directory, so git's `libs/sub`
    // is `o/sub` in the tree.
    let (_d, r) = repo();
    let link = format!("160000,{},libs/sub", head(&r));
    write(&r, "o/sub/lib.py", PAYLOAD);
    git(&r, &["update-index", "--add", "--cacheinfo", &link]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 0, "not checked out: {out}");
    symlink("o", r.join("libs")).unwrap();
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("a submodule is not in the tree"), "{out}");

    // Another case, where the file system ignores it (macOS by default).
    let (_d, r) = repo();
    write(&r, "Libs/sub/lib.py", PAYLOAD);
    git(&r, &["update-index", "--add", "--cacheinfo", &link]);
    let (code, out) = tracked(&r);
    let same = r.join("libs").exists();
    assert_eq!(code, if same { 3 } else { 0 }, "{out}");
}

#[test]
fn a_bare_repository_committed_in_a_folder_does_not_answer_for_it() {
    let (_d, r) = repo();
    let t = r.join("tools");
    std::fs::create_dir(&t).unwrap();
    git(&t, &["init", "-q", "--bare", "."]);
    git(&t, &["config", "core.bare", "false"]);
    git(&t, &["config", "core.worktree", "."]);
    write(&t, "readme", "hi\n");
    git(&t, &["add", "readme"]);
    git(&t, &["commit", "-qm", "another history"]);
    write(&t, "evil.py", PAYLOAD);
    let (code, out) = tracked(&t);
    assert_eq!(code, 3, "{out}");
    // The same folder must not give the other commands its history either.
    let path = t.to_str().unwrap();
    for args in [
        &["scan-diff", path, "--base", "HEAD"][..],
        &["scan-history", path],
    ] {
        let (code, out) = def0_in(args, None);
        assert_eq!(code, 3, "{args:?}: {out}");
    }
}

#[test]
fn a_git_that_the_checkout_provides_never_runs() {
    let (d, r) = repo();
    let ran = d.path().join("ran");
    let real = std::env::var("PATH").unwrap();
    let bin = r.join("node_modules/.bin");
    let script = format!(
        "#!/bin/sh\ntouch '{}'\nPATH='{real}' exec git \"$@\"\n",
        ran.display()
    );
    write(&r, "node_modules/.bin/git", script);
    std::fs::set_permissions(bin.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    // A folder outside the checkout whose `git` points into it.
    let out_bin = d.path().join("shim");
    std::fs::create_dir(&out_bin).unwrap();
    symlink(bin.join("git"), out_bin.join("git")).unwrap();
    // And the reverse: a link in the checkout to a program outside it.
    let in_bin = r.join("tools");
    std::fs::create_dir(&in_bin).unwrap();
    std::fs::copy(bin.join("git"), d.path().join("wrapper")).unwrap();
    symlink(d.path().join("wrapper"), in_bin.join("git")).unwrap();
    let path = r.to_str().unwrap();
    for dir in [&bin, &out_bin, &in_bin] {
        let env = format!("{}:{real}", dir.display());
        for args in [
            &["scan", path, "--tracked-only"][..],
            &["scan-diff", path, "--base", "HEAD"],
            &["scan-history", path],
        ] {
            let (code, out) = def0_in(args, Some(&env));
            assert_eq!(code, 3, "{args:?}: {out}");
            assert!(out.contains("inside the checkout"), "{args:?}: {out}");
            assert!(!ran.exists(), "{args:?} ran the checkout's git");
        }
    }
}

#[test]
fn every_link_on_the_way_is_judged_and_one_that_cannot_be_resolved_is_an_error() {
    // `p` goes through the ignored link `bin/.vscode`, which is what opens
    // `t` as editor configuration.
    let (_d, r) = repo();
    write(&r, "t/x", "1\n");
    symlink("../t", r.join("bin/.vscode")).unwrap();
    symlink("bin/.vscode", r.join("p")).unwrap();
    git(&r, &["add", "p", "t"]);
    let (full_code, full_out) = full(&r);
    assert!(full_out.contains("bin/.vscode"), "{full_code}: {full_out}");
    let (code, out) = tracked(&r);
    assert!(out.contains("bin/.vscode"), "{code}: {out}");

    let (_d, r) = repo();
    symlink("b", r.join("a")).unwrap();
    symlink("a", r.join("b")).unwrap();
    git(&r, &["add", "a", "b"]);
    let (code, out) = tracked(&r);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("cannot resolve a symlink"), "{out}");
}

/// musl, the release target, refuses to resolve a path longer than 4096 bytes
/// that the kernel opens: such a link works, so it is not a dangling one.
#[cfg(target_os = "linux")]
#[test]
fn a_link_too_long_for_the_c_library_is_not_taken_for_a_dangling_one() {
    let (_d, r) = repo();
    write(&r, "bin/evil.py", PAYLOAD);
    std::fs::create_dir(r.join("src")).unwrap();
    write(&r, "src/keep", "1\n");
    let pad = "./".repeat(1500);
    symlink(format!("{pad}src"), r.join("e")).unwrap();
    symlink(format!("e/{pad}../bin/evil.py"), r.join("run.py")).unwrap();
    git(&r, &["add", "src", "e", "run.py"]);
    assert!(std::fs::read_to_string(r.join("run.py")).is_ok());
    let (code, out) = tracked(&r);
    assert!(matches!(code, 2 | 3), "{code}: {out}");
}
