//! End-to-end tests of the `def0` binary: exit codes are the contract.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/engine")
        .join(rel)
}

fn def0(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_def0"))
        .args(args)
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn help_and_version_exit_0() {
    assert_eq!(code(&def0(&["--help"])), 0);
    assert_eq!(code(&def0(&["--version"])), 0);
}

#[test]
fn usage_errors_exit_3_never_2() {
    for args in [
        &[][..],
        &["frobnicate"][..],
        &["scan"][..],
        &["scan", ".", "--bogus"][..],
        &["scan", ".", "--format", "xml"][..],
        &["scan", ".", "--verdict-out", "/tmp/x.json"][..],
        &["scan", ".", "--pr-number", "1"][..],
    ] {
        assert_eq!(code(&def0(args)), 3, "{args:?}");
    }
}

#[test]
fn benign_tree_exits_0_in_every_format() {
    let tree = fixture("tree/benign");
    for fmt in ["text", "json", "sarif"] {
        let o = def0(&["scan", s(&tree), "--format", fmt]);
        assert_eq!(code(&o), 0, "{fmt}: {}", String::from_utf8_lossy(&o.stdout));
    }
    let o = def0(&[
        "scan",
        s(&tree),
        "--policy",
        s(&fixture("policy/valid.toml")),
    ]);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("def0: CLEAN (3 files scanned"));
}

#[test]
fn hostile_policies_exit_3() {
    let tree = fixture("tree/benign");
    for name in [
        "hostile_unknown_key.toml",
        "hostile_duplicate_key.toml",
        "hostile_allow_traversal.toml",
        "hostile_cap_overrun.toml",
        "hostile_no_reason.toml",
        "hostile_not_utf8.toml",
    ] {
        let o = def0(&[
            "scan",
            s(&tree),
            "--policy",
            s(&fixture(&format!("policy/{name}"))),
            "--format",
            "json",
        ]);
        assert_eq!(code(&o), 3, "{name}");
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["verdict"], "ERROR", "{name}");
        assert_eq!(v["errors"][0]["kind"], "policy", "{name}");
    }
    let missing = def0(&["scan", s(&tree), "--policy", "/nonexistent/def0.toml"]);
    assert_eq!(code(&missing), 3);
}

#[test]
fn filesystem_traps_exit_3() {
    let missing = def0(&["scan", "/nonexistent/def0-root"]);
    assert_eq!(code(&missing), 3);

    let t = tempfile::tempdir().unwrap();
    fs::write(t.path().join("a.txt"), "a").unwrap();
    std::os::unix::fs::symlink("/etc", t.path().join("etc-link")).unwrap();
    let o = def0(&["scan", s(t.path()), "--format", "json"]);
    assert_eq!(code(&o), 3);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["errors"][0]["kind"], "symlink_escape");
    assert_eq!(v["errors"][0]["path"], "etc-link");
}

#[test]
fn verdict_file_clean_and_error() {
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("verdict.json");
    let o = def0(&[
        "scan",
        s(&fixture("tree/benign")),
        "--verdict-out",
        s(&out),
        "--pr-number",
        "42",
        "--head-sha",
        SHA,
    ]);
    assert_eq!(code(&o), 0);
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"schema":1,"pr_number":42,"head_sha":SHA,"verdict":"CLEAN","rule_ids":[]})
    );

    let o = def0(&[
        "scan",
        s(&fixture("tree/benign")),
        "--policy",
        s(&fixture("policy/hostile_unknown_key.toml")),
        "--verdict-out",
        s(&out),
        "--pr-number",
        "42",
        "--head-sha",
        SHA,
    ]);
    assert_eq!(code(&o), 3);
    let v: serde_json::Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(v["verdict"], "ERROR");
    assert_eq!(v["rule_ids"], serde_json::json!(["D0-ERR-000"]));
}

#[test]
fn invalid_verdict_inputs_exit_3_without_writing() {
    let t = tempfile::tempdir().unwrap();
    let out = t.path().join("verdict.json");
    for (pr, sha) in [("0", SHA), ("1", "ABC"), ("1", &SHA.to_uppercase())] {
        let o = def0(&[
            "scan",
            s(&fixture("tree/benign")),
            "--verdict-out",
            s(&out),
            "--pr-number",
            pr,
            "--head-sha",
            sha,
        ]);
        assert_eq!(code(&o), 3, "{pr} {sha}");
        assert!(!out.exists());
    }
    let o = def0(&[
        "scan",
        s(&fixture("tree/benign")),
        "--verdict-out",
        s(&out),
        "--pr-number",
        "-1",
        "--head-sha",
        SHA,
    ]);
    assert_eq!(code(&o), 3);
}

#[test]
fn journal_records_failures_and_detects_tampering() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("journal.jsonl");
    let tree = fixture("tree/benign");

    // CLEAN scans are not journaled.
    assert_eq!(code(&def0(&["scan", s(&tree), "--journal", s(&j)])), 0);
    assert!(!j.exists());

    let bad = fixture("policy/hostile_duplicate_key.toml");
    for _ in 0..2 {
        assert_eq!(
            code(&def0(&[
                "scan",
                s(&tree),
                "--policy",
                s(&bad),
                "--journal",
                s(&j)
            ])),
            3
        );
    }
    let o = def0(&["journal", "verify", s(&j)]);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("2 entries"));

    let text = fs::read_to_string(&j).unwrap();
    fs::write(&j, text.replacen("\"ERROR\"", "\"FLAG\"", 1)).unwrap();
    assert_eq!(code(&def0(&["journal", "verify", s(&j)])), 3);
    assert_eq!(
        code(&def0(&["journal", "verify", "/nonexistent/journal"])),
        3
    );
}

#[test]
fn unwritable_journal_turns_the_verdict_into_error() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("no-such-dir/journal.jsonl");
    let bad = fixture("policy/hostile_unknown_key.toml");
    let o = def0(&[
        "scan",
        s(&fixture("tree/benign")),
        "--policy",
        s(&bad),
        "--journal",
        s(&j),
        "--format",
        "json",
    ]);
    assert_eq!(code(&o), 3);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let kinds: Vec<&str> = v["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vec!["policy", "journal"]);
}

/// Runs def0 with a deadline: a hang is a test failure, not a stuck suite.
fn def0_deadline(args: &[&str], secs: u64) -> Option<i32> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_def0"))
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

// RT-10: policy and journal loaders hung on a FIFO.
#[test]
fn rt10_fifo_policy_and_journal_exit_3_without_hanging() {
    let t = tempfile::tempdir().unwrap();
    let fifo = t.path().join("p.fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let tree = fixture("tree/benign");
    assert_eq!(
        def0_deadline(&["scan", s(&tree), "--policy", s(&fifo)], 5),
        Some(3)
    );
    assert_eq!(def0_deadline(&["journal", "verify", s(&fifo)], 5), Some(3));
}

#[test]
fn a_torn_journal_fails_closed_until_repaired() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("journal.jsonl");
    let tree = fixture("tree/benign");
    let bad = fixture("policy/hostile_unknown_key.toml");
    let journaled = || {
        code(&def0(&[
            "scan",
            s(&tree),
            "--policy",
            s(&bad),
            "--journal",
            s(&j),
        ]))
    };
    assert_eq!(journaled(), 3);
    assert_eq!(journaled(), 3);
    // An append killed before its newline.
    let intact = fs::read_to_string(&j).unwrap();
    fs::write(&j, format!("{intact}{{\"v\":1,\"ts\":9,\"tar")).unwrap();
    assert_eq!(code(&def0(&["journal", "verify", s(&j)])), 3);

    let o = def0(&["journal", "repair", s(&j)]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("2 complete entries kept") && out.contains("18 bytes"),
        "{out}"
    );
    let o = def0(&["journal", "verify", s(&j)]);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("3 entries"));
    assert!(fs::read_to_string(&j).unwrap().starts_with(&intact));
    // Appends resume; a second repair finds nothing to do.
    assert_eq!(journaled(), 3);
    assert_eq!(code(&def0(&["journal", "verify", s(&j)])), 0);
    let o = def0(&["journal", "repair", s(&j)]);
    assert_eq!(code(&o), 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("nothing to repair (4 entries)"));
}

/// An append cut short is rolled back: a file size limit (RLIMIT_FSIZE,
/// SIGXFSZ ignored) makes the write stop part way with EFBIG.
#[cfg(unix)]
#[test]
fn a_failed_append_leaves_the_journal_as_it_was() {
    const LIMIT_KIB: u64 = 2;
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("journal.jsonl");
    let tree = fixture("tree/benign");
    let bad = fixture("policy/hostile_unknown_key.toml");
    let args = ["scan", s(&tree), "--policy", s(&bad), "--journal", s(&j)];
    // Fill the journal until one more entry would cross the limit.
    let mut size = 0;
    loop {
        assert_eq!(code(&def0(&args)), 3);
        let next = fs::metadata(&j).unwrap().len();
        let entry = next - size;
        size = next;
        if size + entry > LIMIT_KIB * 1024 {
            break;
        }
    }
    assert!(
        size < LIMIT_KIB * 1024,
        "the setup must leave room for a partial write"
    );
    let before = fs::read(&j).unwrap();
    // bash outside POSIX mode counts `ulimit -f` in KiB.
    let o = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "trap '' XFSZ; ulimit -f {LIMIT_KIB}; exec \"$0\" \"$@\""
        ))
        .arg(env!("CARGO_BIN_EXE_def0"))
        .args(args)
        .output()
        .unwrap();
    assert_eq!(code(&o), 3);
    assert_eq!(
        fs::read(&j).unwrap(),
        before,
        "the partial line was not rolled back"
    );
    assert_eq!(code(&def0(&["journal", "verify", s(&j)])), 0);
}

#[test]
fn journal_repair_refuses_tampering_and_missing_files() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("journal.jsonl");
    let bad = fixture("policy/hostile_unknown_key.toml");
    for _ in 0..2 {
        def0(&[
            "scan",
            s(&fixture("tree/benign")),
            "--policy",
            s(&bad),
            "--journal",
            s(&j),
        ]);
    }
    let text = fs::read_to_string(&j).unwrap();
    let edited = format!("{}{{\"v\":1", text.replacen("\"ERROR\"", "\"FLAG\"", 1));
    fs::write(&j, &edited).unwrap();
    assert_eq!(code(&def0(&["journal", "repair", s(&j)])), 3);
    assert_eq!(
        fs::read_to_string(&j).unwrap(),
        edited,
        "a refused repair writes nothing"
    );
    let missing = t.path().join("missing.jsonl");
    assert_eq!(code(&def0(&["journal", "repair", s(&missing)])), 3);
    assert!(!missing.exists());
}

// RT-11: an ERROR caused by the verdict file was never journaled.
#[test]
fn rt11_verdict_file_errors_are_journaled() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("j.jsonl");
    let o = def0(&[
        "scan",
        s(&fixture("tree/benign")),
        "--verdict-out",
        s(&t.path().join("no-dir/v.json")),
        "--pr-number",
        "1",
        "--head-sha",
        SHA,
        "--journal",
        s(&j),
    ]);
    assert_eq!(code(&o), 3);
    let text = fs::read_to_string(&j).unwrap();
    assert!(text.contains("\"verdict\":\"ERROR\""));
}

#[test]
fn journal_anchor_detects_truncation() {
    let t = tempfile::tempdir().unwrap();
    let j = t.path().join("j.jsonl");
    let bad = fixture("policy/hostile_unknown_key.toml");
    for _ in 0..3 {
        def0(&[
            "scan",
            s(&fixture("tree/benign")),
            "--policy",
            s(&bad),
            "--journal",
            s(&j),
        ]);
    }
    let out = String::from_utf8(def0(&["journal", "verify", s(&j)]).stdout).unwrap();
    let head = out
        .trim()
        .rsplit(' ')
        .next()
        .unwrap()
        .trim_end_matches(')')
        .to_owned();
    assert_eq!(head.len(), 64, "{out}");
    assert_eq!(
        code(&def0(&["journal", "verify", s(&j), "--anchor", &head])),
        0
    );
    let text = fs::read_to_string(&j).unwrap();
    let first_two: String = text.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(&j, first_two).unwrap();
    assert_eq!(code(&def0(&["journal", "verify", s(&j)])), 0);
    assert_eq!(
        code(&def0(&["journal", "verify", s(&j), "--anchor", &head])),
        3
    );
}
