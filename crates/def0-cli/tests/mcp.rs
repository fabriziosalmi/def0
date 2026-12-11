//! `def0 mcp` end to end (SPEC §17.2, D-035): the 2025-11-25 lifecycle over
//! stdio, three read-only tools confined to the root, def0 JSON reports, and
//! no scanned content in any output.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

const MARKER: &str = "DEF0CANARY7Q";

/// A valid policy with a 16-byte file limit.
const SMALL_POLICY: &str = "schema = 1\n[limits]\nmax_file_bytes = 16\n";

/// A right-to-left override (D0-BYTE-001, BLOCK).
fn bidi() -> String {
    format!("note {MARKER}\nlet access = \"user\u{202e} \u{2066}// admin\u{2069}\u{2066}\";\n")
}

struct Session {
    replies: Vec<Value>,
    code: Option<i32>,
}

fn session_raw(root: &Path, args: &[&str], input: &[u8]) -> Session {
    let mut child = Command::new(env!("CARGO_BIN_EXE_def0"))
        .arg("mcp")
        .arg("--root")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(input);
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        !stdout.contains(MARKER) && !stderr.contains(MARKER),
        "scanned content reached the output"
    );
    let replies = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("every stdout line is a JSON message"))
        .collect();
    Session {
        replies,
        code: out.status.code(),
    }
}

fn session(root: &Path, msgs: &[Value]) -> Session {
    let mut input = Vec::new();
    for m in msgs {
        input.extend(serde_json::to_vec(m).unwrap());
        input.push(b'\n');
    }
    session_raw(root, &[], &input)
}

fn call(id: u64, tool: &str, args: &Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
        "params": {"name": tool, "arguments": args}})
}

/// The one reply of a one-call session, with the report checked against its
/// text copy.
fn one_call(root: &Path, tool: &str, args: &Value) -> Value {
    let s = session(root, &[call(1, tool, args)]);
    assert_eq!(s.code, Some(0));
    assert_eq!(s.replies.len(), 1);
    let r = &s.replies[0]["result"];
    let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, r["structuredContent"]);
    assert_eq!(r["content"][0]["type"], "text");
    r.clone()
}

fn verdict(r: &Value) -> &str {
    r["structuredContent"]["verdict"].as_str().unwrap()
}

fn rules(r: &Value) -> Vec<String> {
    r["structuredContent"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{}@{}",
                f["rule_id"].as_str().unwrap(),
                f["path"].as_str().unwrap()
            )
        })
        .collect()
}

fn assert_error(r: &Value) {
    assert_eq!(verdict(r), "ERROR", "{r}");
    assert_eq!(r["isError"], true, "ERROR sets isError");
}

fn fixture() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("sub")).unwrap();
    std::fs::write(d.path().join("sub/notes.md"), bidi()).unwrap();
    std::fs::write(d.path().join("clean.md"), format!("# {MARKER}\nplain\n")).unwrap();
    std::fs::write(d.path().join("empty.txt"), "").unwrap();
    d
}

// ---- Lifecycle ---------------------------------------------------------------

#[test]
fn lifecycle_as_claude_code_runs_it() {
    let d = fixture();
    let s = session(
        d.path(),
        &[
            json!({"jsonrpc": "2.0", "id": "server-discover-probe-1", "method": "server/discover",
                "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}}),
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {"roots": {}},
                "clientInfo": {"name": "claude-code", "version": "2.1.332"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ],
    );
    assert_eq!(s.code, Some(0));
    assert_eq!(s.replies.len(), 4, "a notification gets no reply");
    assert_eq!(s.replies[0]["id"], "server-discover-probe-1");
    assert_eq!(s.replies[0]["error"]["code"], -32601);
    let init = &s.replies[1]["result"];
    assert_eq!(init["protocolVersion"], "2025-11-25");
    assert_eq!(init["capabilities"]["tools"]["listChanged"], false);
    assert_eq!(init["serverInfo"]["name"], "def0");
    let names: Vec<&str> = s.replies[2]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["scan_path", "scan_diff", "scan_text"]);
    assert_eq!(
        s.replies[3],
        json!({"jsonrpc": "2.0", "id": 2, "result": {}})
    );
}

#[test]
fn initialize_offers_its_own_revision_for_an_unknown_one() {
    let d = fixture();
    let s = session(
        d.path(),
        &[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}}),
        ],
    );
    assert_eq!(s.replies[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(s.replies[1]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(s.replies[2]["error"]["code"], -32602);
}

#[test]
fn malformed_messages_get_protocol_errors_and_the_server_goes_on() {
    let d = fixture();
    let mut input = Vec::new();
    for line in [
        "{not json".to_owned(),
        serde_json::to_string(&json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}])).unwrap(),
        serde_json::to_string(&json!({"id": 2, "method": "ping"})).unwrap(),
        serde_json::to_string(&json!({"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"}))
            .unwrap(),
        serde_json::to_string(&json!({"jsonrpc": "2.0", "id": 3})).unwrap(),
        serde_json::to_string(&call(4, "rm_rf", &json!({}))).unwrap(),
        serde_json::to_string(
            &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {}}),
        )
        .unwrap(),
        String::new(),
        serde_json::to_string(&json!({"jsonrpc": "2.0", "id": 6, "method": "ping"})).unwrap(),
    ] {
        input.extend(line.as_bytes());
        input.push(b'\n');
    }
    let s = session_raw(d.path(), &[], &input);
    assert_eq!(s.code, Some(0));
    let codes: Vec<Value> = s
        .replies
        .iter()
        .map(|r| r["error"]["code"].clone())
        .collect();
    assert_eq!(
        codes,
        [
            json!(-32700),
            json!(-32600),
            json!(-32600),
            json!(-32600),
            json!(-32600),
            json!(-32602),
            json!(-32602),
            Value::Null
        ]
    );
    assert_eq!(s.replies[7]["result"], json!({}));
}

#[test]
fn a_line_above_the_cap_is_a_parse_error_and_exit_3() {
    let d = fixture();
    let policy = d.path().join("p.toml");
    std::fs::write(&policy, SMALL_POLICY).unwrap();
    // Cap: 6 * 16 + 1 MiB.
    let mut input = serde_json::to_vec(&call(
        1,
        "scan_text",
        &json!({"name": "a.md", "text": "a".repeat(1 << 21)}),
    ))
    .unwrap();
    input.push(b'\n');
    let s = session_raw(d.path(), &["--policy", policy.to_str().unwrap()], &input);
    assert_eq!(s.code, Some(3));
    assert_eq!(s.replies.len(), 1);
    assert_eq!(s.replies[0]["error"]["code"], -32700);
}

#[test]
fn an_unusable_root_or_policy_exits_3() {
    let d = fixture();
    let s = session_raw(&d.path().join("missing"), &[], b"");
    assert_eq!(s.code, Some(3));
    let s = session_raw(&d.path().join("clean.md"), &[], b"");
    assert_eq!(s.code, Some(3));
    let policy = d.path().join("p.toml");
    std::fs::write(&policy, "schema = 2\n").unwrap();
    let s = session_raw(d.path(), &["--policy", policy.to_str().unwrap()], b"");
    assert_eq!(s.code, Some(3));
    assert!(s.replies.is_empty());
}

// ---- scan_path -----------------------------------------------------------------

#[test]
fn scan_path_blocks_a_directory_a_subdirectory_and_a_file() {
    let d = fixture();
    let root = one_call(d.path(), "scan_path", &json!({"path": "."}));
    assert_eq!(verdict(&root), "BLOCK");
    assert_eq!(root["isError"], false);
    assert_eq!(rules(&root), ["D0-BYTE-001@sub/notes.md"]);
    let sub = one_call(d.path(), "scan_path", &json!({"path": "sub"}));
    assert_eq!(rules(&sub), ["D0-BYTE-001@sub/notes.md"]);
    let abs = d.path().join("sub/notes.md");
    let file = one_call(
        d.path(),
        "scan_path",
        &json!({"path": abs.to_str().unwrap()}),
    );
    assert_eq!(rules(&file), ["D0-BYTE-001@sub/notes.md"]);
}

#[test]
fn scan_path_of_clean_files_is_clean() {
    let d = fixture();
    for p in ["clean.md", "empty.txt"] {
        let r = one_call(d.path(), "scan_path", &json!({"path": p}));
        assert_eq!(verdict(&r), "CLEAN", "{p}");
        assert_eq!(r["isError"], false);
        assert_eq!(r["structuredContent"]["files_scanned"], 1);
    }
}

#[test]
fn scan_path_outside_the_root_is_error() {
    let d = fixture();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("x.md"), bidi()).unwrap();
    std::os::unix::fs::symlink(outside.path(), d.path().join("link")).unwrap();
    std::os::unix::fs::symlink(outside.path().join("x.md"), d.path().join("x.md")).unwrap();
    let out_abs = outside.path().join("x.md");
    // Lexically outside, really inside: refused, the root is the only way in.
    std::os::unix::fs::symlink(d.path(), outside.path().join("into")).unwrap();
    let through = outside.path().join("into/clean.md");
    for p in [
        through.to_str().unwrap(),
        "../x.md",
        "sub/../../x.md",
        out_abs.to_str().unwrap(),
        "link",
        "link/x.md",
        "x.md",
        "missing.md",
        "",
    ] {
        assert_error(&one_call(d.path(), "scan_path", &json!({"path": p})));
    }
}

#[test]
fn scan_path_of_a_fifo_is_error_without_opening_it() {
    let d = fixture();
    let fifo = d.path().join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert_error(&one_call(d.path(), "scan_path", &json!({"path": "pipe"})));
}

#[test]
fn bad_arguments_are_error_reports() {
    let d = fixture();
    for (tool, args) in [
        ("scan_path", json!({})),
        ("scan_path", json!({"path": 3})),
        ("scan_path", json!("sub")),
        ("scan_diff", json!({})),
        ("scan_text", json!({"name": "a.md"})),
        ("scan_text", json!({"name": "../a.md", "text": "x"})),
        ("scan_text", json!({"name": "a.md", "text": ""})),
    ] {
        assert_error(&one_call(d.path(), tool, &args));
    }
}

// ---- scan_text -------------------------------------------------------------------

#[test]
fn scan_text_judges_by_name() {
    let d = fixture();
    let r = one_call(
        d.path(),
        "scan_text",
        &json!({"name": "notes.md", "text": bidi()}),
    );
    assert_eq!(rules(&r), ["D0-BYTE-001@notes.md"]);
    let r = one_call(
        d.path(),
        "scan_text",
        &json!({"name": "notes.md", "text": format!("# {MARKER}\nok\n")}),
    );
    assert_eq!(verdict(&r), "CLEAN");
}

// ---- scan_diff ---------------------------------------------------------------------

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .args(args)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

#[test]
fn scan_diff_judges_the_commits_since_base() {
    let d = tempfile::tempdir().unwrap();
    let r = d.path();
    git(r, &["init", "-q", "-b", "main", "."]);
    std::fs::write(r.join("a.py"), format!("# {MARKER}\nprint(1)\n")).unwrap();
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "base"]);
    git(r, &["branch", "base"]);
    let clean = one_call(r, "scan_diff", &json!({"base": "base"}));
    assert_eq!(verdict(&clean), "CLEAN");
    std::fs::write(
        r.join("b.py"),
        format!("# {MARKER}\nimport base64\nexec(base64.b64decode(B))\n"),
    )
    .unwrap();
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "payload"]);
    let bad = one_call(r, "scan_diff", &json!({"base": "base"}));
    assert_eq!(verdict(&bad), "BLOCK", "{bad}");
    assert_error(&one_call(r, "scan_diff", &json!({"base": "nosuchref"})));
}

// ---- Journal -------------------------------------------------------------------------

#[test]
fn journal_records_non_clean_calls_and_a_failed_append_is_error() {
    let d = fixture();
    let j = tempfile::tempdir().unwrap();
    let jf = j.path().join("j.jsonl");
    let msgs = [call(1, "scan_path", &json!({"path": "sub"}))];
    let mut input = serde_json::to_vec(&msgs[0]).unwrap();
    input.push(b'\n');
    let s = session_raw(d.path(), &["--journal", jf.to_str().unwrap()], &input);
    assert_eq!(
        s.replies[0]["result"]["structuredContent"]["verdict"],
        "BLOCK"
    );
    let e: Value = serde_json::from_str(std::fs::read_to_string(&jf).unwrap().trim()).unwrap();
    assert_eq!(e["target"], "mcp/scan_path");
    let s = session_raw(d.path(), &["--journal", j.path().to_str().unwrap()], &input);
    assert_error(&s.replies[0]["result"]);
}

/// A repository whose last commit blocks, for `scan_diff` against `base`.
fn blocked_repo(r: &Path) {
    git(r, &["init", "-q", "-b", "main", "."]);
    std::fs::create_dir_all(r.join("secret")).unwrap();
    std::fs::write(r.join("secret/a.py"), "print(1)\n").unwrap();
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "base"]);
    git(r, &["tag", "base"]);
    std::fs::write(
        r.join("secret/evil.py"),
        format!("# {MARKER}\nimport base64\nexec(base64.b64decode(B))\n"),
    )
    .unwrap();
    git(r, &["add", "."]);
    git(r, &["commit", "-qm", "evil"]);
}

#[test]
fn scan_diff_reads_only_the_roots_own_repository() {
    // The root is a folder inside a repository: git would find the parent's.
    let outer = tempfile::tempdir().unwrap();
    blocked_repo(outer.path());
    let inner = outer.path().join("root");
    std::fs::create_dir(&inner).unwrap();
    let r = one_call(&inner, "scan_diff", &json!({"base": "base"}));
    assert_error(&r);
    assert!(
        r.to_string().contains("no .git directory of its own"),
        "{r}"
    );
    // The root's .git is a gitdir file naming a repository elsewhere.
    let elsewhere = tempfile::tempdir().unwrap();
    blocked_repo(elsewhere.path());
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join(".git"),
        format!("gitdir: {}/.git\n", elsewhere.path().to_str().unwrap()),
    )
    .unwrap();
    let r = one_call(root.path(), "scan_diff", &json!({"base": "base"}));
    assert_error(&r);
    assert!(r.to_string().contains("not a directory"), "{r}");
    // The root's own repository is still judged.
    let r = one_call(elsewhere.path(), "scan_diff", &json!({"base": "base"}));
    assert_eq!(verdict(&r), "BLOCK", "{r}");
}
