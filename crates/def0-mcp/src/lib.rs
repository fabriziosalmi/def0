//! `def0 mcp`: a read-only MCP server over stdio (SPEC §17.2, D-035).
//!
//! JSON-RPC 2.0, one message per line, the MCP 2025-11-25 lifecycle. Three
//! tools scan inside a root fixed at start, with a policy fixed at start: a call
//! can choose neither, so an agent cannot widen or relax its own gate. Results
//! are def0 JSON reports (SPEC §9): verdicts, rule ids, positions and sanitized
//! paths, never content.
#![forbid(unsafe_code)]

use std::io::{BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};

use def0_core::engine::{Rule, scan_text, scan_tree};
use def0_core::policy::Policy;
use def0_core::{ErrorKind, Report, ScanError, Verdict, journal, report};
use serde_json::{Value, json};

/// Protocol revisions whose lifecycle this server follows; the answer to
/// `initialize` echoes one of them, else gives the first.
pub const PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// What a server is configured with at start.
pub struct Config<'a> {
    /// The root: every path a call names must stay inside it.
    pub root: Root,
    pub policy: Policy,
    pub rules: &'a [&'a dyn Rule],
    pub journal: Option<PathBuf>,
    /// Seconds since the epoch, for journal entries.
    pub now: fn() -> u64,
}

impl Config<'_> {
    /// The longest line read: a `scan_text` call carries a file's content,
    /// which JSON escapes can grow six times.
    #[must_use]
    pub fn line_cap(&self) -> u64 {
        self.policy
            .limits()
            .max_file_bytes
            .saturating_mul(6)
            .saturating_add(1024 * 1024)
    }
}

/// The root as the user wrote it (absolute, `.` and `..` resolved) and as
/// the filesystem resolves it: an absolute path in either spelling is inside
/// it lexically (`/var/x` and `/private/var/x` on macOS).
#[derive(Debug, Clone)]
pub struct Root {
    pub given: PathBuf,
    pub real: PathBuf,
}

/// Resolves the root once, at start.
///
/// # Errors
/// ERROR when the root does not exist or is not a directory.
pub fn resolve_root(root: &Path, cwd: &Path) -> Result<Root, ScanError> {
    let real = std::fs::canonicalize(root)
        .map_err(|_| ScanError::new(ErrorKind::Input, "the MCP root cannot be resolved"))?;
    if !real.is_dir() {
        return Err(ScanError::new(
            ErrorKind::Input,
            "the MCP root is not a directory",
        ));
    }
    let given = lexical(&cwd.join(root))
        .ok_or_else(|| ScanError::new(ErrorKind::Input, "the MCP root cannot be resolved"))?;
    Ok(Root { given, real })
}

enum Line {
    Eof,
    TooLong,
    Bytes(Vec<u8>),
}

/// One line without its newline, or `TooLong` past `cap` bytes.
fn read_line(r: &mut impl BufRead, cap: u64) -> std::io::Result<Line> {
    let mut buf = Vec::new();
    let n = r
        .by_ref()
        .take(cap.saturating_add(1))
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(Line::Eof);
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        return Ok(Line::Bytes(buf));
    }
    if buf.len() as u64 > cap {
        return Ok(Line::TooLong);
    }
    // The last line, without a newline.
    Ok(Line::Bytes(buf))
}

fn error(id: &Value, code: i64, message: &'static str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn write_msg(w: &mut impl Write, v: &Value) -> Result<(), ScanError> {
    // serde_json escapes newlines inside strings: one message is one line.
    let out = || ScanError::new(ErrorKind::Output, "cannot write to standard output");
    writeln!(w, "{v}").map_err(|_| out())?;
    w.flush().map_err(|_| out())
}

/// Serves messages from `input` until it ends.
///
/// # Errors
/// ERROR when a line is longer than [`Config::line_cap`] (the next message
/// cannot be found), or input or output fails. The caller exits 3.
pub fn serve(
    cfg: &Config<'_>,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), ScanError> {
    let cap = cfg.line_cap();
    loop {
        let line = read_line(input, cap)
            .map_err(|_| ScanError::new(ErrorKind::Io, "cannot read standard input"))?;
        match line {
            Line::Eof => return Ok(()),
            Line::TooLong => {
                write_msg(
                    output,
                    &error(&Value::Null, PARSE_ERROR, "message too large"),
                )?;
                return Err(ScanError::new(
                    ErrorKind::LimitExceeded,
                    "an MCP message is larger than the line cap",
                ));
            }
            Line::Bytes(b) if b.iter().all(u8::is_ascii_whitespace) => {}
            Line::Bytes(b) => {
                if let Some(reply) = handle_line(cfg, &b) {
                    write_msg(output, &reply)?;
                }
            }
        }
    }
}

/// The reply to one line, or `None` for a notification or a client response.
#[must_use]
pub fn handle_line(cfg: &Config<'_>, line: &[u8]) -> Option<Value> {
    let Ok(msg) = serde_json::from_slice::<Value>(line) else {
        return Some(error(&Value::Null, PARSE_ERROR, "parse error"));
    };
    let Some(obj) = msg.as_object() else {
        // Batches were removed in 2025-11-25.
        return Some(error(&Value::Null, INVALID_REQUEST, "invalid request"));
    };
    let id = obj.get("id");
    let valid_id = matches!(id, Some(Value::String(_) | Value::Number(_)));
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || (id.is_some() && !valid_id) {
        let id = if valid_id { id.cloned() } else { None };
        return Some(error(
            &id.unwrap_or(Value::Null),
            INVALID_REQUEST,
            "invalid request",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        // A response to a request this server never sends, or junk.
        return id.map(|id| error(id, INVALID_REQUEST, "invalid request"));
    };
    // A notification: nothing to answer, whatever its method.
    let id = id?;
    let params = obj.get("params").unwrap_or(&Value::Null);
    Some(match method {
        "initialize" => initialize(id, params),
        "ping" => result(id, json!({})),
        "tools/list" => result(id, json!({"tools": tools()})),
        "tools/call" => call(cfg, id, params),
        _ => error(id, METHOD_NOT_FOUND, "method not found"),
    })
}

fn initialize(id: &Value, params: &Value) -> Value {
    let Some(asked) = params.get("protocolVersion").and_then(Value::as_str) else {
        return error(id, INVALID_PARAMS, "initialize needs a protocolVersion");
    };
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|v| **v == asked)
        .unwrap_or(&PROTOCOL_VERSIONS[0]);
    result(
        id,
        json!({
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "def0", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "def0 scans files for supply-chain and agent attacks, deterministically. \
        A result is a def0 JSON report: CLEAN, FLAG (review before use), BLOCK (do not use) or ERROR (could not judge: treat as BLOCK). \
        Reports never contain file content.",
        }),
    )
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn tools() -> Value {
    let ann = json!({"readOnlyHint": true, "openWorldHint": false});
    json!([
        {
            "name": "scan_path",
            "description": "Scan a directory or file inside the server's root with every def0 rule. \
    Returns a def0 JSON report; ERROR means def0 could not judge it.",
            "inputSchema": schema(json!({"path": {"type": "string",
                "description": "Path relative to the server's root, or absolute inside it."}}), &["path"]),
            "annotations": ann,
        },
        {
            "name": "scan_diff",
            "description": "Scan what the commits since the merge base with `base` add to the root repository \
    (committed changes only, no network). Returns a def0 JSON report.",
            "inputSchema": schema(json!({"base": {"type": "string",
                "description": "Base revision, such as origin/main or a commit id."}}), &["base"]),
            "annotations": ann,
        },
        {
            "name": "scan_text",
            "description": "Scan text as if it were the file `name` (the name selects the rules). \
    Returns a def0 JSON report.",
            "inputSchema": schema(json!({
                "name": {"type": "string", "description": "A clean relative file name, such as package.json."},
                "text": {"type": "string", "description": "The text to scan."}}), &["name", "text"]),
            "annotations": ann,
        },
    ])
}

fn error_report(kind: ErrorKind, detail: &'static str) -> Report {
    let mut r = Report::new();
    r.push_error(ScanError::new(kind, detail));
    r
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

/// `scan_diff` stays in the root (SPEC §17.2, D-038): the root must hold its
/// own `.git` directory, or git would find the repository of a parent
/// folder, or follow a `gitdir:` file to one elsewhere.
fn scan_diff(cfg: &Config<'_>, base: &str) -> Report {
    match def0_core::walk::own_git_dir(&cfg.root.real) {
        Ok(Some(_)) => def0_git::scan_diff(&cfg.root.real, base, &cfg.policy, cfg.rules),
        Ok(None) => error_report(
            ErrorKind::Input,
            "the root has no .git directory of its own: scan_diff reads only the root's repository",
        ),
        Err(e) => {
            let mut r = Report::new();
            r.push_error(e);
            r
        }
    }
}

fn call(cfg: &Config<'_>, id: &Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error(id, INVALID_PARAMS, "tools/call needs a tool name");
    };
    let tool: &'static str = match name {
        "scan_path" => "scan_path",
        "scan_diff" => "scan_diff",
        "scan_text" => "scan_text",
        _ => return error(id, INVALID_PARAMS, "unknown tool"),
    };
    let args = params.get("arguments").unwrap_or(&Value::Null);
    let bad = |detail| error_report(ErrorKind::Input, detail);
    let mut report = if !args.is_object() {
        bad("the tool arguments are not an object")
    } else {
        match tool {
            "scan_path" => match str_arg(args, "path") {
                Some(p) => scan_path(cfg, p),
                None => bad("scan_path needs a string path"),
            },
            "scan_diff" => match str_arg(args, "base") {
                Some(b) => scan_diff(cfg, b),
                None => bad("scan_diff needs a string base"),
            },
            _ => match (str_arg(args, "name"), str_arg(args, "text")) {
                (Some(n), Some(t)) => scan_text(n, t.as_bytes(), &cfg.policy, cfg.rules),
                _ => bad("scan_text needs a string name and a string text"),
            },
        }
    };
    if let Some(j) = &cfg.journal
        && report.verdict() != Verdict::Clean
        && let Err(e) = journal::append(
            j,
            (cfg.now)(),
            &format!("mcp/{tool}"),
            report.verdict(),
            &report.rule_ids(),
        )
    {
        report.push_error(e);
    }
    report.sort();
    match report::json(&report) {
        Ok(text) => {
            let structured: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            result(
                id,
                json!({
                    "content": [{"type": "text", "text": text}],
                    "structuredContent": structured,
                    "isError": report.verdict() == Verdict::Error,
                }),
            )
        }
        Err(_) => result(
            id,
            json!({
                "content": [{"type": "text", "text": "def0 ERROR: the report cannot be written"}],
                "isError": true,
            }),
        ),
    }
}

/// `path` (relative to the root, or absolute) resolved lexically, `None` when
/// it leaves the root.
fn inside_root(root: &Root, path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.real.join(p)
    };
    let out = lexical(&joined)?;
    (out.starts_with(&root.real) || out.starts_with(&root.given)).then_some(out)
}

/// `.` and `..` resolved without the filesystem; `None` above `/`.
fn lexical(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::RootDir | Component::Prefix(_) => out.push(c.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    Some(out)
}

/// `scan_path` (SPEC §17.2): inside the root lexically and once resolved.
fn scan_path(cfg: &Config<'_>, path: &str) -> Report {
    let outside = || error_report(ErrorKind::SymlinkEscape, "the path is outside the MCP root");
    if path.is_empty() || path.contains('\0') {
        return error_report(ErrorKind::Input, "the path is empty or holds a NUL");
    }
    let Some(lexical) = inside_root(&cfg.root, path) else {
        return outside();
    };
    let Ok(real) = std::fs::canonicalize(&lexical) else {
        return error_report(ErrorKind::Io, "the path cannot be resolved");
    };
    let Ok(rel) = real.strip_prefix(&cfg.root.real) else {
        return outside();
    };
    let Ok(meta) = std::fs::metadata(&real) else {
        return error_report(ErrorKind::Io, "the path cannot be read");
    };
    let Some(rel) = rel.to_str().map(|s| s.replace('\\', "/")) else {
        return error_report(ErrorKind::NonUtf8Path, "the path is not UTF-8");
    };
    if meta.is_dir() {
        let r = scan_tree(&real, &cfg.policy, cfg.rules);
        if rel.is_empty() {
            return r;
        }
        let mut out = Report::new();
        out.absorb(r, &rel);
        return out;
    }
    if !meta.is_file() {
        // Opening a FIFO would hang the server.
        return error_report(
            ErrorKind::SpecialFile,
            "the path is not a regular file or a directory",
        );
    }
    let max = cfg.policy.limits().max_file_bytes;
    let mut buf = Vec::new();
    let read = std::fs::File::open(&real)
        .and_then(|f| f.take(max.saturating_add(1)).read_to_end(&mut buf));
    if read.is_err() {
        return error_report(ErrorKind::Io, "the file cannot be read");
    }
    if buf.is_empty() {
        // An empty file is read, not a failed producer (D-010).
        let mut r = Report::new();
        r.set_files_scanned(1);
        return r;
    }
    scan_text(&rel, &buf, &cfg.policy, cfg.rules)
}
