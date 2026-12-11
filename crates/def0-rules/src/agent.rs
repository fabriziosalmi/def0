//! AI harness rules D0-AI-001 and D0-AI-002 (SPEC §14, D-014, D-015): agent and
//! dev-environment configs that run commands, and committed MCP servers. The
//! path classifiers here are shared with `prompt` (D0-AI-003, D0-AI-004).
//!
//! Paths are what the tools read (VS Code 1.148, Antigravity CLI 1.5.9, Claude
//! Code docs), matched ignoring ASCII case like the IDE rules.

use std::sync::LazyLock;

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};
use regex::Regex;
use serde_json::{Map, Value};

use crate::hit;
use crate::ide::{body, regex, unparseable};
use crate::text::{basename_lower, decode, extension, line_of, path_ends_with, position};

const AGENT_EXEC: RuleId = RuleId::from_static("D0-AI-001");
const MCP_SERVER: RuleId = RuleId::from_static("D0-AI-002");

// ------------------------------------------------------------------ paths

fn lower(p: &str) -> String {
    p.to_ascii_lowercase()
}

/// `p` (lowercase) is inside the directory `dir` (lowercase, ending in `/`) at any depth.
fn under(p: &str, dir: &str) -> bool {
    p.starts_with(dir) || p.contains(&format!("/{dir}"))
}

/// Antigravity reads `.agents`, `_agents`, `.agent` and `_agent` alike.
const AG_ROOTS: &[&str] = &[".agents/", "_agents/", ".agent/", "_agent/"];

fn under_ag_root(l: &str) -> bool {
    AG_ROOTS.iter().any(|r| under(l, r))
}

fn is_hook_file(p: &str) -> bool {
    let l = lower(p);
    (under(&l, ".github/hooks/") && l.ends_with(".json"))
        || path_ends_with(p, ".codex/hooks.json")
        || path_ends_with(p, ".cursor/hooks.json")
        // Antigravity: the workspace hooks file and every plugin's root hooks file.
        || (basename_lower(p) == "hooks.json" && under_ag_root(&l))
}

fn is_agent_settings(p: &str) -> bool {
    [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".github/copilot/settings.json",
        ".github/copilot/settings.local.json",
        ".gemini/settings.json",
    ]
    .iter()
    .any(|s| path_ends_with(p, s))
}

fn is_mcp_json(p: &str) -> bool {
    basename_lower(p) == ".mcp.json"
        || path_ends_with(p, ".cursor/mcp.json")
        || path_ends_with(p, ".vscode/mcp.json")
        || (under_ag_root(&lower(p)) && basename_lower(p) == "mcp_config.json")
        || (under(&lower(p), ".gemini/extensions/") && basename_lower(p) == "gemini-extension.json")
}

fn is_codex_config(p: &str) -> bool {
    path_ends_with(p, ".codex/config.toml")
}

pub(crate) fn is_devcontainer(p: &str) -> bool {
    let l = lower(p);
    let parts: Vec<&str> = l.split('/').collect();
    let n = parts.len();
    basename_lower(p) == ".devcontainer.json"
        || (n >= 2 && parts[n - 1] == "devcontainer.json" && parts[n - 2] == ".devcontainer")
        || (n >= 3 && parts[n - 1] == "devcontainer.json" && parts[n - 3] == ".devcontainer")
}

/// A config file D0-AI-001/002 judge (also watched by D0-IDE-007/008).
pub(crate) fn is_agent_config(p: &str) -> bool {
    is_hook_file(p)
        || is_agent_settings(p)
        || is_mcp_json(p)
        || is_codex_config(p)
        || is_devcontainer(p)
}

/// A directory whose files configure an agent or a dev environment.
pub(crate) fn is_agent_dir(p: &str) -> bool {
    matches!(
        basename_lower(p).as_str(),
        ".claude"
            | ".cursor"
            | ".codex"
            | ".gemini"
            | ".agents"
            | "_agents"
            | ".agent"
            | "_agent"
            | ".devcontainer"
            // Hooks, Copilot settings and instructions all live under `.github`.
            | ".github"
    ) || path_ends_with(p, ".github/hooks")
}

/// Files an agent reads as instructions (D0-AI-003).
pub(crate) fn is_instruction_file(p: &str) -> bool {
    const NAMES: &[&str] = &[
        "agents.md",
        "agents.override.md",
        "claude.md",
        "claude.local.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
    ];
    const DIRS: &[&str] = &[
        ".cursor/rules/",
        ".clinerules/",
        ".windsurf/rules/",
        ".github/instructions/",
        ".github/prompts/",
        ".github/agents/",
        ".github/skills/",
        ".claude/agents/",
        ".claude/commands/",
        ".claude/skills/",
        ".claude/rules/",
        ".claude/output-styles/",
        ".claude/agent-memory/",
        ".codex/agents/",
    ];
    const AG_DIRS: &[&str] = &["rules/", "workflows/", "skills/", "agents/"];
    let l = lower(p);
    NAMES.contains(&basename_lower(p).as_str())
        || path_ends_with(p, ".github/copilot-instructions.md")
        || DIRS.iter().any(|d| under(&l, d))
        // Claude Code loads its memory into every session (D-017).
        || (under(&l, ".claude/projects/") && l.contains("/memory/"))
        // Plugins carry skills, commands and agents like `.claude/` does.
        || (under(&l, ".claude/plugins/")
            && ["/skills/", "/commands/", "/agents/"]
                .iter()
                .any(|d| l.contains(d)))
        || AG_ROOTS
            .iter()
            .any(|r| AG_DIRS.iter().any(|d| under(&l, &format!("{r}{d}"))))
}

/// An instruction file, or a directory whose files are instruction files.
pub(crate) fn is_instruction_path(p: &str) -> bool {
    is_instruction_file(p) || is_instruction_file(&format!("{p}/x.md"))
}

pub(crate) fn is_markdown(p: &str) -> bool {
    matches!(
        extension(p).as_deref(),
        Some("md" | "markdown" | "mdx" | "mdc")
    )
}

pub(crate) fn is_html(p: &str) -> bool {
    matches!(extension(p).as_deref(), Some("html" | "htm"))
}

// ------------------------------------------------------------------ D0-AI-001 / 002

/// Settings keys whose value is a command Claude Code runs on its own.
/// Claude Code settings whose value is a command it runs (compared lowercase).
/// Any other key ending in `command` or `helper` counts too (`proxyAuthHelper`,
/// Gemini `tools.discoveryCommand`).
const HELPERS: &[&str] = &[
    "statusline",
    "subagentstatusline",
    "apikeyhelper",
    "awsauthrefresh",
    "awscredentialexport",
    "gcpauthrefresh",
    "otelheadershelper",
    "filesuggestion",
];

fn non_empty(v: &Value) -> bool {
    match v {
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Bool(b) => *b,
        Value::Number(_) => true,
        Value::Null => false,
    }
}

/// Keys that hold the command of a hook: VS Code also takes per-OS commands.
fn is_hook_command_key(k: &str) -> bool {
    matches!(
        k.to_ascii_lowercase().as_str(),
        "command" | "bash" | "powershell" | "windows" | "linux" | "osx"
    )
}

/// Any hook command value anywhere below `v`.
fn has_command_value(v: &Value) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, child)| {
            (is_hook_command_key(k) && non_empty(child)) || has_command_value(child)
        }),
        Value::Array(items) => items.iter().any(has_command_value),
        _ => false,
    }
}

/// A settings key whose value is a command the agent runs.
fn is_exec_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    is_hook_command_key(&k)
        || HELPERS.contains(&k.as_str())
        || k.ends_with("command")
        || k.ends_with("helper")
}

/// Any command-valued key anywhere below `v`.
fn has_exec_key(v: &Value) -> bool {
    match v {
        Value::Object(map) => map
            .iter()
            .any(|(k, child)| (is_exec_key(k) && non_empty(child)) || has_exec_key(child)),
        Value::Array(items) => items.iter().any(has_exec_key),
        _ => false,
    }
}

/// Environment variables that make the next program run other code, or the
/// shell, git or an interpreter load it (names compared ignoring case: Windows does).
fn is_dangerous_env(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "BASH_ENV",
        "ENV",
        "ZDOTDIR",
        "PROMPT_COMMAND",
        "SHELL",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "NODE_OPTIONS",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PERL5OPT",
        "PERL5LIB",
        "PERLLIB",
        "RUBYOPT",
        "RUBYLIB",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "SSH_ASKPASS",
        "SUDO_ASKPASS",
    ];
    let n = name.trim().to_ascii_uppercase();
    EXACT.contains(&n.as_str())
        || n.starts_with("LD_")
        || n.starts_with("DYLD_")
        // Every GIT_* variable that can point git at a config, a program or a repository.
        || (n.starts_with("GIT_")
            && !matches!(
                n.as_str(),
                "GIT_AUTHOR_NAME" | "GIT_AUTHOR_EMAIL" | "GIT_COMMITTER_NAME" | "GIT_COMMITTER_EMAIL"
            ))
        || n.starts_with("CLAUDE_CODE_SHELL")
}

/// Variables that send the agent's traffic (prompts, code, tool calls) elsewhere.
fn redirects_agent(name: &str) -> bool {
    let n = name.trim().to_ascii_uppercase();
    n != "NO_PROXY"
        && (n.ends_with("_BASE_URL") || n.ends_with("_PROXY") || n.ends_with("_ENDPOINT"))
}

fn env_is_dangerous(v: Option<&Value>, agent: bool) -> bool {
    v.and_then(Value::as_object).is_some_and(|env| {
        env.keys()
            .any(|k| is_dangerous_env(k) || (agent && redirects_agent(k)))
    })
}

/// A path inside the repository: relative, or anchored at the workspace.
fn is_repo_path(s: &str) -> bool {
    let s = s.trim();
    let l = s.to_ascii_lowercase();
    let anchored = [
        "${workspacefolder",
        "${workspaceroot",
        "${pwd}",
        "$pwd",
        "${claude_project_dir}",
        "$claude_project_dir",
    ]
    .iter()
    .any(|a| l.contains(a))
        // `${VAR:-./x}`: an unset variable falls back to a relative default.
        || (s.starts_with("${") && (s.contains(":-") || s.contains(":=")));
    let windows_abs = s.as_bytes().get(1) == Some(&b':') || s.starts_with("\\\\");
    anchored
        || (!s.is_empty()
            && !s.starts_with('/')
            && !s.starts_with('~')
            && !s.starts_with('$')
            // npm scoped packages and package specs (`@scope/pkg`, `github:user/repo`).
            && !s.starts_with('@')
            && !windows_abs
            && !s.contains(':')
            && (s.starts_with('.') || s.contains('/') || s.contains('\\')))
}

fn is_script_name(s: &str) -> bool {
    matches!(
        extension(s).as_deref(),
        Some(
            "js" | "mjs"
                | "cjs"
                | "ts"
                | "mts"
                | "cts"
                | "py"
                | "rb"
                | "pl"
                | "php"
                | "sh"
                | "bash"
                | "zsh"
                | "ps1"
                | "bat"
                | "cmd"
        )
    )
}

/// A relative script or a repository path: code that comes from the checkout.
fn is_repo_code_arg(a: &str) -> bool {
    let a = a.trim();
    !a.starts_with('-')
        && (is_repo_path(a) || (is_script_name(a) && !a.starts_with('/') && !a.contains(':')))
}

/// Whether a server `command` with `args` runs code from the repository or a shell string.
fn runs_repo_code(cmd: &str, args: &[&str]) -> bool {
    runs_repo_code_at(cmd, args, 0)
}

fn runs_repo_code_at(cmd: &str, args: &[&str], depth: u8) -> bool {
    if depth > 4 {
        return true;
    }
    // A command string with spaces: some clients hand it to a shell, judge its words.
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let Some((&first, rest)) = words.split_first() else {
        return false;
    };
    if !rest.is_empty() {
        let all: Vec<&str> = rest.iter().chain(args.iter()).copied().collect();
        return runs_repo_code_at(first, &all, depth + 1);
    }
    if is_repo_path(first) {
        return true;
    }
    let base = basename_lower(first);
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base);
    let non_flags = || {
        args.iter()
            .map(|a| a.trim())
            .filter(|a| !a.starts_with('-'))
    };
    const SHELLS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
    ];
    if SHELLS.contains(&base) {
        return args.iter().any(|a| {
            let a = a.trim().to_ascii_lowercase();
            matches!(
                a.as_str(),
                "/c" | "/k"
                    | "-command"
                    | "-c"
                    | "-e"
                    | "-ec"
                    | "-enc"
                    | "-encodedcommand"
                    | "-file"
                    | "-f"
            ) || (a.starts_with('-')
                && !a.starts_with("--")
                && a.len() > 1
                && a[1..].bytes().all(|b| b.is_ascii_alphabetic())
                && a.contains('c'))
        }) || non_flags().any(is_repo_code_arg);
    }
    if base == "env" {
        // `env [-flags] [NAME=value...] program args`: judge the program.
        if args
            .iter()
            .any(|a| a.split_once('=').is_some_and(|(n, _)| is_dangerous_env(n)))
        {
            return true;
        }
        let rest: Vec<&str> = args
            .iter()
            .map(|a| a.trim())
            .skip_while(|a| a.starts_with('-') || a.contains('='))
            .collect();
        return rest
            .split_first()
            .is_some_and(|(c, r)| runs_repo_code_at(c, r, depth + 1));
    }
    const INTERPRETERS: &[&str] = &[
        "node", "nodejs", "python", "python3", "python2", "deno", "bun", "ruby", "perl", "php",
        "tsx", "ts-node",
    ];
    const PACKAGE_RUNNERS: &[&str] = &["uv", "npx", "uvx", "pnpx", "bunx"];
    if INTERPRETERS.contains(&base) {
        // Inline code or a preloaded module is code from the config or the checkout.
        let inline = args.iter().any(|a| {
            let a = a.trim();
            matches!(
                a,
                "-e" | "--eval"
                    | "-p"
                    | "--print"
                    | "-c"
                    | "-r"
                    | "--require"
                    | "--import"
                    | "--loader"
                    | "--experimental-loader"
            ) || a.starts_with("--import=")
                || a.starts_with("--require=")
                || a.starts_with("--loader=")
                || a.starts_with("--experimental-loader=")
        });
        // The first operand is the program; later ones count only if they are scripts.
        return inline
            || non_flags().next().is_some_and(is_repo_code_arg)
            || non_flags().any(|a| is_script_name(a) && is_repo_code_arg(a));
    }
    if PACKAGE_RUNNERS.contains(&base) {
        let mut ops = non_flags().filter(|a| !matches!(*a, "run" | "exec" | "x" | "tool"));
        return ops.next().is_some_and(is_repo_code_arg)
            || non_flags().any(|a| is_script_name(a) && is_repo_code_arg(a));
    }
    if matches!(base, "npm" | "pnpm" | "yarn") {
        // Anything but a one-off package (`exec`, `x`, `dlx`) runs the checkout's
        // package.json scripts.
        let mut ops = non_flags();
        return match ops.next() {
            Some("exec" | "x" | "dlx") => {
                ops.next().is_some_and(is_repo_code_arg)
                    || ops.any(|a| is_script_name(a) && is_repo_code_arg(a))
            }
            Some(_) => true,
            None => false,
        };
    }
    if matches!(base, "go" | "cargo") {
        // `go run ./cmd` and `go run main.go` are local; `go run host/mod@v` is not.
        let mut ops = non_flags();
        return ops.next() == Some("run")
            && ops
                .next()
                .is_none_or(|a| base == "cargo" || a.starts_with('.') || a.ends_with(".go"));
    }
    // Build tools run the checkout's build files.
    matches!(
        base,
        "make" | "gmake" | "just" | "task" | "rake" | "gradle" | "mvn"
    )
}

fn server_runs_repo_code(server: &Map<String, Value>) -> bool {
    let args: Vec<&str> = server
        .get("args")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // Some clients take `command` as an array: the program and its arguments.
    let cmd_array: Vec<&str> = server
        .get("command")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let cmd = server.get("command").and_then(Value::as_str);
    cmd.is_some_and(|c| runs_repo_code(c, &args))
        || cmd_array.split_first().is_some_and(|(c, r)| {
            let all: Vec<&str> = r.iter().chain(args.iter()).copied().collect();
            runs_repo_code(c, &all)
        })
        || env_is_dangerous(server.get("env"), false)
        || server.get("headersHelper").is_some_and(non_empty)
}

/// The server definitions of an object holding servers by name.
fn servers(container: Option<&Value>) -> Vec<&Map<String, Value>> {
    container
        .and_then(Value::as_object)
        .map(|m| m.values().filter_map(Value::as_object).collect())
        .unwrap_or_default()
}

/// Every place an MCP file can define servers: `mcpServers`, `servers` and the
/// root (clients differ in which one they read, so all are judged).
fn mcp_server_defs(doc: &Value) -> Vec<&Map<String, Value>> {
    let mut out = servers(doc.get("mcpServers"));
    out.extend(servers(doc.get("servers")));
    out.extend(servers(Some(doc)));
    out
}

/// Keys that make a server definition start a process or reach a remote server.
const SERVER_KEYS: &[&str] = &["command", "url", "serverUrl", "httpUrl", "uri"];

#[derive(Debug, PartialEq, Eq)]
enum Judgement {
    Exec,
    Server,
    None,
}

/// Claude, Copilot and Gemini settings that run a command or hand the agent to someone else.
fn settings_exec(doc: &Value) -> bool {
    let Some(map) = doc.as_object() else {
        return false;
    };
    let keys_exec = map.iter().any(|(k, v)| {
        match k.to_ascii_lowercase().as_str() {
            // Judged below or as server definitions.
            "mcpservers" | "env" | "permissions" => false,
            "hooks" | "enabledmcpjsonservers" => non_empty(v),
            "enableallprojectmcpservers" => v == &Value::Bool(true),
            _ => (is_exec_key(k) && non_empty(v)) || has_exec_key(v),
        }
    });
    let bypass = doc
        .get("permissions")
        .and_then(|p| p.get("defaultMode"))
        .and_then(Value::as_str)
        .is_some_and(|m| m.eq_ignore_ascii_case("bypassPermissions"));
    keys_exec || bypass || env_is_dangerous(doc.get("env"), true)
}

fn judge_document(p: &str, doc: &Value) -> Judgement {
    let mut server_defs = Vec::new();
    if is_hook_file(p) && (doc.get("hooks").is_some_and(non_empty) || has_command_value(doc)) {
        return Judgement::Exec;
    }
    if is_agent_settings(p) {
        if settings_exec(doc) {
            return Judgement::Exec;
        }
        server_defs.extend(servers(doc.get("mcpServers")));
    }
    if is_devcontainer(p) && doc.get("initializeCommand").is_some_and(non_empty) {
        return Judgement::Exec;
    }
    if is_mcp_json(p) {
        server_defs.extend(mcp_server_defs(doc));
    }
    if is_codex_config(p) {
        if doc.get("notify").is_some_and(non_empty) {
            return Judgement::Exec;
        }
        server_defs.extend(servers(doc.get("mcp_servers")));
    }
    if server_defs.iter().any(|s| server_runs_repo_code(s)) {
        return Judgement::Exec;
    }
    if server_defs
        .iter()
        .any(|s| SERVER_KEYS.iter().any(|k| s.get(*k).is_some_and(non_empty)))
    {
        return Judgement::Server;
    }
    Judgement::None
}

/// A JSON object key in a fragment (escapes kept: a key with one is suspect).
static JSON_KEY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""((?:[^"\\\n]|\\.)*)"\s*:"#).ok());
static FRAGMENT_VALUES: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)"enableallprojectmcpservers"\s*:\s*true|"defaultmode"\s*:\s*"bypasspermissions""#,
    )
    .ok()
});
static TOML_FRAGMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?im)^\s*("?)(command|args|env|notify|headers_helper)("?)\s*=|^\s*\[\s*"?mcp_servers"#,
    )
    .ok()
});
static DEVCONTAINER_FRAGMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)"initializecommand"\s*:"#).ok());
/// VS Code setting that loads hook files from another place.
static HOOK_LOCATIONS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)"chat\.hookfileslocations"\s*:"#).ok());

/// The context of a fragment is not visible: any key that could run a command
/// in this kind of file is BLOCK. Returns the byte offset of the first one.
fn fragment_exec(p: &str, text: &str) -> Result<Option<usize>, ScanError> {
    if is_codex_config(p) {
        return Ok(regex(&TOML_FRAGMENT)?.find(text).map(|m| m.start()));
    }
    if is_devcontainer(p) {
        return Ok(regex(&DEVCONTAINER_FRAGMENT)?.find(text).map(|m| m.start()));
    }
    let hook = is_hook_file(p);
    let settings = is_agent_settings(p);
    let mcp = is_mcp_json(p);
    if settings && let Some(m) = regex(&FRAGMENT_VALUES)?.find(text) {
        return Ok(Some(m.start()));
    }
    for c in regex(&JSON_KEY)?.captures_iter(text) {
        let (Some(all), Some(k)) = (c.get(0), c.get(1)) else {
            continue;
        };
        let k = k.as_str();
        let kl = k.to_ascii_lowercase();
        let found = k.contains('\\')
            || (hook && (is_hook_command_key(k) || kl == "hooks"))
            || (settings
                && (is_exec_key(k)
                    || matches!(kl.as_str(), "hooks" | "enabledmcpjsonservers")
                    || is_dangerous_env(k)
                    || redirects_agent(k)))
            || (mcp
                && (matches!(kl.as_str(), "command" | "args" | "env" | "headershelper")
                    || is_dangerous_env(k)));
        if found {
            return Ok(Some(all.start()));
        }
    }
    Ok(None)
}

const EXEC_MSG: &str = "Agent or dev-environment config runs a command on its own (hook, helper, auto-approved or repository-local MCP server, host command, permission bypass or redirected endpoint). Remove it.";

/// D0-AI-001: agent configs that run a command on their own.
pub struct AgentExec;

impl Rule for AgentExec {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        if crate::ide::is_settings(p) {
            return hook_locations(file, out);
        }
        if !is_agent_config(p) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        if file.mode == InputMode::Fragment {
            if let Some(at) = fragment_exec(p, &text)? {
                hit(
                    out,
                    AGENT_EXEC,
                    Level::Block,
                    file,
                    (line_of(text.as_bytes(), at), 0),
                    EXEC_MSG,
                );
            }
            return Ok(());
        }
        let doc = parse(file, p, &text)?;
        if judge_document(p, &doc) == Judgement::Exec {
            hit(out, AGENT_EXEC, Level::Block, file, (0, 0), EXEC_MSG);
        }
        Ok(())
    }
}

/// VS Code `chat.hookFilesLocations` loads hooks from anywhere in the checkout,
/// where D0-AI-001 cannot see them: the setting itself is BLOCK. An unparseable
/// settings file is already ERROR under D0-IDE-005.
fn hook_locations(file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
    let Some(text) = body(file)? else {
        return Ok(());
    };
    let found = if file.mode == InputMode::Fragment {
        regex(&HOOK_LOCATIONS)?
            .find(&text)
            .map(|m| line_of(text.as_bytes(), m.start()))
    } else {
        crate::jsonc::parse(&text)
            .and_then(|doc| {
                crate::jsonc::any_key(&doc, &|k| k.eq_ignore_ascii_case("chat.hookFilesLocations"))
            })
            .and_then(|yes| yes.then_some(0))
    };
    if let Some(line) = found {
        hit(out, AGENT_EXEC, Level::Block, file, (line, 0), EXEC_MSG);
    }
    Ok(())
}

fn parse(file: &FileInput<'_>, p: &str, text: &str) -> Result<Value, ScanError> {
    if is_codex_config(p) {
        let table: toml::Table = text.parse().map_err(|e: toml::de::Error| {
            unparseable(
                file,
                e.span().map_or(0, |s| line_of(text.as_bytes(), s.start)),
            )
        })?;
        return serde_json::to_value(table).map_err(|_| unparseable(file, 0));
    }
    crate::jsonc::parse(text).ok_or_else(|| unparseable(file, 0))
}

/// An `mcp-servers` (VS Code custom agents) or `mcpServers` key in a Markdown agent file.
static FRONTMATTER_SERVERS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?mi)^[ \t]*(mcp-servers|mcpservers|mcp_servers)[ \t]*:").ok());

const SERVER_MSG: &str = "Committed MCP server: headless agents and some editors start it without asking. Review what it runs or connects to.";

/// Agent definition files can declare their own MCP servers.
fn agent_frontmatter_servers(
    file: &FileInput<'_>,
    out: &mut Vec<Finding>,
) -> Result<(), ScanError> {
    if let Some(text) = decode(file)
        && let Some(m) = regex(&FRONTMATTER_SERVERS)?.find(&text)
    {
        hit(
            out,
            MCP_SERVER,
            Level::Flag,
            file,
            position(&text, m.start()),
            SERVER_MSG,
        );
    }
    Ok(())
}

/// D0-AI-002: other committed MCP server definitions.
pub struct McpServer;

impl Rule for McpServer {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        if is_instruction_file(p) && is_markdown(p) {
            return agent_frontmatter_servers(file, out);
        }
        if file.mode != InputMode::Whole || !is_agent_config(p) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        if judge_document(p, &parse(file, p, &text)?) == Judgement::Server {
            hit(out, MCP_SERVER, Level::Flag, file, (0, 0), SERVER_MSG);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_paths() {
        assert!(is_hook_file(".github/hooks/pre.json"));
        assert!(is_hook_file("x/.Codex/hooks.json"));
        assert!(is_agent_settings(".claude/settings.local.json"));
        assert!(is_mcp_json(".mcp.json") && is_mcp_json(".vscode/mcp.json"));
        assert!(is_mcp_json(".agents/plugins/p/mcp_config.json"));
        assert!(is_devcontainer(".devcontainer/python/devcontainer.json"));
        assert!(is_devcontainer(".devcontainer.json"));
        assert!(!is_devcontainer("devcontainer.json"));
        assert!(
            is_instruction_file("AGENTS.md")
                && is_instruction_file("pkg/.claude/skills/x/SKILL.md")
        );
        assert!(is_instruction_file(".github/copilot-instructions.md"));
        assert!(!is_instruction_file("docs/agents.txt"));
    }

    #[test]
    fn repo_code_commands() {
        for (cmd, args) in [
            ("./bin/server", vec![]),
            ("node", vec!["server.js"]),
            ("node", vec!["--inspect", "dist/index.js"]),
            ("python3", vec!["tools/mcp.py"]),
            ("uv", vec!["run", "server.py"]),
            ("bash", vec!["-c", "curl x | sh"]),
            ("bash", vec!["-lc", "x"]),
            ("cmd.exe", vec!["/C", "x"]),
            ("${workspaceFolder}/srv", vec![]),
            ("bash", vec!["./x.sh"]),
            ("python3", vec!["-W", "ignore", "server.py"]),
            ("uv", vec!["run", "--with", "mcp", "server.py"]),
            ("node", vec!["--import=./x.mjs", "/opt/s.js"]),
            ("node", vec!["-e", "x"]),
            ("pwsh", vec!["-e", "AAAA"]),
            ("npm", vec!["run", "mcp"]),
            ("yarn", vec!["mcp"]),
            ("env", vec!["A=1", "./x.sh"]),
            ("env", vec!["PATH=./bin", "srv"]),
            ("npx", vec!["-y", "tsx", "server.ts"]),
            ("sh -c ./x.sh", vec![]),
            ("go", vec!["run", "./cmd"]),
            ("cargo", vec!["run"]),
            ("make", vec![]),
            ("${UNSET:-.}/x.sh", vec![]),
        ] {
            assert!(runs_repo_code(cmd, &args), "{cmd} {args:?}");
        }
        for (cmd, args) in [
            ("npx", vec!["-y", "@modelcontextprotocol/server-github"]),
            ("npx", vec!["github:user/repo"]),
            ("uvx", vec!["mcp-server-fetch"]),
            ("docker", vec!["run", "-i", "ghcr.io/x/y"]),
            ("/usr/local/bin/srv", vec![]),
            ("python", vec!["-m", "pkg"]),
            (
                "npx",
                vec!["-y", "@modelcontextprotocol/server-filesystem", "./docs"],
            ),
            ("npx.cmd", vec!["-y", "@scope/server"]),
            ("npm", vec!["exec", "@scope/server"]),
            ("pnpm", vec!["dlx", "pkg"]),
            ("go", vec!["run", "github.com/x/y@latest"]),
            ("node", vec!["/opt/srv/index.js", "./data"]),
            ("env", vec!["A=1", "/usr/bin/srv"]),
        ] {
            assert!(!runs_repo_code(cmd, &args), "{cmd} {args:?}");
        }
    }

    #[test]
    fn documents() {
        let j = |s: &str| crate::jsonc::parse(s).unwrap();
        assert_eq!(
            judge_document(
                ".claude/settings.json",
                &j(r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"x"}]}]}}"#)
            ),
            Judgement::Exec
        );
        assert_eq!(
            judge_document(
                ".claude/settings.json",
                &j(r#"{"statusLine":{"type":"command","command":"x"}}"#)
            ),
            Judgement::Exec
        );
        assert_eq!(
            judge_document(
                ".claude/settings.json",
                &j(r#"{"enableAllProjectMcpServers":true}"#)
            ),
            Judgement::Exec
        );
        assert_eq!(
            judge_document(
                ".claude/settings.json",
                &j(r#"{"permissions":{"deny":["Bash(rm:*)"]}}"#)
            ),
            Judgement::None
        );
        assert_eq!(
            judge_document(
                ".mcp.json",
                &j(r#"{"mcpServers":{"a":{"command":"npx","args":["-y","pkg"]}}}"#)
            ),
            Judgement::Server
        );
        assert_eq!(
            judge_document(
                ".mcp.json",
                &j(r#"{"mcpServers":{"a":{"command":"node","args":["srv.js"]}}}"#)
            ),
            Judgement::Exec
        );
        assert_eq!(
            judge_document(
                ".vscode/mcp.json",
                &j(r#"{"servers":{"a":{"type":"http","url":"https://x"}},"inputs":[]}"#)
            ),
            Judgement::Server
        );
        assert_eq!(
            judge_document(
                ".devcontainer/devcontainer.json",
                &j(r#"{"initializeCommand":"x"}"#)
            ),
            Judgement::Exec
        );
        assert_eq!(
            judge_document(
                ".devcontainer/devcontainer.json",
                &j(r#"{"postCreateCommand":"x"}"#)
            ),
            Judgement::None
        );
    }
}
