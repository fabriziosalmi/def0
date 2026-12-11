//! Workspace trap rules D0-IDE-001..008 (SPEC §14): files that make an IDE,
//! cargo, git or the shell run a program when a repository is opened or built.
//!
//! Watched names are matched ignoring ASCII case: macOS and Windows file
//! systems are case-insensitive, so `.VSCode/Tasks.json` is the file VS Code opens.

use std::borrow::Cow;
use std::sync::LazyLock;

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{ErrorKind, Finding, Level, RuleId, ScanError};
use regex::Regex;
use serde_json::Value;

use crate::text::{basename_lower, decode, extension, line_of, path_ends_with};
use crate::{gitconfig, hit, jsonc};

const VSCODE_AUTORUN: RuleId = RuleId::from_static("D0-IDE-001");
const CARGO_EXEC: RuleId = RuleId::from_static("D0-IDE-002");
const GITMODULES: RuleId = RuleId::from_static("D0-IDE-003");
const POLICY_TAMPER: RuleId = RuleId::from_static("D0-IDE-004");
const VSCODE_SETTINGS: RuleId = RuleId::from_static("D0-IDE-005");
const ENVRC: RuleId = RuleId::from_static("D0-IDE-006");
const WATCHED_FRAGMENT: RuleId = RuleId::from_static("D0-IDE-007");
const WATCHED_SYMLINK: RuleId = RuleId::from_static("D0-IDE-008");

fn is_workspace_file(p: &str) -> bool {
    extension(p).as_deref() == Some("code-workspace")
}
fn is_tasks(p: &str) -> bool {
    path_ends_with(p, ".vscode/tasks.json") || is_workspace_file(p)
}
pub(crate) fn is_settings(p: &str) -> bool {
    path_ends_with(p, ".vscode/settings.json") || is_workspace_file(p)
}
fn is_cargo_config(p: &str) -> bool {
    path_ends_with(p, ".cargo/config.toml") || path_ends_with(p, ".cargo/config")
}
fn is_toolchain(p: &str) -> bool {
    matches!(
        basename_lower(p).as_str(),
        "rust-toolchain.toml" | "rust-toolchain"
    )
}
fn is_gitmodules(p: &str) -> bool {
    basename_lower(p) == ".gitmodules"
}
fn is_envrc(p: &str) -> bool {
    basename_lower(p) == ".envrc"
}
fn is_policy(p: &str) -> bool {
    p.eq_ignore_ascii_case(".def0.toml")
}
fn is_watched(p: &str) -> bool {
    crate::agent::is_agent_config(p)
        || is_tasks(p)
        || is_settings(p)
        || is_cargo_config(p)
        || is_toolchain(p)
        || is_gitmodules(p)
        || is_envrc(p)
}
/// A watched file, or a directory whose files are watched (`.vscode`, `.cargo`,
/// and the agent config directories).
fn is_watched_or_dir(p: &str) -> bool {
    is_watched(p)
        || matches!(basename_lower(p).as_str(), ".vscode" | ".cargo")
        || crate::agent::is_agent_dir(p)
}

pub(crate) fn unparseable(file: &FileInput<'_>, line: u32) -> ScanError {
    let e = ScanError::new(
        ErrorKind::Unparseable,
        "security-critical config file cannot be parsed",
    )
    .at(file.path.clone());
    if line > 0 { e.line(line) } else { e }
}

/// The text of a watched config file. `Ok(None)` for a symlink (judged by
/// D0-IDE-008, never followed). A file that was not read because it is above
/// `max_file_bytes`, or that is binary, cannot be judged: ERROR.
pub(crate) fn body<'a>(file: &FileInput<'a>) -> Result<Option<Cow<'a, str>>, ScanError> {
    if file.symlink {
        return Ok(None);
    }
    if file.content.is_none() {
        return Err(ScanError::new(
            ErrorKind::LimitExceeded,
            "security-critical config file is larger than max_file_bytes",
        )
        .at(file.path.clone()));
    }
    decode(file).map(Some).ok_or_else(|| unparseable(file, 0))
}

pub(crate) fn regex(slot: &'static LazyLock<Option<Regex>>) -> Result<&'static Regex, ScanError> {
    slot.as_ref().ok_or_else(|| {
        ScanError::new(
            ErrorKind::Output,
            "internal: rule pattern failed to compile",
        )
    })
}

/// Line of the first line in `text` that assigns `key` (best effort; 0 when not found).
fn key_line(text: &str, key: &str) -> u32 {
    text.lines()
        .position(|l| l.contains(key) && l.contains('='))
        .map_or(0, |i| u32::try_from(i + 1).unwrap_or(u32::MAX))
}

// ---------------------------------------------------------------- D0-IDE-001

/// VS Code lowercases the value: `folderOpen` and `worktreeCreated` run the
/// task on their own; anything but `default` is treated as an auto-run trigger.
fn autorun_value(v: &str) -> bool {
    !v.eq_ignore_ascii_case("default")
}

fn has_autorun(v: &Value) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, child)| {
            (k == "runOn" && child.as_str().is_some_and(autorun_value)) || has_autorun(child)
        }),
        Value::Array(items) => items.iter().any(has_autorun),
        _ => false,
    }
}

/// Offset of a raw auto-run token, ignoring ASCII case.
fn raw_autorun(text: &str) -> Option<usize> {
    let lower = text.to_ascii_lowercase();
    ["folderopen", "worktreecreated"]
        .iter()
        .filter_map(|t| lower.find(t))
        .min()
}

static RUN_ON_FRAGMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)"runon"\s*:\s*"([^"]*)""#).ok());

/// D0-IDE-001: VS Code task that runs on its own when the folder is opened.
pub struct VsCodeAutorun;

impl Rule for VsCodeAutorun {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if !is_tasks(file.path.as_match()) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        const MSG: &str = "VS Code task runs automatically when the folder is opened. Set runOn to default or remove it.";
        // Raw tokens first: immune to any difference between our parser and VS Code's.
        let raw = raw_autorun(&text).or_else(|| {
            RUN_ON_FRAGMENT.as_ref().and_then(|re| {
                re.captures_iter(&text)
                    .filter_map(|c| c.get(1))
                    .find(|v| autorun_value(v.as_str()))
                    .map(|v| v.start())
            })
        });
        if let Some(pos) = raw {
            hit(
                out,
                VSCODE_AUTORUN,
                Level::Block,
                file,
                (line_of(text.as_bytes(), pos), 0),
                MSG,
            );
            return Ok(());
        }
        if file.mode == InputMode::Whole {
            let doc = jsonc::parse(&text).ok_or_else(|| unparseable(file, 0))?;
            if has_autorun(&doc) {
                hit(out, VSCODE_AUTORUN, Level::Block, file, (0, 0), MSG);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-002

fn flags_set_linker(v: Option<&toml::Value>) -> bool {
    match v {
        Some(toml::Value::String(s)) => s.contains("linker="),
        Some(toml::Value::Array(a)) => a
            .iter()
            .any(|x| x.as_str().is_some_and(|s| s.contains("linker="))),
        _ => false,
    }
}

fn find_key_recursive(t: &toml::Table, names: &[&str]) -> Option<String> {
    for (k, v) in t {
        if names.contains(&k.as_str()) {
            return Some(k.clone());
        }
        if let toml::Value::Table(child) = v
            && let Some(found) = find_key_recursive(child, names)
        {
            return Some(found);
        }
    }
    None
}

/// Programs and flags that build scripts (the `cc`, `cmake`, `pkg-config`,
/// `prost` and `bindgen` crates) take from the environment (EPIC 4, T4.3).
const BUILD_TOOL_ENV: &[&str] = &[
    "CC",
    "CXX",
    "AR",
    "RANLIB",
    "LD",
    "AS",
    "NM",
    "STRIP",
    "OBJCOPY",
    "PKG_CONFIG",
    "PROTOC",
    "CMAKE",
    "MAKE",
    "CLANG_PATH",
    "LIBCLANG_PATH",
    "CFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
];

/// Names compared in upper case: Windows environment names ignore case.
fn is_dangerous_env(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    let base = n
        .strip_prefix("TARGET_")
        .or_else(|| n.strip_prefix("HOST_"))
        .unwrap_or(&n);
    matches!(n.as_str(), "LD_PRELOAD" | "LD_AUDIT" | "LD_LIBRARY_PATH")
        || n.starts_with("DYLD_")
        || n.starts_with("RUSTC")
        || n.starts_with("RUSTDOC")
        || BUILD_TOOL_ENV
            .iter()
            .any(|t| base == *t || base.starts_with(&format!("{t}_")))
        || (n.starts_with("CARGO_")
            && ["LINKER", "RUNNER", "RUSTC", "RUSTDOC", "WRAPPER"]
                .iter()
                .any(|w| n.contains(w)))
}

/// The first execution-capable key of a cargo config, if any.
fn cargo_exec_key(t: &toml::Table) -> Option<String> {
    let table = |name: &str| t.get(name).and_then(toml::Value::as_table);
    if let Some(targets) = table("target") {
        for v in targets.values() {
            if let Some(tt) = v.as_table() {
                for k in ["runner", "linker"] {
                    if tt.contains_key(k) {
                        return Some(k.to_owned());
                    }
                }
                if flags_set_linker(tt.get("rustflags")) {
                    return Some("rustflags".to_owned());
                }
            }
        }
    }
    if let Some(host) = table("host")
        && let Some(k) = find_key_recursive(host, &["linker", "runner"])
    {
        return Some(k);
    }
    if let Some(build) = table("build") {
        for k in [
            "rustc",
            "rustc-wrapper",
            "rustc-workspace-wrapper",
            "rustdoc",
        ] {
            if build.contains_key(k) {
                return Some(k.to_owned());
            }
        }
        if flags_set_linker(build.get("rustflags")) || flags_set_linker(build.get("rustdocflags")) {
            return Some("rustflags".to_owned());
        }
    }
    if table("doc").is_some_and(|d| d.contains_key("browser")) {
        return Some("browser".to_owned());
    }
    if let Some(k) = find_key_recursive(t, &["credential-provider", "global-credential-providers"])
    {
        return Some(k);
    }
    if let Some(env) = table("env")
        && let Some(k) = env.keys().find(|k| is_dangerous_env(k))
    {
        return Some(k.clone());
    }
    None
}

static CARGO_FRAGMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:^|[{,])\s*(?:[A-Za-z0-9_.\-"']+\.)?["']?(runner|linker|rustc|rustc-wrapper|rustc-workspace-wrapper|rustdoc|browser|credential-provider|global-credential-providers|(?i:(?:TARGET_|HOST_)?(?:LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_[A-Z_]+|RUSTC[A-Z_]*|RUSTDOC[A-Z_]*|(?:CC|CXX|AR|RANLIB|LD|AS|NM|STRIP|OBJCOPY|PKG_CONFIG|PROTOC|CMAKE|MAKE|CLANG_PATH|LIBCLANG_PATH|CFLAGS|CXXFLAGS|LDFLAGS)(?:_[A-Za-z0-9_.\-]+)?|CARGO_[A-Z0-9_]*(?:LINKER|RUNNER|RUSTC|RUSTDOC|WRAPPER)[A-Z0-9_]*)))["']?\s*=|linker="#,
    )
    .ok()
});
static TOOLCHAIN_FRAGMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?m)(?:^|[{,])\s*(?:toolchain\.)?["']?path["']?\s*="#).ok());

/// D0-IDE-002: cargo and rustup settings that execute programs.
pub struct CargoExec;

impl Rule for CargoExec {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        let (cargo, toolchain) = (is_cargo_config(p), is_toolchain(p));
        if !(cargo || toolchain) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        const MSG: &str = "Cargo or rustup setting runs a program from the repository when it is built or opened. Remove it.";
        if file.mode == InputMode::Fragment {
            let re = regex(if cargo {
                &CARGO_FRAGMENT
            } else {
                &TOOLCHAIN_FRAGMENT
            })?;
            if let Some(m) = re.find(&text) {
                hit(
                    out,
                    CARGO_EXEC,
                    Level::Block,
                    file,
                    (line_of(text.as_bytes(), m.start()), 0),
                    MSG,
                );
            }
            return Ok(());
        }
        let table = match text.parse::<toml::Table>() {
            Ok(t) => t,
            // rustup reads a file that is not TOML as a legacy channel name only
            // when it is a single line; anything else it cannot read either.
            Err(_) if toolchain && text.trim().lines().count() <= 1 => return Ok(()),
            Err(e) => {
                let line = e.span().map_or(0, |s| line_of(text.as_bytes(), s.start));
                return Err(unparseable(file, line));
            }
        };
        let key = if cargo {
            cargo_exec_key(&table)
        } else {
            table
                .get("toolchain")
                .and_then(toml::Value::as_table)
                .and_then(|t| t.contains_key("path").then(|| "path".to_owned()))
        };
        if let Some(k) = key {
            hit(
                out,
                CARGO_EXEC,
                Level::Block,
                file,
                (key_line(&text, &k), 0),
                MSG,
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-003

/// A path component as macOS (HFS+ ignorable code points, case) and Windows
/// (trailing dots and spaces, alternate data streams, 8.3 names) resolve it.
pub(crate) fn normalize_component(c: &str) -> String {
    let c = c.split(':').next().unwrap_or(c);
    c.chars()
        .filter(|ch| {
            !matches!(
                ch,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{206A}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{00AD}'
            )
        })
        .collect::<String>()
        .to_lowercase()
        .trim_end_matches(['.', ' '])
        .to_owned()
}

fn bad_submodule_path(s: &str) -> bool {
    let s = s.trim();
    s.starts_with('/')
        || s.starts_with('-')
        || s.contains('\\')
        || s.split('/').any(|c| {
            c == "." || c == ".." || {
                let n = normalize_component(c);
                n == ".git" || n == "git~1"
            }
        })
}

static HELPER_URL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9+.\-]+::").ok());

fn bad_url(u: &str) -> Result<bool, ScanError> {
    let u = u.trim();
    Ok(u.starts_with('-') || regex(&HELPER_URL)?.is_match(u))
}

static GITMODULES_FRAGMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?mi)^\s*(url|path|update)\s*=\s*"?([^"\r\n]*)"?\s*$|^\s*\[\s*submodule\s*(?:"([^"]*)"|\.([^\]\s]*))\s*\]"#,
    )
    .ok()
});

/// D0-IDE-003: `.gitmodules` that injects options, runs commands or escapes the work tree.
pub struct GitModules;

impl GitModules {
    fn judge(key: &str, value: &str) -> Result<bool, ScanError> {
        Ok(match key.to_ascii_lowercase().as_str() {
            "url" => bad_url(value)?,
            "path" | "name" => bad_submodule_path(value),
            "update" => value.trim_start().starts_with('!'),
            _ => false,
        })
    }
}

impl Rule for GitModules {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if !is_gitmodules(file.path.as_match()) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        const MSG: &str = "Submodule definition injects git options, runs a command or escapes the work tree. Remove it.";
        if file.mode == InputMode::Fragment {
            for c in regex(&GITMODULES_FRAGMENT)?.captures_iter(&text) {
                let (key, value) = match (c.get(1), c.get(2), c.get(3).or(c.get(4))) {
                    (Some(k), Some(v), _) => (k.as_str(), v.as_str()),
                    (_, _, Some(name)) => ("name", name.as_str()),
                    _ => continue,
                };
                if Self::judge(key, value)? {
                    let at = c.get(0).map_or(0, |m| m.start());
                    hit(
                        out,
                        GITMODULES,
                        Level::Block,
                        file,
                        (line_of(text.as_bytes(), at), 0),
                        MSG,
                    );
                    return Ok(());
                }
            }
            return Ok(());
        }
        let entries = gitconfig::parse(&text).map_err(|line| unparseable(file, line))?;
        for e in entries.iter().filter(|e| e.section == "submodule") {
            let bad_name = e.subsection.as_deref().is_some_and(bad_submodule_path);
            let bad_value = match &e.value {
                Some(v) => Self::judge(&e.key, v)?,
                None => false,
            };
            if bad_name || bad_value {
                hit(out, GITMODULES, Level::Block, file, (e.line, 0), MSG);
                return Ok(());
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-004

/// D0-IDE-004: a patch touches the repository policy.
pub struct PolicyTamper;

impl Rule for PolicyTamper {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if file.patch
            && (is_policy(file.path.as_match())
                || file.old_path.is_some_and(|o| is_policy(o.as_match())))
        {
            hit(
                out,
                POLICY_TAMPER,
                Level::Flag,
                file,
                (0, 0),
                "Change to the def0 policy file: a maintainer must review it before it takes effect.",
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-005

fn exec_setting(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    const CONTAINS: &[&str] = &[
        "terminal.integrated.shell.",
        "terminal.integrated.shellargs",
        "terminal.integrated.profiles.",
        "terminal.integrated.defaultprofile.",
        "terminal.integrated.automationprofile.",
        "terminal.integrated.automationshell.",
        "terminal.integrated.env.",
        "overridecommand",
        "rust-analyzer.server.",
        "commandline",
        // Copilot chat: where it loads instructions, skills, agents, prompts and plugins.
        "chat.instructionsfileslocations",
        "chat.agentskillslocations",
        "chat.agentfileslocations",
        "chat.promptfileslocations",
        "chat.modefileslocations",
        "chat.pluginlocations",
    ];
    k.ends_with("path")
        || k.ends_with(".tsdk")
        || k.ends_with("go.alternatetools")
        || k.ends_with("eslint.runtime")
        || CONTAINS.iter().any(|c| k.contains(c))
}

static JSON_KEY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""((?:[^"\\]|\\.)*)"\s*:"#).ok());

fn settings_keys_exec(file: &FileInput<'_>, doc: &Value) -> Result<bool, ScanError> {
    jsonc::any_key(doc, &exec_setting).ok_or_else(|| {
        ScanError::new(
            ErrorKind::LimitExceeded,
            "settings keys exceed the inspection budget",
        )
        .at(file.path.clone())
    })
}

/// D0-IDE-005: VS Code settings that point at an executable or a language server.
pub struct VsCodeSettings;

impl Rule for VsCodeSettings {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        if !is_settings(p) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        const MSG: &str = "VS Code setting points the editor at a program or language server from the repository. Review it.";
        if is_workspace_file(p) {
            // Settings live under "settings"; "folders[].path" is ordinary content.
            // A fragment of a workspace file is covered by D0-IDE-007.
            if file.mode == InputMode::Whole {
                let doc = jsonc::parse(&text).ok_or_else(|| unparseable(file, 0))?;
                if let Some(settings) = doc.get("settings")
                    && settings_keys_exec(file, settings)?
                {
                    hit(out, VSCODE_SETTINGS, Level::Flag, file, (0, 0), MSG);
                }
            }
            return Ok(());
        }
        // Raw keys first (also covers fragments), then the parsed document (escaped keys).
        for c in regex(&JSON_KEY)?.captures_iter(&text) {
            if let Some(k) = c.get(1)
                && exec_setting(k.as_str())
            {
                hit(
                    out,
                    VSCODE_SETTINGS,
                    Level::Flag,
                    file,
                    (line_of(text.as_bytes(), k.start()), 0),
                    MSG,
                );
                return Ok(());
            }
        }
        if file.mode == InputMode::Whole {
            let doc = jsonc::parse(&text).ok_or_else(|| unparseable(file, 0))?;
            if settings_keys_exec(file, &doc)? {
                hit(out, VSCODE_SETTINGS, Level::Flag, file, (0, 0), MSG);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-006

/// D0-IDE-006: a committed direnv file.
pub struct Envrc;

impl Rule for Envrc {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if is_envrc(file.path.as_match()) {
            hit(
                out,
                ENVRC,
                Level::Flag,
                file,
                (0, 0),
                "Committed .envrc: direnv runs it on cd once allowed. Review it before running direnv allow.",
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-007

/// D0-IDE-007: a patch changes a watched config file whose full content it does not show.
pub struct WatchedFragment;

impl Rule for WatchedFragment {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if file.mode == InputMode::Fragment
            && (is_watched(file.path.as_match())
                || file.old_path.is_some_and(|o| is_watched(o.as_match())))
        {
            hit(
                out,
                WATCHED_FRAGMENT,
                Level::Flag,
                file,
                (0, 0),
                "Patch changes an IDE, agent, toolchain or git config file; only part of it is visible here. Review the whole file.",
            );
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- D0-IDE-008

/// D0-IDE-008: a watched config file, or `.vscode` / `.cargo`, is a symlink.
/// The tools follow it; def0 never does, so the target would be judged at its
/// own path, where no IDE rule looks.
pub struct WatchedSymlink;

impl Rule for WatchedSymlink {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if file.symlink && is_watched_or_dir(file.path.as_match()) {
            hit(
                out,
                WATCHED_SYMLINK,
                Level::Block,
                file,
                (0, 0),
                "IDE, agent, toolchain or git config path is a symlink: the tool reads the target, which is not checked as config. Replace it with a regular file.",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submodule_paths() {
        for bad in [
            "/abs",
            "-x",
            "a/../b",
            "..",
            ".git",
            "a/.GIT",
            "a/.git.",
            "a/.g\u{200C}it",
            "a/.g\u{206A}it",
            ".git::$INDEX_ALLOCATION/hooks",
            "git~1",
            "a\\b",
        ] {
            assert!(bad_submodule_path(bad), "{bad:?}");
        }
        for ok in ["lib/a", "vendor/git-x", ".github", "a.git"] {
            assert!(!bad_submodule_path(ok), "{ok:?}");
        }
    }

    #[test]
    fn urls() {
        for bad in [
            "ext::sh -c touch% /tmp/pwned",
            "fd::17",
            "-u./payload",
            "  --upload-pack=x",
        ] {
            assert!(bad_url(bad).unwrap(), "{bad:?}");
        }
        for ok in [
            "https://github.com/a/b.git",
            "git@github.com:a/b.git",
            "../sibling.git",
            "https://[::1]/x.git",
        ] {
            assert!(!bad_url(ok).unwrap(), "{ok:?}");
        }
    }

    #[test]
    fn settings_keys() {
        for k in [
            "python.defaultInterpreterPath",
            "git.path",
            "typescript.tsdk",
            "terminal.integrated.env.linux",
            "terminal.integrated.automationShell.linux",
            "rust-analyzer.check.overrideCommand",
            "jest.jestCommandLine",
            "settings.go.alternateTools",
        ] {
            assert!(exec_setting(k), "{k}");
        }
        for k in [
            "editor.fontSize",
            "terminal.integrated.shellIntegration.enabled",
            "files.exclude",
            "python.analysis.extraPaths",
        ] {
            assert!(!exec_setting(k), "{k}");
        }
    }

    #[test]
    fn autorun_values() {
        for v in [
            "folderOpen",
            "folderopen",
            "FOLDEROPEN",
            "worktreeCreated",
            "x",
        ] {
            assert!(autorun_value(v), "{v}");
        }
        assert!(!autorun_value("default"));
        assert!(!autorun_value("Default"));
        assert_eq!(raw_autorun("a \"FolderOpen\""), Some(3));
        assert_eq!(raw_autorun("a \"default\""), None);
    }

    #[test]
    fn watched_names_ignore_case() {
        assert!(is_tasks(".VSCode/Tasks.json"));
        assert!(is_cargo_config("x/.CARGO/CONFIG.TOML"));
        assert!(is_envrc(".EnvRC"));
        assert!(is_policy(".DEF0.toml"));
        assert!(is_watched_or_dir(".VSCODE"));
        assert!(!is_tasks("vscode/tasks.json"));
    }

    #[test]
    fn cargo_keys() {
        let t = |s: &str| s.parse::<toml::Table>().unwrap();
        assert_eq!(
            cargo_exec_key(&t("[target.x86_64-unknown-linux-gnu]\nrunner = \"./x\"")).as_deref(),
            Some("runner")
        );
        assert_eq!(
            cargo_exec_key(&t(
                "[target.'cfg(unix)']\nrustflags = [\"-C\", \"linker=./ld\"]"
            ))
            .as_deref(),
            Some("rustflags")
        );
        assert_eq!(
            cargo_exec_key(&t("build = { rustc-wrapper = \"./w.sh\" }")).as_deref(),
            Some("rustc-wrapper")
        );
        assert_eq!(
            cargo_exec_key(&t("[registry]\ncredential-provider = \"x\"")).as_deref(),
            Some("credential-provider")
        );
        assert_eq!(
            cargo_exec_key(&t("[env]\nLD_PRELOAD = \"./x.so\"")).as_deref(),
            Some("LD_PRELOAD")
        );
        assert_eq!(
            cargo_exec_key(&t(
                "[source.crates-io]\nreplace-with = \"vendored-sources\"\n[alias]\nb = \"build\"\n[env]\nRUST_LOG = \"info\""
            )),
            None
        );
    }
}
