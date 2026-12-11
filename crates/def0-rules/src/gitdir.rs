//! D0-IDE-009 (SPEC §14, T4.7): git configuration and hooks inside a `.git`
//! directory that make git run a command.
//!
//! `scan` does not walk the root `.git` (SPEC §7), so this rule judges what an
//! agent is about to write there (the Claude Code hook, SPEC §15), nested
//! repositories in a scanned tree, and patches that carry such paths (git
//! refuses them; a tool that applies a patch without git would not).

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};

use crate::ide::{body, normalize_component, unparseable};
use crate::{gitconfig, hit};

const GIT_EXEC: RuleId = RuleId::from_static("D0-IDE-009");

#[derive(Debug, PartialEq, Eq)]
enum GitFile {
    Config,
    Hook,
}

/// What a path is inside the last `.git` directory it names, compared as
/// macOS and Windows resolve names (case, ignorable code points, trailing dots).
fn classify(path: &str) -> Option<GitFile> {
    let comps: Vec<String> = path.split('/').map(normalize_component).collect();
    let at = comps.iter().rposition(|c| c == ".git" || c == "git~1")?;
    let rest = &comps[at + 1..];
    let is_config = |c: &str| c == "config" || c == "config.worktree";
    match rest {
        [one] if is_config(one) => Some(GitFile::Config),
        [first, _, last] if first == "worktrees" && is_config(last) => Some(GitFile::Config),
        [first, .., last] if first == "modules" && rest.len() >= 3 && is_config(last) => {
            Some(GitFile::Config)
        }
        [first, .., last] if first == "hooks" && rest.len() >= 2 && !last.ends_with(".sample") => {
            Some(GitFile::Hook)
        }
        _ => None,
    }
}

/// Values git reads as booleans (`git_parse_maybe_bool`), plus integers.
fn is_bool(v: &str) -> bool {
    let v = v.trim();
    v.is_empty()
        || ["true", "false", "yes", "no", "on", "off"]
            .iter()
            .any(|b| v.eq_ignore_ascii_case(b))
        || v.parse::<i64>().is_ok()
}

/// True when `section.[subsection.]key = value` makes git run a command or
/// load a configuration no rule sees.
fn runs_command(section: &str, sub: Option<&str>, key: &str, value: Option<&str>) -> bool {
    let v = value.unwrap_or("");
    let has_sub = sub.is_some();
    match (section, key) {
        ("core", "fsmonitor") => value.is_some_and(|v| !is_bool(v)),
        (
            "core",
            "hookspath"
            | "sshcommand"
            | "pager"
            | "editor"
            | "askpass"
            | "gitproxy"
            | "alternaterefscommand",
        )
        | ("credential", "helper")
        | ("diff", "external")
        | ("diff", "textconv" | "command")
        | ("filter", "clean" | "smudge" | "process")
        | ("merge", "driver")
        | ("mergetool" | "difftool", "cmd" | "path")
        | ("gpg", "program" | "defaultkeycommand")
        | ("sequence", "editor")
        | ("interactive", "difffilter")
        | ("uploadpack", "packobjectshook")
        | ("remote", "uploadpack" | "receivepack")
        | ("include" | "includeif", "path")
        | ("hook", "command")
        | ("trailer", "command" | "cmd")
        | ("browser" | "man", "cmd" | "path")
        | ("sendemail", "sendmailcmd" | "smtpserver") => {
            // `diff.external` and friends need a value to run anything; a
            // bare key is still refused for the ones that take a program.
            !(section == "sendemail" && key == "smtpserver" && !v.trim_start().starts_with('/'))
        }
        // `pager.<cmd> = false` turns the pager off; any other word is a program.
        ("pager", _) => value.is_some_and(|v| !is_bool(v)),
        ("alias", _) => v.trim_start().starts_with('!'),
        ("submodule", "update") => has_sub && v.trim_start().starts_with('!'),
        ("protocol", "allow") => {
            let v = v.trim();
            match sub.map(str::to_ascii_lowercase).as_deref() {
                None => v.eq_ignore_ascii_case("always"),
                Some("ext" | "fd") => !v.eq_ignore_ascii_case("never"),
                Some(_) => false,
            }
        }
        _ => false,
    }
}

/// D0-IDE-009: a git config key or hook that runs a command.
pub struct GitDirExec;

impl Rule for GitDirExec {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let Some(kind) = classify(file.path.as_match()) else {
            return Ok(());
        };
        const HOOK: &str = "A git hook runs a command on commit, checkout or push. Remove it.";
        const CONFIG: &str =
            "git configuration that runs a command or loads another configuration. Remove it.";
        // A hook is a command, whatever it holds; a symlink is not followed,
        // and a patch fragment of either file cannot be judged in context.
        if kind == GitFile::Hook || file.symlink || file.mode == InputMode::Fragment {
            let msg = if kind == GitFile::Hook { HOOK } else { CONFIG };
            hit(out, GIT_EXEC, Level::Block, file, (1, 0), msg);
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        let entries = gitconfig::parse(&text).map_err(|line| unparseable(file, line))?;
        if let Some(e) = entries.iter().find(|e| {
            runs_command(
                &e.section,
                e.subsection.as_deref(),
                &e.key,
                e.value.as_deref(),
            )
        }) {
            hit(out, GIT_EXEC, Level::Block, file, (e.line, 0), CONFIG);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_paths_inside_git_dirs() {
        for (p, want) in [
            (".git/config", Some(GitFile::Config)),
            (".GIT/Config", Some(GitFile::Config)),
            (".git./config", Some(GitFile::Config)),
            ("git~1/config", Some(GitFile::Config)),
            ("sub/.git/config.worktree", Some(GitFile::Config)),
            (".git/worktrees/w/config.worktree", Some(GitFile::Config)),
            (".git/modules/a/b/config", Some(GitFile::Config)),
            (".git/hooks/pre-commit", Some(GitFile::Hook)),
            (".git/hooks/sub/x", Some(GitFile::Hook)),
            (".git/hooks/pre-commit.sample", None),
            (".git/description", None),
            (".git/modules/config", None),
            ("config", None),
            ("src/config", None),
            (".github/config", None),
        ] {
            assert_eq!(classify(p), want, "{p}");
        }
    }

    #[test]
    fn command_keys() {
        for (s, sub, k, v) in [
            ("core", None, "fsmonitor", Some("./x")),
            ("core", None, "hookspath", Some("h")),
            ("core", None, "sshcommand", Some("ssh -o ProxyCommand=x")),
            ("credential", Some("https://h"), "helper", Some("!x")),
            ("filter", Some("lfs"), "smudge", Some("x")),
            ("alias", None, "st", Some("!sh -c x")),
            ("alias", None, "st", Some("  !x")),
            ("submodule", Some("a"), "update", Some("!x")),
            ("protocol", Some("ext"), "allow", Some("user")),
            ("protocol", None, "allow", Some("always")),
            ("include", None, "path", Some("../x")),
            ("includeif", Some("gitdir:/"), "path", Some("x")),
            ("hook", Some("h"), "command", Some("x")),
            ("pager", None, "log", Some("x")),
            ("sendemail", None, "smtpserver", Some("/usr/bin/x")),
        ] {
            assert!(runs_command(s, sub, k, v), "{s}.{k}");
        }
        for (s, sub, k, v) in [
            ("core", None, "fsmonitor", Some("true")),
            ("core", None, "fsmonitor", Some("FALSE")),
            ("core", None, "fsmonitor", None),
            ("core", None, "fsmonitor", Some("0")),
            ("pager", None, "log", Some("false")),
            ("core", None, "bare", Some("false")),
            ("alias", None, "st", Some("status")),
            ("protocol", Some("ext"), "allow", Some("never")),
            ("protocol", Some("https"), "allow", Some("always")),
            ("protocol", None, "allow", Some("user")),
            ("remote", Some("origin"), "url", Some("https://h/r.git")),
            ("submodule", Some("a"), "update", Some("rebase")),
            ("sendemail", None, "smtpserver", Some("smtp.example.org")),
        ] {
            assert!(!runs_command(s, sub, k, v), "{s}.{k}");
        }
    }
}
