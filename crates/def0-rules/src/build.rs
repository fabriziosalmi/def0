//! Build-time code in Go and Rust, EPIC 4 T4.2 and T4.3 (SPEC §14):
//! D0-SUP-003 (FLAG) `go:generate` lines that run a shell, a downloader or a
//! remote module, and `replace` directives to another module;
//! D0-SUP-004 (FLAG) a `build.rs` that starts a shell or a downloader, or
//! opens network connections (git for a version stamp is ordinary, D-023).

use std::sync::LazyLock;

use def0_core::engine::{FileInput, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};
use regex::Regex;

use crate::hit;
use crate::ide::{body, regex};
use crate::text::{basename_lower, extension, line_of};

const GO_REVIEW: RuleId = RuleId::from_static("D0-SUP-003");
const RUST_REVIEW: RuleId = RuleId::from_static("D0-SUP-004");

const GO_MSG: &str = "go:generate runs a shell, a downloader or a remote module, or go.mod replaces a module with another one. Review it before running go generate or building.";
const RUST_MSG: &str = "build.rs starts a shell or a downloader, or opens network connections. Review it before building.";

/// `//go:generate` (only at the start of a line, as the go tool reads it)
/// whose command, or `-command` alias, is a shell or a downloader, or that
/// runs a module fetched by version.
static GO_GENERATE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?m)^//go:generate\s+(-command\s+\S+\s+)?(\S+=\S*\s+)*",
        r"(\S*/)?(sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh|curl|wget)\b",
        r"|(?m)^//go:generate\s.*\bgo\s+run\s+\S+@\S+",
    ))
    .ok()
});
static BUILD_RS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"Command::new\(\s*r?#*"(\S*/)?(sh|bash|zsh|dash|ksh|cmd|cmd\.exe|powershell|pwsh|curl|wget)(\.exe)?""#,
        r"|\bstd::net\b|\bTcpStream\b|\bUdpSocket\b|\breqwest\b|\bureq\b|\bcurl::|\bhyper::",
        r"|\battohttpc\b|\bminreq\b",
    ))
    .ok()
});

/// First `replace` in `go.mod` or `go.work` whose target is another module
/// path (a local directory or the same module at another version is fine).
fn go_replace(text: &str) -> Option<usize> {
    let mut offset = 0;
    let mut in_block = false;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let code = line.split("//").next().unwrap_or("").trim();
        let rest = if let Some(r) = code.strip_prefix("replace") {
            let r = r.trim_start();
            if r.starts_with('(') {
                in_block = true;
                continue;
            }
            r
        } else if in_block {
            if code.starts_with(')') {
                in_block = false;
                continue;
            }
            code
        } else {
            continue;
        };
        let Some((left, right)) = rest.split_once("=>") else {
            continue;
        };
        let from = left
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        let to = right
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches('"');
        let local = to.starts_with("./")
            || to.starts_with("../")
            || to.starts_with('/')
            || to.starts_with(".\\")
            || to.starts_with("..\\")
            || to.get(1..3) == Some(":\\");
        if !to.is_empty() && !local && to != from {
            return Some(start);
        }
    }
    None
}

/// D0-SUP-003 and D0-SUP-004.
pub struct BuildCode;

impl Rule for BuildCode {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        let name = basename_lower(p);
        let go_src = extension(p).as_deref() == Some("go");
        let go_mod = name == "go.mod" || name == "go.work";
        let build_rs = name == "build.rs";
        if !(go_src || go_mod || build_rs) {
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        let at = |o: usize| (line_of(text.as_bytes(), o), 0);
        if go_src && let Some(m) = regex(&GO_GENERATE)?.find(&text) {
            hit(out, GO_REVIEW, Level::Flag, file, at(m.start()), GO_MSG);
        }
        if go_mod && let Some(o) = go_replace(&text) {
            hit(out, GO_REVIEW, Level::Flag, file, at(o), GO_MSG);
        }
        if build_rs && let Some(m) = regex(&BUILD_RS)?.find(&text) {
            hit(out, RUST_REVIEW, Level::Flag, file, at(m.start()), RUST_MSG);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_lines() {
        let r = regex(&GO_GENERATE).unwrap();
        for s in [
            "//go:generate sh -c ./x",
            "//go:generate /bin/bash gen.sh",
            "//go:generate -command fetch curl -sO",
            "//go:generate GOOS=linux sh x.sh",
            "//go:generate go run example.com/tool@v1.2.3 -o x",
        ] {
            assert!(r.is_match(s), "{s}");
        }
        for s in [
            "//go:generate stringer -type=Kind",
            "//go:generate go run ./internal/gen",
            "// go:generate sh x.sh",
            "\t//go:generate sh x.sh",
            "//go:generate mockgen -source=shell.go",
        ] {
            assert!(!r.is_match(s), "{s}");
        }
    }

    #[test]
    fn replaces() {
        for s in [
            "module a\nreplace example.com/x => example.org/y v1.0.0\n",
            "module a\nreplace (\n\texample.com/x v1.0.0 => evil.example/x v1.0.0\n)\n",
        ] {
            assert!(go_replace(s).is_some(), "{s}");
        }
        for s in [
            "module a\nreplace example.com/x => ../x\n",
            "module a\nreplace example.com/x => example.com/x v1.2.4\n",
            "module a\nrequire example.com/x v1.0.0\n",
            "module a\nreplace (\n\texample.com/x => ./vendor/x\n)\n",
        ] {
            assert!(go_replace(s).is_none(), "{s}");
        }
    }
}
