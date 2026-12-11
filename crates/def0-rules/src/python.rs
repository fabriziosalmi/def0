//! Python supply chain, EPIC 4 T4.1 (SPEC §14):
//! D0-SUP-001 (BLOCK) code Python runs on its own that executes hidden or
//! downloaded code; D0-SUP-002 (FLAG) install sources and hooks to review.

use std::sync::LazyLock;

use def0_core::engine::{FileInput, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};
use regex::Regex;

use crate::hit;
use crate::ide::{body, regex};
use crate::text::{basename_lower, line_of};

const PY_EXEC: RuleId = RuleId::from_static("D0-SUP-001");
const PY_REVIEW: RuleId = RuleId::from_static("D0-SUP-002");

const EXEC_MSG: &str = "Python that runs on its own (a .pth import line, or exec of decoded or downloaded data in setup.py, conftest.py or a customize module). Remove it.";
const REVIEW_MSG: &str = "Python install source or hook to review: an in-tree build backend, an extra or plain-HTTP package index, a VCS or URL requirement, or a customize module.";

/// A call to `exec`, `eval` or `compile` that is not a method (`re.compile(`).
static EXEC_CALL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)(^|[^.\w])(exec|eval|compile)\s*\(").ok());
/// Decoding, decompressing, unmarshalling or downloading.
static HIDDEN_SOURCE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(b64decode|b32decode|b85decode|a85decode|b16decode|decodebytes|decodestring",
        r"|fromhex|unhexlify|decompress|urlopen|urlretrieve)\b",
        r"|\b(marshal|pickle)\.loads\b|\bcodecs\.decode\b",
        r"|\b(requests|httpx)\.(get|post|request)\b|\burllib\.request\b",
        r#"|__import__\(\s*['"](base64|zlib|marshal|codecs|binascii|lzma|bz2|gzip|urllib|pickle)"#,
    ))
    .ok()
});
static BACKEND_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?m)["']?backend-path["']?\s*="#).ok());
/// pip options and config keys that add or weaken an index, and requirements
/// that install from a VCS or a URL instead of the index.
static PIP_SOURCE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?im)^\s*(--extra-index-url|--trusted-host|extra-index-url|trusted-host)\b",
        r"|^\s*(-i|--index-url|index-url)\s*[=\s]\s*http://",
        r"|^\s*(-e\s+|--editable\s+)?(git|hg|svn|bzr)\+",
        r"|@\s*(git|hg|svn|bzr)\+",
        r"|^\s*(-e\s+|--editable\s+)?https?://|@\s*https?://",
    ))
    .ok()
});
/// A plain-HTTP or VCS source in a Python lockfile.
static LOCK_SOURCE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)["'=\s]http://|\bgit\s*=\s*["']|["'](git|hg)\+"#).ok());

/// The line boundaries of Python's `str.splitlines()`.
fn is_py_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\u{0b}'
            | '\u{0c}'
            | '\u{1c}'
            | '\u{1d}'
            | '\u{1e}'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

fn is_requirements(p: &str) -> bool {
    let name = basename_lower(p);
    let in_dir = p
        .to_ascii_lowercase()
        .split('/')
        .rev()
        .nth(1)
        .is_some_and(|d| d.starts_with("requirements"));
    (name.ends_with(".txt") || name.ends_with(".in"))
        && (name.starts_with("requirements")
            || name.ends_with("requirements.txt")
            || name.starts_with("constraints")
            || in_dir)
}

/// D0-SUP-001 and D0-SUP-002.
pub struct PySupply;

impl Rule for PySupply {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        let name = basename_lower(p);
        let pth = name.ends_with(".pth") && name.len() > 4;
        let auto = matches!(
            name.as_str(),
            "setup.py" | "conftest.py" | "sitecustomize.py" | "usercustomize.py"
        );
        let customize = matches!(name.as_str(), "sitecustomize.py" | "usercustomize.py");
        let pyproject = name == "pyproject.toml";
        let pip = is_requirements(p) || matches!(name.as_str(), "pip.conf" | "pip.ini");
        let lock = matches!(name.as_str(), "uv.lock" | "poetry.lock" | "pdm.lock");
        if !(pth || auto || pyproject || pip || lock) {
            return Ok(());
        }
        if lock && file.content.is_none() {
            // Above the size cap: D0-BYTE-008, not an error.
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        let at = |offset: usize| (line_of(text.as_bytes(), offset), 0);
        if pth {
            // Python 3.15 decodes with `utf-8-sig`, splits with `splitlines()`
            // and strips each line; older versions do neither. A line any of
            // them runs counts.
            let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
            let skip = text.len() - body.len();
            let mut offset = 0;
            for line in body.split(is_py_line_break) {
                let l = line.trim_start();
                if l.starts_with("import ") || l.starts_with("import\t") {
                    hit(
                        out,
                        PY_EXEC,
                        Level::Block,
                        file,
                        at(skip + offset),
                        EXEC_MSG,
                    );
                    return Ok(());
                }
                offset += line.len()
                    + body[offset + line.len()..]
                        .chars()
                        .next()
                        .map_or(0, char::len_utf8);
            }
            return Ok(());
        }
        if auto
            && let Some(m) = regex(&EXEC_CALL)?.find(&text)
            && regex(&HIDDEN_SOURCE)?.is_match(&text)
        {
            hit(out, PY_EXEC, Level::Block, file, at(m.start()), EXEC_MSG);
            return Ok(());
        }
        let review = if customize {
            Some(0)
        } else if pyproject {
            regex(&BACKEND_PATH)?.find(&text).map(|m| m.start())
        } else if pip {
            regex(&PIP_SOURCE)?.find(&text).map(|m| m.start())
        } else if lock {
            regex(&LOCK_SOURCE)?.find(&text).map(|m| m.start())
        } else {
            None
        };
        if let Some(o) = review {
            hit(out, PY_REVIEW, Level::Flag, file, at(o), REVIEW_MSG);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_calls() {
        let r = regex(&EXEC_CALL).unwrap();
        for s in ["exec(x)", "  eval (y)", "x = compile(s, 'f', 'exec')"] {
            assert!(r.is_match(s), "{s}");
        }
        for s in ["re.compile(p)", "self.eval(x)", "executor(x)", "my_exec(x)"] {
            assert!(!r.is_match(s), "{s}");
        }
    }

    #[test]
    fn pip_sources() {
        let r = regex(&PIP_SOURCE).unwrap();
        for s in [
            "--extra-index-url https://x.example/simple",
            "-i http://x.example/simple",
            "trusted-host = x.example",
            "git+https://github.com/a/b.git",
            "-e git+https://github.com/a/b.git#egg=b",
            "b @ git+https://github.com/a/b.git",
            "b @ https://x.example/b-1.0.whl",
        ] {
            assert!(r.is_match(s), "{s}");
        }
        for s in [
            "requests==2.32.0",
            "-i https://pypi.org/simple",
            "-r base.txt",
            "# see https://x.example",
            "-e .",
        ] {
            assert!(!r.is_match(s), "{s}");
        }
    }

    #[test]
    fn requirement_names() {
        for p in [
            "requirements.txt",
            "requirements-dev.txt",
            "dev-requirements.txt",
            "requirements/base.txt",
            "requirements.in",
            "constraints.txt",
        ] {
            assert!(is_requirements(p), "{p}");
        }
        for p in ["README.txt", "notes.in", "src/requirements.py"] {
            assert!(!is_requirements(p), "{p}");
        }
    }
}
