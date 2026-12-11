//! `code-safe`: open a folder in an editor only after a passing scan
//! (SPEC §17.4, D-037).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use def0_core::{ErrorKind, ScanError};

fn err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Input, detail)
}

/// The editor to run: `--editor` (an absolute path to a file), else `code`
/// in an absolute directory of `path_env`.
///
/// # Errors
/// ERROR when the editor is not an absolute path to a file, or no `code` is
/// found.
pub fn find_editor(
    editor: Option<&Path>,
    path_env: Option<OsString>,
) -> Result<PathBuf, ScanError> {
    if let Some(e) = editor {
        if !e.is_absolute() || !e.is_file() {
            return Err(err("--editor is not an absolute path to a file"));
        }
        return Ok(e.to_path_buf());
    }
    let path_env = path_env.unwrap_or_default();
    std::env::split_paths(&path_env)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("code"))
        .find(|p| p.is_file())
        .ok_or_else(|| err("no editor: `code` is not on PATH and --editor is not set"))
}

/// Runs `editor -- dir` and waits for it.
///
/// # Errors
/// ERROR when the editor cannot start or exits non-zero.
pub fn open(editor: &Path, dir: &Path) -> Result<(), ScanError> {
    let status = Command::new(editor)
        .arg("--")
        .arg(dir)
        .stdin(Stdio::null())
        // stdout carries def0's report.
        .stdout(Stdio::null())
        .status()
        .map_err(|_| err("the editor cannot start"))?;
    if status.success() {
        Ok(())
    } else {
        Err(err("the editor exited with an error"))
    }
}
