//! Safe walker (SPEC §7): never follows symlinks, never opens special files,
//! fails closed on escapes, non-UTF-8 names and limit overruns.

use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::model::{ErrorKind, SafePath, ScanError};
use crate::policy::Limits;

/// A regular file, or a symlink that stays inside the root, found under the scan root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path relative to the root, `/`-separated.
    pub rel: SafePath,
    /// Absolute path, for opening the file. Never printed.
    pub abs: PathBuf,
    /// Size from the directory entry (not followed).
    pub size: u64,
    /// An in-tree symlink: listed so rules can judge its path, never followed or read.
    pub symlink: bool,
}

fn err(kind: ErrorKind, detail: &'static str, rel: &str) -> ScanError {
    let shown = if rel.is_empty() { "." } else { rel };
    ScanError::new(kind, detail).at(SafePath::new(shown))
}

/// The folder's own git directory (SPEC §17.2, §17.4): `Ok(None)` when
/// `root/.git` does not exist, `Ok(Some(path))` when it is a directory with
/// no `commondir`.
///
/// # Errors
/// ERROR when `.git` is a file (a `gitdir:` link), a symlink or anything
/// else, or names another git directory through `commondir`: git would read
/// a configuration and objects outside the folder.
pub fn own_git_dir(root: &Path) -> Result<Option<PathBuf>, ScanError> {
    let git = root.join(".git");
    let at = |kind, detail| ScanError::new(kind, detail).at(SafePath::new(".git"));
    let meta = match fs::symlink_metadata(&git) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(at(ErrorKind::Io, "cannot stat .git")),
    };
    if !meta.is_dir() {
        return Err(at(
            ErrorKind::Input,
            ".git is not a directory: def0 does not follow a gitdir file or a symlink",
        ));
    }
    if fs::symlink_metadata(git.join("commondir")).is_ok() {
        return Err(at(
            ErrorKind::Input,
            ".git names another git directory (commondir): def0 does not follow it",
        ));
    }
    Ok(Some(git))
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

/// True when the symlink at `link` (relative path `rel`) points outside `root`
/// or into the root `.git` directory, which the walker does not scan.
fn symlink_escapes(root: &Path, link: &Path, rel: &str) -> Result<bool, ScanError> {
    let target = fs::read_link(link).map_err(|_| err(ErrorKind::Io, "cannot read symlink", rel))?;
    if target.is_absolute() {
        return Ok(true);
    }
    // Lexical check first: it holds even when the target does not exist.
    let mut stack: Vec<&OsStr> = Path::new(rel)
        .parent()
        .map(|p| p.components().map(Component::as_os_str).collect())
        .unwrap_or_default();
    for c in target.components() {
        match c {
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Ok(true);
                }
            }
            Component::Normal(part) => stack.push(part),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return Ok(true),
        }
    }
    if stack.first().is_some_and(|first| *first == ".git") {
        return Ok(true);
    }
    // Then the resolved check, which also catches escapes through other symlinks.
    match fs::canonicalize(link) {
        Ok(resolved) => Ok(!resolved.starts_with(root) || resolved.starts_with(root.join(".git"))),
        // Dangling but lexically inside: nothing to read, nothing escapes.
        Err(_) => Ok(false),
    }
}

/// Walks `root` and returns its regular files, sorted by relative path.
///
/// # Errors
/// Fail-closed: the first symlink escape, special file, non-UTF-8 name,
/// I/O error or limit overrun aborts the walk.
pub fn walk(root: &Path, limits: &Limits) -> Result<Vec<Entry>, ScanError> {
    let root = fs::canonicalize(root)
        .map_err(|_| ScanError::new(ErrorKind::Io, "cannot resolve scan root"))?;
    if !fs::metadata(&root).map(|m| m.is_dir()).unwrap_or(false) {
        return Err(ScanError::new(
            ErrorKind::Io,
            "scan root is not a directory",
        ));
    }

    let mut files = Vec::new();
    let mut entries: u64 = 0;
    // (absolute dir, relative dir, depth)
    let mut stack: Vec<(PathBuf, String, u32)> = vec![(root.clone(), String::new(), 0)];
    while let Some((dir, rel_dir, depth)) = stack.pop() {
        let read = fs::read_dir(&dir)
            .map_err(|_| err(ErrorKind::Io, "cannot read directory", &rel_dir))?;
        let mut children = Vec::new();
        for item in read {
            let item =
                item.map_err(|_| err(ErrorKind::Io, "cannot read directory entry", &rel_dir))?;
            if !(depth == 0 && item.file_name() == ".git") {
                // Every entry counts, so symlinks and empty directories cannot flood the walk.
                entries += 1;
                if entries > limits.max_entries {
                    return Err(err(
                        ErrorKind::LimitExceeded,
                        "directory entries exceed max_entries",
                        &rel_dir,
                    ));
                }
            }
            children.push(item);
        }
        children.sort_by_key(fs::DirEntry::file_name);

        for child in children {
            let os_name = child.file_name();
            let Some(name) = os_name.to_str() else {
                return Err(err(
                    ErrorKind::NonUtf8Path,
                    "file name is not UTF-8",
                    &rel_dir,
                ));
            };
            let rel = join_rel(&rel_dir, name);
            let abs = child.path();
            let ft = child
                .file_type()
                .map_err(|_| err(ErrorKind::Io, "cannot stat entry", &rel))?;

            if ft.is_symlink() {
                if symlink_escapes(&root, &abs, &rel)? {
                    return Err(err(
                        ErrorKind::SymlinkEscape,
                        "symlink points outside the scan root or into .git",
                        &rel,
                    ));
                }
                files.push(Entry {
                    rel: SafePath::new(rel),
                    abs,
                    size: 0,
                    symlink: true,
                });
            } else if ft.is_dir() {
                if depth == 0 && name == ".git" {
                    continue;
                }
                if depth + 1 > limits.max_depth {
                    return Err(err(
                        ErrorKind::LimitExceeded,
                        "directory nesting exceeds max_depth",
                        &rel,
                    ));
                }
                stack.push((abs, rel, depth + 1));
            } else if ft.is_file() {
                let size = fs::symlink_metadata(&abs)
                    .map_err(|_| err(ErrorKind::Io, "cannot stat file", &rel))?
                    .len();
                files.push(Entry {
                    rel: SafePath::new(rel),
                    abs,
                    size,
                    symlink: false,
                });
            } else {
                return Err(err(
                    ErrorKind::SpecialFile,
                    "special file (FIFO, socket or device)",
                    &rel,
                ));
            }
        }
    }
    files.sort_by(|a, b| a.rel.as_raw().cmp(b.rel.as_raw()));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn names(v: &[Entry]) -> Vec<&str> {
        v.iter().map(|e| e.rel.as_raw()).collect()
    }

    #[test]
    fn walks_sorted_and_skips_root_git_and_inner_symlinks() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::create_dir_all(r.join("b/c")).unwrap();
        fs::create_dir_all(r.join(".git/hooks")).unwrap();
        fs::create_dir_all(r.join("sub/.git")).unwrap();
        fs::write(r.join(".git/hooks/pre-commit"), "x").unwrap();
        fs::write(r.join("sub/.git/config"), "x").unwrap();
        fs::write(r.join("z.txt"), "z").unwrap();
        fs::write(r.join("a.txt"), "aa").unwrap();
        fs::write(r.join("b/c/d.rs"), "d").unwrap();
        symlink("a.txt", r.join("link-inside")).unwrap();
        symlink("missing", r.join("dangling-inside")).unwrap();
        let got = walk(r, &Limits::default()).unwrap();
        assert_eq!(
            names(&got),
            vec![
                "a.txt",
                "b/c/d.rs",
                "dangling-inside",
                "link-inside",
                "sub/.git/config",
                "z.txt"
            ]
        );
        assert_eq!(got[0].size, 2);
        let links: Vec<_> = got
            .iter()
            .filter(|e| e.symlink)
            .map(|e| e.rel.as_raw())
            .collect();
        assert_eq!(links, vec!["dangling-inside", "link-inside"]);
    }

    #[test]
    fn symlink_escapes_are_errors() {
        for target in ["/etc/passwd", "../../outside", "x/../../../outside", "/"] {
            let t = tempfile::tempdir().unwrap();
            fs::create_dir(t.path().join("a")).unwrap();
            symlink(target, t.path().join("a/link")).unwrap();
            let e = walk(t.path(), &Limits::default()).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::SymlinkEscape, "{target}");
        }
    }

    #[test]
    fn symlink_escape_through_an_unwalked_symlink_is_caught() {
        // `.git` is not walked, so its symlink is never checked on its own. A link that is
        // lexically inside the root but resolves through it must still be caught.
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(outer.path().join("secret"), "s").unwrap();
        symlink(outer.path(), root.join(".git/evil")).unwrap();
        symlink(".git/evil/secret", root.join("x")).unwrap();
        let e = walk(&root, &Limits::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::SymlinkEscape);
    }

    #[test]
    fn resolved_check_catches_escape_through_another_link() {
        // x -> y/secret is lexically inside; y -> <outside> makes it escape once resolved.
        // In a walk, y is caught on its own; this checks the resolved layer by itself.
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(outer.path().join("secret"), "s").unwrap();
        symlink(outer.path(), root.join("y")).unwrap();
        symlink("y/secret", root.join("x")).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        assert!(symlink_escapes(&root, &root.join("x"), "x").unwrap());
        fs::write(root.join("inside"), "i").unwrap();
        symlink("inside", root.join("ok")).unwrap();
        assert!(!symlink_escapes(&root, &root.join("ok"), "ok").unwrap());
    }

    #[test]
    fn lexically_inside_symlink_up_one_level_is_fine() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("a")).unwrap();
        fs::write(t.path().join("top.txt"), "t").unwrap();
        symlink("../top.txt", t.path().join("a/link")).unwrap();
        // Listed as a symlink entry (never followed), not an error.
        assert_eq!(
            names(&walk(t.path(), &Limits::default()).unwrap()),
            vec!["a/link", "top.txt"]
        );
    }

    #[test]
    fn socket_is_a_special_file_error() {
        let t = tempfile::tempdir().unwrap();
        let _l = std::os::unix::net::UnixListener::bind(t.path().join("s.sock")).unwrap();
        let e = walk(t.path(), &Limits::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::SpecialFile);
    }

    #[test]
    fn limits_are_enforced() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("1/2/3")).unwrap();
        fs::write(t.path().join("1/2/3/f"), "x").unwrap();
        fs::write(t.path().join("g"), "x").unwrap();
        let shallow = Limits {
            max_depth: 2,
            ..Limits::default()
        };
        assert_eq!(
            walk(t.path(), &shallow).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
        let few = Limits {
            max_entries: 2,
            ..Limits::default()
        };
        assert_eq!(
            walk(t.path(), &few).unwrap_err().kind(),
            ErrorKind::LimitExceeded
        );
        let exact = Limits {
            max_entries: 5,
            max_depth: 3,
            ..Limits::default()
        };
        assert_eq!(walk(t.path(), &exact).unwrap().len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_name_is_an_error() {
        use std::os::unix::ffi::OsStrExt;
        let t = tempfile::tempdir().unwrap();
        let name = std::ffi::OsStr::from_bytes(b"bad\xff");
        fs::write(t.path().join(name), "x").unwrap();
        assert_eq!(
            walk(t.path(), &Limits::default()).unwrap_err().kind(),
            ErrorKind::NonUtf8Path
        );
    }
}
