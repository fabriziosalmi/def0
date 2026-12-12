//! Safe walker (SPEC §7): never follows symlinks, never opens special files,
//! fails closed on escapes, non-UTF-8 names and limit overruns.

use std::collections::{BTreeSet, HashSet};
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
    let (_, items) = list(root, limits, true)?;
    Ok(items.into_iter().map(|i| i.entry).collect())
}

/// The part of a tree a restricted scan judges (SPEC §7, D-049), by exact
/// relative path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// Files and symlinks that must all be in the tree.
    pub files: BTreeSet<String>,
    /// Directories judged whole, whatever they hold; one may be missing, but
    /// not be there under another name.
    pub dirs: BTreeSet<String>,
}

/// What [`walk_scoped`] found.
#[derive(Debug)]
pub struct Scoped {
    /// The entries to judge, sorted by relative path.
    pub entries: Vec<Entry>,
    /// Files, symlinks and special files of the tree that are not judged.
    pub left_out: u64,
}

/// Walks the whole of `root` and returns the entries in `scope`, with the
/// number left out. A symlink in scope brings in what it points to: def0 does
/// not read through the link, so its target must be judged at its own path.
///
/// # Errors
/// Fail-closed: as [`walk`] for an entry in scope; a file of the scope that
/// is not in the tree under that exact name (a file system that ignores case
/// or Unicode normalization opens it under another one, which would otherwise
/// count as left out); and, wherever they are, a limit overrun, a non-UTF-8
/// name or a directory that cannot be read, since what is left out could not
/// be counted.
pub fn walk_scoped(root: &Path, limits: &Limits, scope: &Scope) -> Result<Scoped, ScanError> {
    let (root, items) = list(root, limits, false)?;
    let mut inside = vec![false; items.len()];
    let mut links = Vec::new();
    let mut take = |range: std::ops::Range<usize>, links: &mut Vec<usize>| {
        for i in range {
            if !std::mem::replace(&mut inside[i], true) && items[i].entry.symlink {
                links.push(i);
            }
        }
    };
    for file in &scope.files {
        let i = items
            .binary_search_by(|i| i.entry.rel.as_raw().cmp(file))
            .map_err(|_| {
                err(
                    ErrorKind::Input,
                    "a tracked file is not in the tree under its tracked name: restore it, or stage its removal",
                    file,
                )
            })?;
        take(i..i + 1, &mut links);
    }
    for dir in &scope.dirs {
        let ranges = under(&items, dir);
        if ranges.iter().all(std::ops::Range::is_empty) {
            // Nothing to judge only when it is not there, or empty: found
            // under another name, it would count as left out.
            let want = root.join(dir);
            match fs::canonicalize(&want) {
                Ok(real) if real == want => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                _ => {
                    return Err(err(
                        ErrorKind::Input,
                        "a submodule is not in the tree under its tracked name",
                        dir,
                    ));
                }
            }
        }
        for range in ranges {
            take(range, &mut links);
        }
    }
    let mut followed = HashSet::new();
    while let Some(i) = links.pop() {
        let link = &items[i];
        for crossed in crossed_links(&root, link.entry.rel.as_raw())? {
            let i = items
                .binary_search_by(|i| i.entry.rel.as_raw().cmp(&crossed))
                .map_err(|_| {
                    err(
                        ErrorKind::Input,
                        "a symlink goes through another one that is not in the tree under that name",
                        items[i].entry.rel.as_raw(),
                    )
                })?;
            take(i..i + 1, &mut links);
        }
        let target = match fs::canonicalize(&link.entry.abs) {
            Ok(target) => target,
            // Dangling: nothing to judge.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(unresolved(link.entry.rel.as_raw())),
        };
        // An escape is refused below.
        let Ok(target) = target.strip_prefix(&root) else {
            continue;
        };
        let target = target.to_str().ok_or_else(|| {
            err(
                ErrorKind::NonUtf8Path,
                "file name is not UTF-8",
                link.entry.rel.as_raw(),
            )
        })?;
        if followed.insert(target.to_owned()) {
            for range in under(&items, target) {
                take(range, &mut links);
            }
        }
    }

    let mut out = Scoped {
        entries: Vec::new(),
        left_out: 0,
    };
    for (item, inside) in items.into_iter().zip(inside) {
        match (inside, item.refused) {
            (false, _) => out.left_out += 1,
            (true, Some(e)) => return Err(e),
            (true, None) => out.entries.push(item.entry),
        }
    }
    Ok(out)
}

fn unresolved(rel: &str) -> ScanError {
    err(ErrorKind::Io, "cannot resolve a symlink", rel)
}

/// The other symlinks that resolving the one at `rel` goes through, as paths
/// relative to `root`: each is a file of the tree that decides what the first
/// one reaches. Stops where a name does not exist (a dangling link), and where
/// the way leaves the root (that link is refused as an escape).
///
/// # Errors
/// ERROR when a step cannot be read, or after 64 links (a loop: macOS stops at
/// 32 and Linux at 40).
fn crossed_links(root: &Path, rel: &str) -> Result<Vec<String>, ScanError> {
    let mut crossed = Vec::new();
    let mut at = PathBuf::from(rel);
    let mut pending: Vec<PathBuf> = Vec::new();
    let mut hops = 0;
    loop {
        // `at` is a symlink here: go on from its directory.
        hops += 1;
        if hops > 64 {
            return Err(unresolved(rel));
        }
        let target = fs::read_link(root.join(&at)).map_err(|_| unresolved(rel))?;
        if target.is_absolute() {
            return Ok(crossed);
        }
        at.pop();
        pending.extend(
            target
                .components()
                .rev()
                .map(|c| PathBuf::from(c.as_os_str())),
        );
        loop {
            let Some(step) = pending.pop() else {
                return Ok(crossed);
            };
            match step.components().next() {
                Some(Component::Normal(name)) => at.push(name),
                Some(Component::ParentDir) => {
                    if !at.pop() {
                        return Ok(crossed);
                    }
                    continue;
                }
                _ => continue,
            }
            match fs::symlink_metadata(root.join(&at)) {
                Ok(m) if m.file_type().is_symlink() => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(crossed),
                Err(_) => return Err(unresolved(rel)),
            }
        }
        crossed.push(
            at.to_str()
                .ok_or_else(|| err(ErrorKind::NonUtf8Path, "file name is not UTF-8", rel))?
                .to_owned(),
        );
    }
}

/// The sorted `items` at `path` and below it; all of them when it is empty.
fn under(items: &[Item], path: &str) -> [std::ops::Range<usize>; 2] {
    if path.is_empty() {
        return [0..items.len(), 0..0];
    }
    let rel = |i: &Item, s: &str| i.entry.rel.as_raw() < s;
    let at = items.partition_point(|i| rel(i, path));
    let same = items.get(at).is_some_and(|i| i.entry.rel.as_raw() == path);
    let below = format!("{path}/");
    let from = items.partition_point(|i| rel(i, &below));
    let len = items[from..].partition_point(|i| i.entry.rel.as_raw().starts_with(&below));
    [at..at + usize::from(same), from..from + len]
}

/// An entry of the tree, with the reason def0 refuses to judge it, if any.
struct Item {
    entry: Entry,
    refused: Option<ScanError>,
}

/// Lists `root` (returned resolved) sorted by relative path. `strict`: the
/// first entry def0 refuses aborts; otherwise it is listed with its error.
fn list(root: &Path, limits: &Limits, strict: bool) -> Result<(PathBuf, Vec<Item>), ScanError> {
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
                let refused = symlink_escapes(&root, &abs, &rel)?.then(|| {
                    err(
                        ErrorKind::SymlinkEscape,
                        "symlink points outside the scan root or into .git",
                        &rel,
                    )
                });
                files.push(Item {
                    entry: Entry {
                        rel: SafePath::new(rel),
                        abs,
                        size: 0,
                        symlink: true,
                    },
                    refused,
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
                files.push(Item {
                    entry: Entry {
                        rel: SafePath::new(rel),
                        abs,
                        size,
                        symlink: false,
                    },
                    refused: None,
                });
            } else {
                let refused = err(
                    ErrorKind::SpecialFile,
                    "special file (FIFO, socket or device)",
                    &rel,
                );
                files.push(Item {
                    entry: Entry {
                        rel: SafePath::new(rel),
                        abs,
                        size: 0,
                        symlink: false,
                    },
                    refused: Some(refused),
                });
            }
            if strict && let Some(e) = files.last_mut().and_then(|i| i.refused.take()) {
                return Err(e);
            }
        }
    }
    files.sort_by(|a, b| a.entry.rel.as_raw().cmp(b.entry.rel.as_raw()));
    Ok((root, files))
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
    fn a_scope_keeps_the_errors_of_what_it_holds_and_of_the_listing() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        fs::create_dir_all(r.join("d")).unwrap();
        fs::write(r.join("d/in"), "x").unwrap();
        fs::write(r.join("d-out"), "x").unwrap();
        let _l = std::os::unix::net::UnixListener::bind(r.join("s.sock")).unwrap();
        let scope = |files: &[&str], dirs: &[&str]| Scope {
            files: files.iter().map(|s| (*s).to_owned()).collect(),
            dirs: dirs.iter().map(|s| (*s).to_owned()).collect(),
        };
        let limits = Limits::default();
        // `d` holds `d/in`, not its neighbour `d-out`.
        let got = walk_scoped(r, &limits, &scope(&[], &["d", "missing"])).unwrap();
        assert_eq!((names(&got.entries), got.left_out), (vec!["d/in"], 2));
        let e = walk_scoped(r, &limits, &scope(&["s.sock"], &[])).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::SpecialFile);
        let e = walk_scoped(r, &limits, &scope(&["d"], &[])).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Input);
        // A limit overrun outside the scope: the rest could not be counted.
        let few = Limits {
            max_entries: 2,
            ..limits
        };
        let e = walk_scoped(r, &few, &scope(&["d/in"], &[])).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
        // A link to the root brings the whole tree in, the socket included.
        symlink(".", r.join("all")).unwrap();
        let e = walk_scoped(r, &Limits::default(), &scope(&["all"], &[])).unwrap_err();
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
