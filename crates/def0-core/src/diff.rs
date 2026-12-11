//! Strict unified diff parser (SPEC §8) for `git diff` output.
//!
//! The safe git runner (EPIC 5) pins `--text --src-prefix=a/ --dst-prefix=b/
//! --no-ext-diff --no-textconv --no-color` and `core.quotePath=true`. Anything
//! that does not look exactly like that output is an error, not a guess: in
//! particular a `Binary files ... differ` line means a PR's `.gitattributes`
//! (or a NUL byte) hid content from the diff, which is refused.

use std::collections::HashSet;

use crate::model::{ErrorKind, ScanError, is_clean_rel_path};

/// Largest diff accepted, in bytes.
pub const MAX_DIFF_BYTES: usize = 64 * 1024 * 1024;
/// Largest diff accepted, in lines.
pub const MAX_DIFF_LINES: usize = 2_000_000;

const NO_NEWLINE: &[u8] = b"\\ No newline at end of file";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Added,
    Deleted,
    Modified,
    Renamed,
    Copied,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedLine<'a> {
    /// 1-based line number in the new file.
    pub line: u32,
    /// Raw bytes of the line, without the leading `+` and the newline.
    pub content: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hunk<'a> {
    pub old_start: u32,
    pub old_len: u32,
    pub new_start: u32,
    pub new_len: u32,
    pub added: Vec<AddedLine<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff<'a> {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub status: Status,
    pub old_mode: Option<u32>,
    pub new_mode: Option<u32>,
    pub hunks: Vec<Hunk<'a>>,
}

fn derr(detail: &'static str, line_no: usize) -> ScanError {
    ScanError::new(ErrorKind::Diff, detail).line(u32::try_from(line_no).unwrap_or(u32::MAX))
}

fn utf8(b: &[u8], n: usize) -> Result<&str, ScanError> {
    std::str::from_utf8(b).map_err(|_| derr("header is not UTF-8", n))
}

/// Decodes a git C-quoted string body (without the surrounding quotes).
fn unquote(body: &[u8], n: usize) -> Result<String, ScanError> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        let b = body[i];
        if b != b'\\' {
            if b == b'"' {
                return Err(derr("unescaped quote in path", n));
            }
            out.push(b);
            i += 1;
            continue;
        }
        let esc = *body
            .get(i + 1)
            .ok_or_else(|| derr("dangling escape in path", n))?;
        i += 2;
        out.push(match esc {
            b'a' => 7,
            b'b' => 8,
            b't' => b'\t',
            b'n' => b'\n',
            b'v' => 11,
            b'f' => 12,
            b'r' => b'\r',
            b'"' => b'"',
            b'\\' => b'\\',
            b'0'..=b'3' => {
                let d = body
                    .get(i..i + 2)
                    .ok_or_else(|| derr("short octal escape", n))?;
                if !d.iter().all(|c| (b'0'..=b'7').contains(c)) {
                    return Err(derr("bad octal escape", n));
                }
                i += 2;
                (esc - b'0') * 64 + (d[0] - b'0') * 8 + (d[1] - b'0')
            }
            _ => return Err(derr("unknown escape in path", n)),
        });
    }
    String::from_utf8(out).map_err(|_| derr("quoted path is not UTF-8", n))
}

/// Encodes a path the way git does with `core.quotePath=true`.
fn git_quoted(s: &str) -> Vec<u8> {
    let needs = s
        .bytes()
        .any(|b| !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\');
    if !needs {
        return s.as_bytes().to_vec();
    }
    let mut out = vec![b'"'];
    for b in s.bytes() {
        match b {
            7 => out.extend_from_slice(b"\\a"),
            8 => out.extend_from_slice(b"\\b"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'\n' => out.extend_from_slice(b"\\n"),
            11 => out.extend_from_slice(b"\\v"),
            12 => out.extend_from_slice(b"\\f"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b if !(0x20..0x7f).contains(&b) => {
                out.extend_from_slice(format!("\\{b:03o}").as_bytes())
            }
            b => out.push(b),
        }
    }
    out.push(b'"');
    out
}

/// Parses one path token: `"..."` C-quoted or plain. Returns the path and the rest.
fn path_token(s: &[u8], n: usize) -> Result<(String, &[u8]), ScanError> {
    if s.first() == Some(&b'"') {
        let mut i = 1;
        while i < s.len() {
            match s[i] {
                b'\\' => i += 2,
                b'"' => return Ok((unquote(&s[1..i], n)?, &s[i + 1..])),
                _ => i += 1,
            }
        }
        Err(derr("unterminated quoted path", n))
    } else {
        Ok((utf8(s, n)?.to_owned(), &[]))
    }
}

/// A path token that must fill the whole remainder of the line.
fn whole_path(s: &[u8], n: usize) -> Result<String, ScanError> {
    let (p, tail) = path_token(s, n)?;
    if !tail.is_empty() {
        return Err(derr("trailing data after path", n));
    }
    Ok(p)
}

/// `--- a/x`, `+++ b/x` or `/dev/null`. Git appends a TAB after names that contain a space.
fn marker_path(rest: &[u8], prefix: &str, n: usize) -> Result<Option<String>, ScanError> {
    let rest = rest.strip_suffix(b"\t").unwrap_or(rest);
    if rest == b"/dev/null" {
        return Ok(None);
    }
    strip_prefix(&whole_path(rest, n)?, prefix, n).map(Some)
}

fn strip_prefix(p: &str, prefix: &str, n: usize) -> Result<String, ScanError> {
    match p.strip_prefix(prefix) {
        Some(rest) if !rest.is_empty() => Ok(rest.to_owned()),
        _ => Err(derr("path lacks the a/ or b/ prefix", n)),
    }
}

/// `diff --git a/x b/x`: only needed when no other header names the file
/// (mode-only change, empty added or deleted file). The result is checked
/// against the header byte for byte afterwards.
fn git_header_paths(rest: &[u8], n: usize) -> Result<(String, String), ScanError> {
    if rest.first() == Some(&b'"') {
        let (a, tail) = path_token(rest, n)?;
        let tail = tail
            .strip_prefix(b" ")
            .ok_or_else(|| derr("bad diff --git header", n))?;
        let b = whole_path(tail, n)?;
        return Ok((strip_prefix(&a, "a/", n)?, strip_prefix(&b, "b/", n)?));
    }
    let s = utf8(rest, n)?;
    // Unquoted: "a/<p> b/<p>" with the same <p> on both sides.
    if s.len() >= 5 && (s.len() - 5) % 2 == 0 {
        let p_len = (s.len() - 5) / 2;
        if let (Some(a), Some(mid), Some(b)) = (
            s.get(..2 + p_len),
            s.get(2 + p_len..5 + p_len),
            s.get(5 + p_len..),
        ) && mid == " b/"
            && a.strip_prefix("a/") == Some(b)
        {
            return Ok((b.to_owned(), b.to_owned()));
        }
    }
    Err(derr("ambiguous diff --git header", n))
}

fn mode(rest: &[u8], n: usize) -> Result<u32, ScanError> {
    let s = utf8(rest, n)?;
    if s.len() != 6 || !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(derr("bad file mode", n));
    }
    u32::from_str_radix(s, 8).map_err(|_| derr("bad file mode", n))
}

fn number(s: &str, n: usize) -> Result<u32, ScanError> {
    if s.is_empty() || s.len() > 9 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(derr("bad number in hunk header", n));
    }
    s.parse().map_err(|_| derr("bad number in hunk header", n))
}

fn range(s: &str, n: usize) -> Result<(u32, u32), ScanError> {
    match s.split_once(',') {
        Some((a, b)) => Ok((number(a, n)?, number(b, n)?)),
        None => Ok((number(s, n)?, 1)),
    }
}

fn hunk_header<'a>(line: &[u8], n: usize) -> Result<Hunk<'a>, ScanError> {
    let s = utf8(line, n)?;
    let rest = s
        .strip_prefix("@@ -")
        .ok_or_else(|| derr("bad hunk header", n))?;
    let (ranges, _section) = rest
        .split_once(" @@")
        .ok_or_else(|| derr("bad hunk header", n))?;
    let (old, new) = ranges
        .split_once(" +")
        .ok_or_else(|| derr("bad hunk header", n))?;
    let (old_start, old_len) = range(old, n)?;
    let (new_start, new_len) = range(new, n)?;
    Ok(Hunk {
        old_start,
        old_len,
        new_start,
        new_len,
        added: Vec::new(),
    })
}

/// Extended header lines that carry no information we need but are legitimate.
fn is_ignorable_header(line: &[u8]) -> bool {
    line.starts_with(b"index ")
        || line.starts_with(b"similarity index ")
        || line.starts_with(b"dissimilarity index ")
}

fn check_path(p: Option<&String>, n: usize) -> Result<(), ScanError> {
    match p {
        Some(p) if !is_clean_rel_path(p) => Err(derr(
            "path is not a clean relative path (., .., empty component, leading / or control character)",
            n,
        )),
        _ => Ok(()),
    }
}

/// Parses `git diff --text` output.
///
/// # Errors
/// Any line outside the expected grammar; hunk counts that do not match their
/// header; hunks out of order; truncated input; paths that are not clean
/// relative paths or that disagree between headers; the same path twice;
/// binary markers; input above [`MAX_DIFF_BYTES`] or [`MAX_DIFF_LINES`].
#[allow(clippy::too_many_lines)]
pub fn parse(input: &[u8]) -> Result<Vec<FileDiff<'_>>, ScanError> {
    if input.len() > MAX_DIFF_BYTES {
        return Err(derr("diff exceeds the size cap", 0));
    }
    if input.iter().filter(|&&b| b == b'\n').count() > MAX_DIFF_LINES {
        return Err(derr("diff exceeds the line cap", 0));
    }
    let mut lines: Vec<&[u8]> = input.split(|&b| b == b'\n').collect();
    if lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut files: Vec<FileDiff<'_>> = Vec::new();
    let mut seen_old: HashSet<String> = HashSet::new();
    let mut seen_new: HashSet<String> = HashSet::new();
    let mut i = 0;
    while i < lines.len() {
        let n = i + 1;
        let Some(header_rest) = lines[i].strip_prefix(b"diff --git ") else {
            return Err(derr("expected 'diff --git' header", n));
        };
        let header_line = n;
        let mut fd = FileDiff {
            old_path: None,
            new_path: None,
            status: Status::Modified,
            old_mode: None,
            new_mode: None,
            hunks: Vec::new(),
        };
        let (mut rename_from, mut rename_to, mut copy_from, mut copy_to) = (None, None, None, None);
        i += 1;

        // Extended headers.
        while i < lines.len() {
            let l = lines[i];
            let n = i + 1;
            if l.starts_with(b"diff --git ") || l.starts_with(b"--- ") || l.starts_with(b"@@ ") {
                break;
            }
            if let Some(r) = l.strip_prefix(b"old mode ") {
                fd.old_mode = Some(mode(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"new mode ") {
                fd.new_mode = Some(mode(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"deleted file mode ") {
                fd.old_mode = Some(mode(r, n)?);
                fd.status = Status::Deleted;
            } else if let Some(r) = l.strip_prefix(b"new file mode ") {
                fd.new_mode = Some(mode(r, n)?);
                fd.status = Status::Added;
            } else if let Some(r) = l.strip_prefix(b"rename from ") {
                rename_from = Some(whole_path(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"rename to ") {
                rename_to = Some(whole_path(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"copy from ") {
                copy_from = Some(whole_path(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"copy to ") {
                copy_to = Some(whole_path(r, n)?);
            } else if let Some(r) = l.strip_prefix(b"index ") {
                // `index <old>..<new> <mode>`: an unchanged mode (a symlink stays 120000)
                // is only written here.
                let mut parts = r.split(|&b| b == b' ');
                let _hashes = parts.next();
                if let Some(m) = parts.next() {
                    let m = mode(m, n)?;
                    fd.old_mode.get_or_insert(m);
                    fd.new_mode.get_or_insert(m);
                }
                if parts.next().is_some() {
                    return Err(derr("bad index line", n));
                }
            } else if l.starts_with(b"Binary files ") || l == b"GIT binary patch" {
                return Err(derr(
                    "binary marker: content hidden from the diff (diff must be produced with --text)",
                    n,
                ));
            } else if !is_ignorable_header(l) {
                return Err(derr("unknown extended header line", n));
            }
            i += 1;
        }

        let moved = match (rename_from, rename_to, copy_from, copy_to) {
            (Some(f), Some(t), None, None) => {
                fd.status = Status::Renamed;
                Some((f, t))
            }
            (None, None, Some(f), Some(t)) => {
                fd.status = Status::Copied;
                Some((f, t))
            }
            (None, None, None, None) => None,
            _ => return Err(derr("incomplete rename or copy header", header_line)),
        };

        // File markers.
        let mut markers = None;
        if i < lines.len() && lines[i].starts_with(b"--- ") {
            let old = marker_path(&lines[i][4..], "a/", i + 1)?;
            i += 1;
            let Some(r) = lines.get(i).and_then(|l| l.strip_prefix(b"+++ ")) else {
                return Err(derr("'---' not followed by '+++'", i + 1));
            };
            let new = marker_path(r, "b/", i + 1)?;
            i += 1;
            markers = Some((old, new));
        }

        // Resolve paths: markers win, then rename/copy headers, then the diff --git header.
        match markers {
            Some((old, new)) => {
                if old.is_none() && new.is_none() {
                    return Err(derr("both sides are /dev/null", header_line));
                }
                if (fd.status == Status::Added && old.is_some())
                    || (fd.status == Status::Deleted && new.is_some())
                {
                    return Err(derr("file markers contradict the mode header", header_line));
                }
                if let Some((f, t)) = &moved
                    && (old.as_ref() != Some(f) || new.as_ref() != Some(t))
                {
                    return Err(derr(
                        "file markers contradict the rename/copy header",
                        header_line,
                    ));
                }
                if old.is_none() {
                    fd.status = Status::Added;
                }
                if new.is_none() {
                    fd.status = Status::Deleted;
                }
                fd.old_path = old;
                fd.new_path = new;
            }
            None => {
                if let Some((f, t)) = moved {
                    fd.old_path = Some(f);
                    fd.new_path = Some(t);
                } else {
                    let (a, b) = git_header_paths(header_rest, header_line)?;
                    fd.old_path = Some(a);
                    fd.new_path = Some(b);
                }
                match fd.status {
                    Status::Added => fd.old_path = None,
                    Status::Deleted => fd.new_path = None,
                    _ => {}
                }
            }
        }

        // Every name must be clean and must agree with the diff --git header, byte for byte.
        check_path(fd.old_path.as_ref(), header_line)?;
        check_path(fd.new_path.as_ref(), header_line)?;
        let old_name = fd.old_path.as_ref().or(fd.new_path.as_ref());
        let new_name = fd.new_path.as_ref().or(fd.old_path.as_ref());
        if let (Some(a), Some(b)) = (old_name, new_name) {
            let mut expected = git_quoted(&format!("a/{a}"));
            expected.push(b' ');
            expected.extend_from_slice(&git_quoted(&format!("b/{b}")));
            if expected != header_rest {
                return Err(derr(
                    "diff --git header disagrees with the file names",
                    header_line,
                ));
            }
        }
        if let Some(p) = &fd.old_path
            && !seen_old.insert(p.clone())
        {
            return Err(derr("the same path appears twice in the diff", header_line));
        }
        if let Some(p) = &fd.new_path
            && !seen_new.insert(p.clone())
        {
            return Err(derr("the same path appears twice in the diff", header_line));
        }

        // Hunks, in strictly increasing, non-overlapping order.
        let mut prev: Option<(u32, u32, u32, u32)> = None;
        while i < lines.len() && lines[i].starts_with(b"@@ ") {
            let mut hunk = hunk_header(lines[i], i + 1)?;
            if let Some((os, ol, ns, nl)) = prev
                && (hunk.old_start <= os
                    || hunk.new_start <= ns
                    || hunk.old_start < os.saturating_add(ol)
                    || hunk.new_start < ns.saturating_add(nl))
            {
                return Err(derr("hunks out of order or overlapping", i + 1));
            }
            prev = Some((hunk.old_start, hunk.old_len, hunk.new_start, hunk.new_len));
            i += 1;
            let (mut old_left, mut new_left) = (hunk.old_len, hunk.new_len);
            let mut new_line = hunk.new_start;
            while old_left > 0 || new_left > 0 {
                let Some(l) = lines.get(i) else {
                    return Err(derr("truncated hunk", i));
                };
                let n = i + 1;
                match l.first() {
                    Some(b' ') => {
                        if old_left == 0 || new_left == 0 {
                            return Err(derr("hunk longer than its header", n));
                        }
                        old_left -= 1;
                        new_left -= 1;
                        new_line += 1;
                    }
                    Some(b'-') => {
                        if old_left == 0 {
                            return Err(derr("hunk longer than its header", n));
                        }
                        old_left -= 1;
                    }
                    Some(b'+') => {
                        if new_left == 0 {
                            return Err(derr("hunk longer than its header", n));
                        }
                        new_left -= 1;
                        hunk.added.push(AddedLine {
                            line: new_line,
                            content: &l[1..],
                        });
                        new_line += 1;
                    }
                    _ if *l == NO_NEWLINE => {}
                    _ => return Err(derr("unexpected line inside hunk", n)),
                }
                i += 1;
            }
            // "\ No newline at end of file" may follow the last line of a hunk.
            while lines.get(i).is_some_and(|l| *l == NO_NEWLINE) {
                i += 1;
            }
            fd.hunks.push(hunk);
        }
        // Whatever follows must be the next file header: the loop head refuses anything else.
        files.push(fd);
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIMPLE: &str = "diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,4 @@ fn main
 one
-two
+TWO
+three
 four
";

    #[test]
    fn parses_a_simple_modification() {
        let d = parse(SIMPLE.as_bytes()).unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].status, Status::Modified);
        assert_eq!(d[0].new_path.as_deref(), Some("src/lib.rs"));
        let added: Vec<(u32, &[u8])> = d[0].hunks[0]
            .added
            .iter()
            .map(|a| (a.line, a.content))
            .collect();
        assert_eq!(
            added,
            vec![(2, b"TWO".as_slice()), (3, b"three".as_slice())]
        );
    }

    #[test]
    fn empty_input_is_no_files() {
        assert!(parse(b"").unwrap().is_empty());
    }

    #[test]
    fn decodes_quoted_paths_and_tab_suffix() {
        let input = "diff --git \"a/f\\303\\244o\" \"b/f\\303\\244o\"
new file mode 100644
--- /dev/null
+++ \"b/f\\303\\244o\"
@@ -0,0 +1 @@
+x
diff --git a/has space b/has space
--- a/has space\t
+++ b/has space\t
@@ -1 +1 @@
-a
+b
";
        let d = parse(input.as_bytes()).unwrap();
        assert_eq!(d[0].status, Status::Added);
        assert_eq!(d[0].old_path, None);
        assert_eq!(d[0].new_path.as_deref(), Some("f\u{e4}o"));
        assert_eq!(d[1].new_path.as_deref(), Some("has space"));
    }

    #[test]
    fn header_only_entries() {
        let input = "diff --git a/run.sh b/run.sh
old mode 100644
new mode 100755
diff --git a/empty b/empty
new file mode 100644
index 0000000..e69de29
diff --git a/old.txt b/new.txt
similarity index 100%
rename from old.txt
rename to new.txt
";
        let d = parse(input.as_bytes()).unwrap();
        assert_eq!(d.len(), 3);
        assert_eq!(
            (d[0].old_mode, d[0].new_mode),
            (Some(0o100_644), Some(0o100_755))
        );
        assert_eq!(
            (d[1].status, d[1].new_path.as_deref()),
            (Status::Added, Some("empty"))
        );
        assert_eq!(d[2].status, Status::Renamed);
        assert_eq!(
            (d[2].old_path.as_deref(), d[2].new_path.as_deref()),
            (Some("old.txt"), Some("new.txt"))
        );
    }

    #[test]
    fn multiple_hunks_in_order() {
        let input = "diff --git a/f b/f
--- a/f
+++ b/f
@@ -1 +1 @@
-a
+b
@@ -10 +10 @@
-c
+d
";
        assert_eq!(parse(input.as_bytes()).unwrap()[0].hunks.len(), 2);
    }

    #[test]
    fn no_newline_marker_is_accepted() {
        let input = "diff --git a/f b/f
--- a/f
+++ b/f
@@ -1 +1 @@
-a
\\ No newline at end of file
+b
\\ No newline at end of file
";
        assert_eq!(parse(input.as_bytes()).unwrap()[0].hunks[0].added.len(), 1);
    }

    #[test]
    fn git_quoting_round_trips() {
        for s in [
            "plain/path.rs",
            "has space",
            "f\u{e4}o",
            "tab\there",
            "q\"uote",
            "back\\slash",
        ] {
            let q = git_quoted(s);
            let decoded = if q.first() == Some(&b'"') {
                unquote(&q[1..q.len() - 1], 0).unwrap()
            } else {
                String::from_utf8(q).unwrap()
            };
            assert_eq!(decoded, s);
        }
    }

    fn rejects(input: &str) {
        let e = parse(input.as_bytes()).expect_err(input);
        assert_eq!(e.kind(), ErrorKind::Diff, "{input}");
    }

    #[test]
    fn rejects_malformed_diffs() {
        // Truncated: header promises 4 new lines, 3 present.
        rejects(&SIMPLE[..SIMPLE.len() - " four\n".len()]);
        // Too many lines for the header.
        rejects(&SIMPLE.replace("@@ -1,3 +1,4 @@", "@@ -1,3 +1,2 @@"));
        // Smuggled content after the hunk.
        rejects(&format!("{SIMPLE}+hidden\n"));
        // Garbage before the first file.
        rejects(&format!("hello\n{SIMPLE}"));
        // Unknown extended header.
        rejects(&SIMPLE.replace("index 1111111", "x-header 1111111"));
        // Blank line inside a hunk (context lines must start with a space).
        rejects(&SIMPLE.replace(" one\n", "\n"));
        // Missing a/ prefix.
        rejects(&SIMPLE.replace("--- a/src", "--- src"));
        // Bad hunk numbers.
        rejects(&SIMPLE.replace("@@ -1,3 +1,4 @@", "@@ -1,x +1,4 @@"));
        rejects(&SIMPLE.replace("@@ -1,3 +1,4 @@", "@@ -1,3 +1,99999999999 @@"));
        // '---' without '+++'.
        rejects("diff --git a/f b/f\n--- a/f\n@@ -1 +1 @@\n-a\n+b\n");
        // Binary markers, bad mode, non-UTF-8 quoted path, half a rename.
        rejects("diff --git a/f b/f\nGIT binary patch\nliteral 0\n");
        rejects("diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n");
        rejects("diff --git a/f b/f\nold mode 100644\nnew mode 10075x\n");
        rejects("diff --git \"a/\\377\" \"b/\\377\"\nnew file mode 100644\n");
        rejects("diff --git a/x b/y\nrename from x\n");
    }
}
