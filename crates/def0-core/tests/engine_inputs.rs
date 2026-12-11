//! What rules are shown (SPEC §13, D-011, D-012): patch inputs read whole or as
//! fragments, symlinks in trees and patches, the first-line anchor, and the
//! single input of `scan-text`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Mutex;

use def0_core::engine::{FileInput, InputMode, Rule, scan_patch, scan_text, scan_tree};
use def0_core::policy::Policy;
use def0_core::{Finding, ScanError, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    path: String,
    mode: InputMode,
    symlink: bool,
    first_line: u32,
    patch: bool,
    read: bool,
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Seen>>);

impl Rule for Recorder {
    fn check(&self, f: &FileInput<'_>, _: &mut Vec<Finding>) -> Result<(), ScanError> {
        self.0.lock().unwrap().push(Seen {
            path: f.path.as_raw().to_owned(),
            mode: f.mode,
            symlink: f.symlink,
            first_line: f.first_line,
            patch: f.patch,
            read: f.content.is_some(),
        });
        Ok(())
    }
}

fn seen_patch(diff: &str) -> (Verdict, Vec<Seen>) {
    let rec = Recorder::default();
    let report = scan_patch(
        diff.as_bytes(),
        &Policy::embedded_default().unwrap(),
        &[&rec],
    );
    (report.verdict(), rec.0.into_inner().unwrap())
}

const DIFF: &str = "\
diff --git a/new.json b/new.json
new file mode 100644
index 0000000..5d2c1e7
--- /dev/null
+++ b/new.json
@@ -0,0 +1,2 @@
+{
+}
diff --git a/old.txt b/old.txt
index 3b18e51..a9f1c2d 100644
--- a/old.txt
+++ b/old.txt
@@ -3,1 +3,2 @@
 keep
+added
diff --git a/link b/link
index 3b18e51..a9f1c2d 120000
--- a/link
+++ b/link
@@ -1 +1 @@
-a
+b
diff --git a/newlink b/newlink
new file mode 120000
index 0000000..5d2c1e7
--- /dev/null
+++ b/newlink
@@ -0,0 +1 @@
+target
";

#[test]
fn added_files_are_whole_and_other_changes_are_fragments() {
    let (verdict, seen) = seen_patch(DIFF);
    assert_eq!(verdict, Verdict::Clean);
    let by = |p: &str| seen.iter().find(|s| s.path == p).unwrap().clone();
    let new = by("new.json");
    assert_eq!(
        (new.mode, new.first_line, new.patch, new.symlink),
        (InputMode::Whole, 1, true, false)
    );
    let old = by("old.txt");
    assert_eq!(
        (old.mode, old.first_line, old.symlink),
        (InputMode::Fragment, 4, false)
    );
    assert!(by("link").symlink, "mode 120000 on the index line");
    let newlink = by("newlink");
    assert!(newlink.symlink && newlink.mode == InputMode::Whole);
}

#[test]
fn malformed_index_line_is_an_error() {
    let bad = DIFF.replace(
        "index 3b18e51..a9f1c2d 100644",
        "index 3b18e51..a9f1c2d 100644 extra",
    );
    assert_eq!(seen_patch(&bad).0, Verdict::Error);
    let bad_mode = DIFF.replace(
        "index 3b18e51..a9f1c2d 100644",
        "index 3b18e51..a9f1c2d 10064x",
    );
    assert_eq!(seen_patch(&bad_mode).0, Verdict::Error);
}

#[cfg(unix)]
#[test]
fn tree_symlinks_are_shown_but_never_read() {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("real.txt"), "x").unwrap();
    std::os::unix::fs::symlink("real.txt", t.path().join("link.txt")).unwrap();
    let rec = Recorder::default();
    let report = scan_tree(t.path(), &Policy::embedded_default().unwrap(), &[&rec]);
    assert_eq!(report.verdict(), Verdict::Clean);
    let seen = rec.0.into_inner().unwrap();
    let link = seen.iter().find(|s| s.path == "link.txt").unwrap();
    assert!(link.symlink && !link.read && !link.patch);
    let real = seen.iter().find(|s| s.path == "real.txt").unwrap();
    assert!(!real.symlink && real.read && real.first_line == 1);
}

#[test]
fn scan_text_shows_one_whole_file_under_the_given_name() {
    let rec = Recorder::default();
    let policy = Policy::embedded_default().unwrap();
    let report = scan_text(".claude/settings.json", b"{}", &policy, &[&rec]);
    assert_eq!(report.verdict(), Verdict::Clean);
    assert_eq!(report.verdict().exit_code(), 0);
    assert_eq!(
        rec.0.into_inner().unwrap(),
        vec![Seen {
            path: ".claude/settings.json".into(),
            mode: InputMode::Whole,
            symlink: false,
            first_line: 1,
            patch: false,
            read: true,
        }]
    );
}

#[test]
fn scan_text_refuses_bad_names_empty_and_oversize_input() {
    let policy = Policy::parse("schema = 1\n[limits]\nmax_file_bytes = 4\n").unwrap();
    let cases: [(&str, &[u8]); 10] = [
        (".claude\\settings.json", b"a"),
        (".claude/settings.json ", b"a"),
        (".claude./settings.json", b"a"),
        ("CLAUDE.md:x", b"a"),
        ("../x", b"a"),
        ("/abs", b"a"),
        ("a/../../b", b"a"),
        ("", b"a"),
        ("README.md", b""),
        ("README.md", b"12345"),
    ];
    for (name, input) in cases {
        let rec = Recorder::default();
        let report = scan_text(name, input, &policy, &[&rec]);
        assert_eq!(report.verdict(), Verdict::Error, "{name:?}");
        assert_eq!(report.verdict().exit_code(), 3, "{name:?}");
        assert!(
            rec.0.into_inner().unwrap().is_empty(),
            "{name:?} reached a rule"
        );
    }
}
