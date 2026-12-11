//! Rules that judge files together (SPEC §13, D-026): the engine shows every
//! file to the rule's per-scan state instead of `check`, asks it for findings
//! after the last file, maps their lines in patches, and fails closed on its
//! errors.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Mutex;

use def0_core::engine::{FileInput, Rule, ScanState, scan_patch, scan_text, scan_tree};
use def0_core::policy::Policy;
use def0_core::{ErrorKind, Finding, Level, RuleId, SafePath, ScanError, Verdict};

const ID: RuleId = RuleId::from_static("D0-TEST-001");

/// What the state does at the end.
#[derive(Clone, Copy)]
enum End {
    /// Nothing: a clean scan.
    Quiet,
    /// One finding on line 2 of the first file it saw.
    Report,
    /// An error from `finish`.
    Fail,
    /// An error from `file`, on the second file.
    FailOnSecond,
}

struct Together {
    end: End,
    checked: Mutex<u32>,
}

struct State {
    end: End,
    files: Vec<SafePath>,
}

impl Rule for Together {
    fn check(&self, _: &FileInput<'_>, _: &mut Vec<Finding>) -> Result<(), ScanError> {
        *self.checked.lock().unwrap() += 1;
        Ok(())
    }

    fn scan_state(&self) -> Option<Box<dyn ScanState>> {
        Some(Box::new(State {
            end: self.end,
            files: Vec::new(),
        }))
    }
}

impl ScanState for State {
    fn file(&mut self, file: &FileInput<'_>, _: &mut Vec<Finding>) -> Result<(), ScanError> {
        self.files.push(file.path.clone());
        if matches!(self.end, End::FailOnSecond) && self.files.len() == 2 {
            return Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "state bound reached",
            ));
        }
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        match self.end {
            End::Quiet | End::FailOnSecond => Ok(()),
            End::Fail => Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "state bound reached",
            )),
            End::Report => {
                let first = self.files.first().cloned().unwrap();
                out.push(Finding::new(
                    ID,
                    Level::Block,
                    first,
                    2,
                    0,
                    "cross-file test finding",
                ));
                Ok(())
            }
        }
    }
}

fn rule(end: End) -> Together {
    Together {
        end,
        checked: Mutex::new(0),
    }
}

fn tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "x = 1\ny = 2\n").unwrap();
    std::fs::write(dir.path().join("b.py"), "z = 3\n").unwrap();
    dir
}

#[test]
fn state_sees_every_file_instead_of_check_and_a_quiet_state_is_clean() {
    let dir = tree();
    let r = rule(End::Quiet);
    let report = scan_tree(dir.path(), &Policy::embedded_default().unwrap(), &[&r]);
    assert_eq!(report.verdict(), Verdict::Clean);
    assert_eq!(
        *r.checked.lock().unwrap(),
        0,
        "check must not run when a state exists"
    );
}

#[test]
fn findings_made_at_the_end_count() {
    let dir = tree();
    let r = rule(End::Report);
    let report = scan_tree(dir.path(), &Policy::embedded_default().unwrap(), &[&r]);
    assert_eq!(report.verdict(), Verdict::Block);
}

#[test]
fn a_failing_state_fails_closed() {
    let dir = tree();
    for end in [End::Fail, End::FailOnSecond] {
        let r = rule(end);
        let policy = Policy::embedded_default().unwrap();
        assert_eq!(
            scan_tree(dir.path(), &policy, &[&r]).verdict(),
            Verdict::Error
        );
        let r = rule(end);
        let text = scan_text("a.py", b"x = 1\n", &policy, &[&r]).verdict();
        let want = if matches!(end, End::Fail) {
            Verdict::Error
        } else {
            Verdict::Clean
        };
        assert_eq!(text, want);
        let r = rule(end);
        assert_eq!(
            scan_patch(PATCH.as_bytes(), &policy, &[&r]).verdict(),
            Verdict::Error
        );
    }
}

const PATCH: &str = "\
diff --git a/a.py b/a.py
index 3b18e51..a9f1c2d 100644
--- a/a.py
+++ b/a.py
@@ -10,1 +10,3 @@ ctx
 ctx
+one
+two
diff --git a/b.py b/b.py
index 3b18e51..a9f1c2d 100644
--- a/b.py
+++ b/b.py
@@ -1,1 +1,2 @@
 x
+y
";

#[test]
fn a_late_finding_in_a_patch_gets_its_file_line() {
    let r = rule(End::Report);
    let report = scan_patch(
        PATCH.as_bytes(),
        &Policy::embedded_default().unwrap(),
        &[&r],
    );
    assert_eq!(report.verdict(), Verdict::Block);
    // Line 2 of the added lines of a.py is new-file line 12.
    assert_eq!(report.findings()[0].line(), 12);
}
