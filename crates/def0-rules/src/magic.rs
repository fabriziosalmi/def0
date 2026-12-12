//! Binary content rules D0-BYTE-006..008 (SPEC §14).

use def0_core::engine::{FileInput, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};

use crate::hit;
use crate::text::{Magic, file_magic, is_media_named, is_text_named};

const DISGUISED: RuleId = RuleId::from_static("D0-BYTE-006");
const BLOB: RuleId = RuleId::from_static("D0-BYTE-007");
const OVERSIZE: RuleId = RuleId::from_static("D0-BYTE-008");

fn executable_or_archive(file: &FileInput<'_>) -> bool {
    matches!(file_magic(file), Some(Magic::Executable | Magic::Archive))
}

fn disguised(file: &FileInput<'_>) -> bool {
    let p = file.path.as_match();
    is_text_named(p) || is_media_named(p)
}

/// D0-BYTE-006: an executable or archive behind a source, text or media name.
pub struct Disguised;

impl Rule for Disguised {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if executable_or_archive(file) && disguised(file) {
            hit(
                out,
                DISGUISED,
                Level::Block,
                file,
                (0, 0),
                "Executable or archive disguised under a source, text or media file name. Remove it.",
            );
        }
        Ok(())
    }
}

/// D0-BYTE-007: any other executable or archive. The rule sees a file, not
/// whether git tracks it, so the message does not say (D-049).
pub struct Blob;

impl Rule for Blob {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if executable_or_archive(file) && !disguised(file) {
            hit(
                out,
                BLOB,
                Level::Flag,
                file,
                (0, 0),
                "Executable or archive: its content cannot be reviewed as text. Verify where it comes from.",
            );
        }
        Ok(())
    }
}

/// D0-BYTE-008: a file too large to read.
pub struct Oversize;

impl Rule for Oversize {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if file.content.is_none() && !file.symlink {
            hit(
                out,
                OVERSIZE,
                Level::Flag,
                file,
                (0, 0),
                "File larger than max_file_bytes was not scanned. Review it or raise the limit in the policy.",
            );
        }
        Ok(())
    }
}
