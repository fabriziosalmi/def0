//! Append-only incident journal with a SHA-256 hash chain (SPEC §10).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ScanError;
use crate::model::{ErrorKind, RuleId, Verdict};
use crate::report::MAX_VERDICT_RULE_IDS as MAX_RULE_IDS;
use crate::sanitize::{DEFAULT_MAX_CHARS, is_sanitized, sanitize_for_agent};

/// `prev` of the first entry.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// Largest journal `verify` will read, and so the largest `append` will
/// grow (SPEC §10): an append that would pass it is refused.
pub const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
/// Target of the entry `repair` appends.
pub const REPAIR_TARGET: &str = "def0-journal-repair";
/// Largest single entry line accepted.
const MAX_LINE_BYTES: u64 = 64 * 1024;

#[derive(Serialize)]
struct Body<'a> {
    v: u32,
    ts: u64,
    target: &'a str,
    verdict: &'a str,
    rule_ids: &'a [String],
    prev: &'a str,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    v: u32,
    ts: u64,
    target: String,
    verdict: String,
    rule_ids: Vec<String>,
    prev: String,
    hash: String,
}

impl Entry {
    fn body(&self) -> Body<'_> {
        Body {
            v: self.v,
            ts: self.ts,
            target: &self.target,
            verdict: &self.verdict,
            rule_ids: &self.rule_ids,
            prev: &self.prev,
        }
    }
}

fn jerr(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Journal, detail)
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX[usize::from(b >> 4)]));
        s.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    s
}

fn chain_hash(body: &Body<'_>) -> Result<String, ScanError> {
    let json = serde_json::to_vec(body).map_err(|_| jerr("cannot serialize journal entry"))?;
    let mut h = Sha256::new();
    h.update(body.prev.as_bytes());
    h.update(b"\n");
    h.update(&json);
    Ok(hex(&h.finalize()))
}

/// Reads `(hash, ts)` of the last entry, or `(GENESIS, 0)` for an empty journal.
fn last_entry(file: &mut File) -> Result<(String, u64), ScanError> {
    let len = file
        .metadata()
        .map_err(|_| jerr("cannot stat journal"))?
        .len();
    if len == 0 {
        return Ok((GENESIS.to_owned(), 0));
    }
    let start = len.saturating_sub(MAX_LINE_BYTES + 1);
    file.seek(SeekFrom::Start(start))
        .map_err(|_| jerr("cannot seek journal"))?;
    let mut tail = Vec::new();
    file.read_to_end(&mut tail)
        .map_err(|_| jerr("cannot read journal"))?;
    let Some(body) = tail.strip_suffix(b"\n") else {
        return Err(jerr(
            "journal does not end with a newline: truncated or tampered (see `def0 journal repair`)",
        ));
    };
    let line = match body.iter().rposition(|&b| b == b'\n') {
        Some(i) => &body[i + 1..],
        None if start == 0 => body,
        None => return Err(jerr("last journal line is too long")),
    };
    let entry: Entry =
        serde_json::from_slice(line).map_err(|_| jerr("last journal entry is not valid"))?;
    check_semantics(&entry, 0).map_err(jerr)?;
    Ok((entry.hash, entry.ts))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Content rules every entry written by [`append`] satisfies; a re-chained
/// forgery that breaks any of them is refused even though its hashes match.
fn check_semantics(e: &Entry, prev_ts: u64) -> Result<(), &'static str> {
    if e.v != 1 {
        return Err("unsupported entry version");
    }
    if !matches!(e.verdict.as_str(), "FLAG" | "BLOCK" | "ERROR") {
        return Err("entry verdict is not FLAG, BLOCK or ERROR");
    }
    if !is_sanitized(&e.target) {
        return Err("entry target is not sanitized");
    }
    if e.rule_ids.len() > MAX_RULE_IDS || !e.rule_ids.iter().all(|r| RuleId::new(r).is_some()) {
        return Err("entry rule ids are not valid");
    }
    if e.ts < prev_ts {
        return Err("entry timestamps go backwards");
    }
    if !is_hex64(&e.prev) || !is_hex64(&e.hash) {
        return Err("entry hash fields are malformed");
    }
    Ok(())
}

/// Opens the journal for reading and appending, under an exclusive lock
/// released when the file is dropped.
fn open_locked(path: &Path, create: bool) -> Result<File, ScanError> {
    match fs::metadata(path) {
        Ok(meta) if !meta.is_file() => return Err(jerr("journal path is not a regular file")),
        Err(_) if !create => return Err(jerr("journal path is not a regular file")),
        _ => {}
    }
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(create)
        .open(path)
        .map_err(|_| jerr("cannot open journal"))?;
    file.lock().map_err(|_| jerr("cannot lock journal"))?;
    Ok(file)
}

/// Appends one entry under an exclusive lock, chained to the previous one.
/// The stored timestamp never goes below the previous entry's, so the
/// journal stays ordered even when concurrent writers race for the lock.
///
/// # Errors
/// Any I/O error, a journal path that is not a regular file, a journal whose
/// last entry cannot be read, invalid rule ids, a lock failure, or a journal
/// that the entry would grow past [`MAX_JOURNAL_BYTES`].
pub fn append(
    path: &Path,
    ts: u64,
    target: &str,
    verdict: Verdict,
    rule_ids: &[String],
) -> Result<(), ScanError> {
    let mut file = open_locked(path, true)?;
    append_locked(&mut file, ts, target, verdict, rule_ids, MAX_JOURNAL_BYTES)
}

/// [`append`] on a file already open and locked. The file never grows past
/// `max`, and a failed write or sync cuts it back to its length before the
/// call, so a failing append does not leave a torn line behind.
fn append_locked(
    file: &mut File,
    ts: u64,
    target: &str,
    verdict: Verdict,
    rule_ids: &[String],
    max: u64,
) -> Result<(), ScanError> {
    let len = file
        .metadata()
        .map_err(|_| jerr("cannot stat journal"))?
        .len();
    let (prev, prev_ts) = last_entry(file)?;
    let entry = {
        let target = sanitize_for_agent(target, DEFAULT_MAX_CHARS);
        let ts = ts.max(prev_ts);
        let body = Body {
            v: 1,
            ts,
            target: &target,
            verdict: verdict.as_str(),
            rule_ids,
            prev: &prev,
        };
        let hash = chain_hash(&body)?;
        Entry {
            v: 1,
            ts,
            target: target.clone(),
            verdict: verdict.as_str().to_owned(),
            rule_ids: rule_ids.to_vec(),
            prev,
            hash,
        }
    };
    check_semantics(&entry, prev_ts).map_err(jerr)?;
    let mut line =
        serde_json::to_vec(&entry).map_err(|_| jerr("cannot serialize journal entry"))?;
    line.push(b'\n');
    if len.saturating_add(line.len() as u64) > max {
        return Err(jerr(
            "journal is full: verify it, keep its head hash and start a new one (SPEC §10)",
        ));
    }
    let written = file
        .write_all(&line)
        .map_err(|_| jerr("cannot write journal"))
        .and_then(|()| file.sync_data().map_err(|_| jerr("cannot sync journal")));
    if written.is_err() {
        // Best effort: when the cut fails too, the next append reports the
        // torn line and `repair` removes it.
        let _ = file.set_len(len).and_then(|()| file.sync_data());
    }
    written
}

/// Result of a successful [`repair`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repaired {
    /// Complete entries kept, not counting the repair entry.
    pub entries: u64,
    /// Bytes of the torn last line that were removed; 0 when the journal was
    /// intact and nothing was changed.
    pub removed_bytes: u64,
    /// The last line was a complete entry that lacked only its newline: the
    /// newline was written back and the entry kept (D-047).
    pub newline_restored: bool,
}

/// Removes a torn last line (an append that stopped before its newline),
/// after checking that every complete entry before it verifies, and records
/// the repair as an `ERROR` entry chained to the last complete one. A last
/// line that is a whole, chained entry missing only its newline is kept and
/// the newline written back, never dropped (D-047). An intact journal is
/// left unchanged. The anchors of complete entries stay valid.
///
/// # Errors
/// A journal that is missing or not a regular file, larger than
/// [`MAX_JOURNAL_BYTES`], whose complete entries do not verify, whose torn
/// tail is longer than one entry can be, or any I/O or lock failure.
pub fn repair(path: &Path, ts: u64) -> Result<Repaired, ScanError> {
    repair_with(path, ts, MAX_JOURNAL_BYTES)
}

fn repair_with(path: &Path, ts: u64, max: u64) -> Result<Repaired, ScanError> {
    let mut file = open_locked(path, false)?;
    let mut buf = Vec::new();
    (&mut file)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| jerr("cannot read journal"))?;
    if buf.len() as u64 > max {
        return Err(jerr("journal too large to repair"));
    }
    if buf.is_empty() || buf.ends_with(b"\n") {
        let v = verify_bytes(&buf, None)?;
        return Ok(Repaired {
            entries: v.entries,
            removed_bytes: 0,
            newline_restored: false,
        });
    }
    // A complete entry that lost only its newline: dropping it would erase a
    // verdict, so the newline goes back and the entry stays.
    let mut whole = buf.clone();
    whole.push(b'\n');
    if let Ok(v) = verify_bytes(&whole, None) {
        file.write_all(b"\n")
            .and_then(|()| file.sync_data())
            .map_err(|_| jerr("cannot restore the missing newline"))?;
        append_locked(
            &mut file,
            ts,
            REPAIR_TARGET,
            Verdict::Error,
            &["D0-ERR-000".to_owned()],
            max,
        )?;
        return Ok(Repaired {
            entries: v.entries,
            removed_bytes: 0,
            newline_restored: true,
        });
    }
    let keep = buf.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let removed = (buf.len() - keep) as u64;
    if removed > MAX_LINE_BYTES {
        return Err(jerr(
            "journal tail is longer than one entry: not a torn append",
        ));
    }
    let v = verify_bytes(&buf[..keep], None)?;
    file.set_len(keep as u64)
        .and_then(|()| file.sync_data())
        .map_err(|_| jerr("cannot cut the torn line"))?;
    append_locked(
        &mut file,
        ts,
        REPAIR_TARGET,
        Verdict::Error,
        &["D0-ERR-000".to_owned()],
        max,
    )?;
    Ok(Repaired {
        entries: v.entries,
        removed_bytes: removed,
        newline_restored: false,
    })
}

/// Result of a successful [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub entries: u64,
    /// Hash of the last entry ([`GENESIS`] for an empty journal). Store it
    /// outside the journal and pass it back as `anchor` later.
    pub head: String,
}

/// Verifies the whole chain. With `anchor`, the journal must contain an
/// entry with that hash: this detects tail truncation and full rewrites,
/// which a keyless chain cannot detect on its own.
///
/// # Errors
/// Any edited, deleted, inserted or reordered entry; non-canonical bytes;
/// content no `append` would write; truncation; a missing anchor; I/O errors.
pub fn verify(path: &Path, anchor: Option<&str>) -> Result<Verified, ScanError> {
    if !fs::metadata(path).is_ok_and(|m| m.is_file()) {
        return Err(jerr("journal path is not a regular file"));
    }
    let file = File::open(path).map_err(|_| jerr("cannot open journal"))?;
    let mut buf = Vec::new();
    file.take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| jerr("cannot read journal"))?;
    if buf.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(jerr("journal too large to verify"));
    }
    verify_bytes(&buf, anchor)
}

/// [`verify`] on the journal's bytes.
fn verify_bytes(buf: &[u8], anchor: Option<&str>) -> Result<Verified, ScanError> {
    let mut prev = GENESIS.to_owned();
    let mut prev_ts = 0u64;
    let mut count = 0u64;
    let mut anchor_seen = anchor.is_none_or(|a| a == GENESIS);
    if !buf.is_empty() {
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Err(jerr(
                "journal does not end with a newline: truncated or tampered (see `def0 journal repair`)",
            ));
        };
        for (i, line) in body.split(|&b| b == b'\n').enumerate() {
            let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
            let entry: Entry = serde_json::from_slice(line)
                .map_err(|_| jerr("entry is not valid JSON").line(n))?;
            let canonical = serde_json::to_vec(&entry)
                .map_err(|_| jerr("cannot serialize journal entry").line(n))?;
            if canonical != line {
                return Err(jerr("entry bytes are not canonical").line(n));
            }
            check_semantics(&entry, prev_ts).map_err(|d| jerr(d).line(n))?;
            if entry.prev != prev {
                return Err(jerr("hash chain broken").line(n));
            }
            if chain_hash(&entry.body())? != entry.hash {
                return Err(jerr("entry hash mismatch").line(n));
            }
            anchor_seen |= anchor == Some(entry.hash.as_str());
            prev_ts = entry.ts;
            prev = entry.hash;
            count += 1;
        }
    }
    if !anchor_seen {
        return Err(jerr(
            "anchor hash not found: journal truncated or rewritten",
        ));
    }
    Ok(Verified {
        entries: count,
        head: prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn three(path: &Path) {
        append(path, 1, "repo-a", Verdict::Flag, &ids(&["D0-AI-001"])).unwrap();
        append(
            path,
            2,
            "repo-b",
            Verdict::Block,
            &ids(&["D0-NET-001", "D0-NET-002"]),
        )
        .unwrap();
        append(path, 3, "repo-c", Verdict::Error, &ids(&["D0-ERR-000"])).unwrap();
    }

    #[test]
    fn chain_verifies() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        assert!(verify(&p, None).is_err(), "missing journal is an error");
        three(&p);
        let v = verify(&p, None).unwrap();
        assert_eq!(v.entries, 3);
        assert_eq!(verify(&p, Some(&v.head)).unwrap().entries, 3);
        let first = fs::read_to_string(&p).unwrap();
        assert!(first.lines().next().unwrap().contains(GENESIS));
    }

    #[test]
    fn target_is_sanitized() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        append(&p, 1, "evil\u{202E}\n{\"x\":1}", Verdict::Flag, &[]).unwrap();
        let s = fs::read_to_string(&p).unwrap();
        assert_eq!(s.lines().count(), 1);
        assert!(!s.contains('\u{202E}'));
        assert_eq!(verify(&p, None).unwrap().entries, 1);
    }

    fn tampered(edit: impl Fn(&str) -> String) -> ScanError {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let s = fs::read_to_string(&p).unwrap();
        fs::write(&p, edit(&s)).unwrap();
        verify(&p, None).unwrap_err()
    }

    #[test]
    fn tampering_is_detected() {
        // Downgrade a verdict.
        assert_eq!(
            tampered(|s| s.replacen("\"BLOCK\"", "\"FLAG\"", 1)).kind(),
            ErrorKind::Journal
        );
        // Delete the middle entry.
        assert!(
            tampered(|s| {
                let l: Vec<&str> = s.lines().collect();
                format!("{}\n{}\n", l[0], l[2])
            })
            .line_number()
            .is_some()
        );
        // Swap two entries.
        tampered(|s| {
            let l: Vec<&str> = s.lines().collect();
            format!("{}\n{}\n{}\n", l[1], l[0], l[2])
        });
        // Truncate the last line.
        tampered(|s| s[..s.len() - 5].to_owned());
        // Reformat without changing meaning.
        tampered(|s| s.replacen("\"v\":1", "\"v\": 1", 1));
        // Extra field.
        tampered(|s| s.replacen("{\"v\":1", "{\"x\":0,\"v\":1", 1));
    }

    #[test]
    fn anchor_detects_tail_truncation_and_rewrite() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let head = verify(&p, None).unwrap().head;
        let s = fs::read_to_string(&p).unwrap();
        let two: String = s.lines().take(2).map(|l| format!("{l}\n")).collect();
        fs::write(&p, two).unwrap();
        assert_eq!(
            verify(&p, None).unwrap().entries,
            2,
            "without an anchor truncation is invisible"
        );
        assert!(verify(&p, Some(&head)).is_err());
        fs::write(&p, "").unwrap();
        assert!(verify(&p, Some(&head)).is_err());
    }

    #[test]
    fn timestamps_never_go_backwards() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        append(&p, 50, "a", Verdict::Flag, &[]).unwrap();
        append(&p, 10, "b", Verdict::Flag, &[]).unwrap();
        let s = fs::read_to_string(&p).unwrap();
        assert!(s.lines().nth(1).unwrap().contains("\"ts\":50"));
        assert_eq!(verify(&p, None).unwrap().entries, 2);
    }

    #[test]
    fn append_refuses_invalid_rule_ids() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        assert!(append(&p, 1, "a", Verdict::Flag, &ids(&["nope"])).is_err());
    }

    #[test]
    fn append_refuses_a_truncated_journal() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let s = fs::read_to_string(&p).unwrap();
        fs::write(&p, &s[..s.len() - 1]).unwrap();
        assert!(append(&p, 4, "x", Verdict::Flag, &[]).is_err());
    }

    #[test]
    fn concurrent_appends_keep_one_chain() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        std::thread::scope(|s| {
            for th in 0..8u64 {
                let p = &p;
                s.spawn(move || {
                    for k in 0..25u64 {
                        append(p, th * 100 + k, "t", Verdict::Flag, &[]).unwrap();
                    }
                });
            }
        });
        assert_eq!(verify(&p, None).unwrap().entries, 200);
    }

    /// Three entries followed by the first `cut` bytes of a fourth, as a
    /// killed append leaves them.
    fn torn(p: &Path, cut: usize) -> String {
        three(p);
        let intact = fs::read_to_string(p).unwrap();
        let fourth = r#"{"v":1,"ts":4,"target":"repo-d","verdict":"FLAG","rule_ids":[],"prev":"#;
        fs::write(p, format!("{intact}{}", &fourth[..cut])).unwrap();
        intact
    }

    #[test]
    fn repair_removes_a_torn_line_and_records_itself() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        let intact = torn(&p, 20);
        let head = verify_bytes(intact.as_bytes(), None).unwrap().head;
        assert!(append(&p, 5, "x", Verdict::Flag, &[]).is_err());
        assert!(verify(&p, None).is_err());

        let r = repair(&p, 6).unwrap();
        assert_eq!(
            r,
            Repaired {
                entries: 3,
                removed_bytes: 20,
                newline_restored: false
            }
        );
        let s = fs::read_to_string(&p).unwrap();
        assert!(
            s.starts_with(&intact),
            "complete entries are kept as they were"
        );
        let last = s.lines().last().unwrap();
        assert!(last.contains(REPAIR_TARGET) && last.contains("\"ERROR\""));
        assert!(last.contains(&format!("\"prev\":\"{head}\"")));
        // Anchors taken before the repair still verify, and appends resume.
        assert_eq!(verify(&p, Some(&head)).unwrap().entries, 4);
        append(&p, 7, "y", Verdict::Flag, &[]).unwrap();
        assert_eq!(verify(&p, Some(&head)).unwrap().entries, 5);
    }

    #[test]
    fn repair_keeps_a_complete_entry_that_lost_its_newline() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let intact = fs::read_to_string(&p).unwrap();
        let head = verify_bytes(intact.as_bytes(), None).unwrap().head;
        fs::write(&p, intact.strip_suffix('\n').unwrap()).unwrap();
        assert!(verify(&p, None).is_err());

        let r = repair(&p, 6).unwrap();
        assert_eq!(
            r,
            Repaired {
                entries: 3,
                removed_bytes: 0,
                newline_restored: true
            }
        );
        let s = fs::read_to_string(&p).unwrap();
        assert!(s.starts_with(&intact), "the last entry is kept whole");
        let last = s.lines().last().unwrap();
        assert!(last.contains(REPAIR_TARGET) && last.contains("\"ERROR\""));
        assert!(last.contains(&format!("\"prev\":\"{head}\"")));
        // The last entry's own anchor still verifies.
        assert_eq!(verify(&p, Some(&head)).unwrap().entries, 4);
    }

    #[test]
    fn repair_of_an_intact_journal_changes_nothing() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let before = fs::read(&p).unwrap();
        assert_eq!(
            repair(&p, 9).unwrap(),
            Repaired {
                entries: 3,
                removed_bytes: 0,
                newline_restored: false
            }
        );
        assert_eq!(fs::read(&p).unwrap(), before);
    }

    #[test]
    fn repair_refuses_tampering_and_leaves_the_file_alone() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        // A torn tail after an edited entry: the edit is not repairable.
        torn(&p, 20);
        let s = fs::read_to_string(&p).unwrap();
        fs::write(&p, s.replacen("\"BLOCK\"", "\"FLAG\"", 1)).unwrap();
        let before = fs::read(&p).unwrap();
        assert_eq!(repair(&p, 9).unwrap_err().kind(), ErrorKind::Journal);
        assert_eq!(fs::read(&p).unwrap(), before);
        // An intact but tampered journal is refused too.
        three(&t.path().join("k.jsonl"));
        let k = t.path().join("k.jsonl");
        let s = fs::read_to_string(&k).unwrap();
        fs::write(&k, s.replacen("\"BLOCK\"", "\"FLAG\"", 1)).unwrap();
        assert!(repair(&k, 9).is_err());
        // A tail longer than any entry is not a torn append.
        let l = t.path().join("l.jsonl");
        three(&l);
        let mut s = fs::read(&l).unwrap();
        s.extend(std::iter::repeat_n(b'x', 64 * 1024 + 1));
        fs::write(&l, &s).unwrap();
        assert!(repair(&l, 9).is_err());
        assert_eq!(fs::read(&l).unwrap(), s);
        // A missing journal is an error, not a new file.
        let m = t.path().join("m.jsonl");
        assert!(repair(&m, 9).is_err());
        assert!(!m.exists());
    }

    #[test]
    fn append_refuses_to_grow_a_journal_past_the_cap() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("j.jsonl");
        three(&p);
        let before = fs::read(&p).unwrap();
        let len = before.len() as u64;
        let mut f = open_locked(&p, false).unwrap();
        let e = append_locked(&mut f, 4, "x", Verdict::Flag, &[], len + 50).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Journal);
        drop(f);
        assert_eq!(
            fs::read(&p).unwrap(),
            before,
            "a refused append writes nothing"
        );
        // Below the cap the same append goes through.
        let mut f = open_locked(&p, false).unwrap();
        append_locked(&mut f, 4, "x", Verdict::Flag, &[], len + 4096).unwrap();
        drop(f);
        assert_eq!(verify(&p, None).unwrap().entries, 4);
    }
}
