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
/// Largest journal `verify` will read.
pub const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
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
            "journal does not end with a newline: truncated or tampered",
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

/// Appends one entry under an exclusive lock, chained to the previous one.
/// The stored timestamp never goes below the previous entry's, so the
/// journal stays ordered even when concurrent writers race for the lock.
///
/// # Errors
/// Any I/O error, a journal path that is not a regular file, a journal whose
/// last entry cannot be read, invalid rule ids, or a lock failure.
pub fn append(
    path: &Path,
    ts: u64,
    target: &str,
    verdict: Verdict,
    rule_ids: &[String],
) -> Result<(), ScanError> {
    if let Ok(meta) = fs::metadata(path)
        && !meta.is_file()
    {
        return Err(jerr("journal path is not a regular file"));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(|_| jerr("cannot open journal"))?;
    file.lock().map_err(|_| jerr("cannot lock journal"))?;
    let (prev, prev_ts) = last_entry(&mut file)?;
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
    file.write_all(&line)
        .map_err(|_| jerr("cannot write journal"))?;
    file.sync_data().map_err(|_| jerr("cannot sync journal"))?;
    // The lock is released when `file` is dropped.
    Ok(())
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
    let mut prev = GENESIS.to_owned();
    let mut prev_ts = 0u64;
    let mut count = 0u64;
    let mut anchor_seen = anchor.is_none_or(|a| a == GENESIS);
    if !buf.is_empty() {
        let Some(body) = buf.strip_suffix(b"\n") else {
            return Err(jerr(
                "journal does not end with a newline: truncated or tampered",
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
}
