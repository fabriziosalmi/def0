//! How Claude Code applies an `Edit`, reproduced so the hook judges the file
//! Claude Code would write (SPEC §15, D-017). Behaviour observed in Claude Code
//! 2.1.332: the file is decoded (UTF-16 LE with its BOM, else UTF-8) and CRLF
//! turned into LF. `old_string` must be found in that text without its BOM
//! (the check before the edit), and is then found again in the text with its
//! BOM, where the edit happens. It is found exactly, else after
//! folding curly quotes, else after turning `\uXXXX` escapes into characters
//! (or characters into the escapes the file holds); `new_string` gets the same
//! treatment; deleting text that does not end in a newline also deletes the
//! newline after it. JavaScript strings count UTF-16 units, so lengths here do.

/// Bytes compared at most while looking for an escaped `old_string`: past this
/// the edit is reported as not reproducible (the hook denies) instead of
/// letting a quadratic search run into the hook timeout.
const SEARCH_BUDGET: u64 = 200_000_000;

/// The file text Claude Code edits, its BOM kept (U+FEFF), or `None` when it
/// refuses to edit the file (UTF-16 BE, a NUL in the first 8000 bytes, or
/// bytes that are not UTF-8).
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<String> {
    let text = if bytes.starts_with(b"\xff\xfe") {
        let units: Vec<u16> = bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        if bytes.starts_with(b"\xfe\xff") || bytes[..bytes.len().min(8000)].contains(&0) {
            return None;
        }
        String::from_utf8(bytes.to_vec()).ok()?
    };
    Some(text.replace("\r\n", "\n"))
}

/// UTF-16 length of a string, as JavaScript's `length`.
fn units(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// Length of `s` once every non-ASCII UTF-16 unit is written `\uXXXX`.
fn escaped_len(s: &str) -> usize {
    s.chars()
        .map(|c| if c.is_ascii() { 1 } else { 6 * c.len_utf16() })
        .sum()
}

fn has_unicode_escape(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(6)
        .any(|w| w[0] == b'\\' && w[1] == b'u' && w[2..].iter().all(u8::is_ascii_hexdigit))
}

fn fold_quotes(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201c}' | '\u{201d}' => '"',
            c => c,
        })
        .collect()
}

/// `\uXXXX` escapes turned into characters; an escaped backslash stays as is.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u16> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'\\') {
            out.extend([u16::from(b'\\'), u16::from(b'\\')]);
            i += 2;
        } else if b[i] == b'\\'
            && b.get(i + 1) == Some(&b'u')
            && b.len() >= i + 6
            && b[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
        {
            let hex = std::str::from_utf8(&b[i + 2..i + 6]).unwrap_or("0");
            out.push(u16::from_str_radix(hex, 16).unwrap_or(0));
            i += 6;
        } else {
            // Copy one whole character.
            let ch = s[i..].chars().next().unwrap_or('\u{fffd}');
            let mut buf = [0u16; 2];
            out.extend_from_slice(ch.encode_utf16(&mut buf));
            i += ch.len_utf8();
        }
    }
    String::from_utf16_lossy(&out)
}

/// Backslashes right before byte `at` of `s`.
fn backslashes_before(s: &[u8], at: usize) -> usize {
    s[..at].iter().rev().take_while(|&&c| c == b'\\').count()
}

/// One UTF-16 unit of the needle: a literal ASCII byte or an escaped unit.
#[derive(Clone, Copy)]
enum Unit {
    Ascii(u8),
    Escaped(u16),
}

fn needle_units(s: &str) -> Vec<Unit> {
    let mut out = Vec::new();
    for c in s.chars() {
        if c.is_ascii() {
            out.push(Unit::Ascii(c as u8));
        } else {
            let mut buf = [0u16; 2];
            out.extend(c.encode_utf16(&mut buf).iter().map(|&u| Unit::Escaped(u)));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u16> {
    (b as char).to_digit(16).and_then(|d| u16::try_from(d).ok())
}

/// The escaped form of `needle` in `hay` (where `needle` has characters and
/// `hay` has `\uXXXX`), when it is found with every escape unescaped (even
/// backslashes before it) and that text first occurs there. Err: over budget.
fn escaped_match<'h>(needle: &str, hay: &'h str, budget: &mut u64) -> Result<Option<&'h str>, ()> {
    if !backslashes_before(needle.as_bytes(), needle.len()).is_multiple_of(2) {
        return Ok(None);
    }
    let units = needle_units(needle);
    let total = escaped_len(needle);
    let h = hay.as_bytes();
    if total > h.len() {
        return Ok(None);
    }
    // Offsets, in the escaped form, that must not follow an odd run of backslashes.
    let mut guards = Vec::new();
    if needle.starts_with('\\') {
        guards.push(0);
    }
    let mut off = 0;
    for u in &units {
        match u {
            Unit::Ascii(_) => off += 1,
            Unit::Escaped(_) => {
                guards.push(off);
                off += 6;
            }
        }
    }
    'start: for a in 0..=h.len() - total {
        let mut p = a;
        for u in &units {
            *budget = budget.saturating_add(1);
            if *budget > SEARCH_BUDGET {
                return Err(());
            }
            match *u {
                Unit::Ascii(c) => {
                    if h[p] != c {
                        continue 'start;
                    }
                    p += 1;
                }
                Unit::Escaped(v) => {
                    if h[p] != b'\\' || h[p + 1] != b'u' {
                        continue 'start;
                    }
                    let mut got = 0u16;
                    for &d in &h[p + 2..p + 6] {
                        match hex_val(d) {
                            Some(x) => got = got * 16 + x,
                            None => continue 'start,
                        }
                    }
                    if got != v {
                        continue 'start;
                    }
                    p += 6;
                }
            }
        }
        if guards
            .iter()
            .all(|g| backslashes_before(h, a + g).is_multiple_of(2))
        {
            // The match is pure ASCII, so `a` and `a + total` are char boundaries.
            let found = &hay[a..a + total];
            return Ok((hay.find(found) == Some(a)).then_some(found));
        }
    }
    Ok(None)
}

/// The text in `file` that Claude Code takes `old` to mean (`mct`).
fn find_actual(file: &str, old: &str, budget: &mut u64) -> Result<Option<String>, ()> {
    if file.contains(old) {
        return Ok(Some(old.to_owned()));
    }
    let folded_file = fold_quotes(file);
    if let Some(bi) = folded_file.find(&fold_quotes(old)) {
        // Folding keeps every character, so char positions carry over.
        let start = folded_file[..bi].chars().count();
        return Ok(Some(
            file.chars().skip(start).take(old.chars().count()).collect(),
        ));
    }
    if has_unicode_escape(old) {
        let u = unescape(old);
        if u != old && file.contains(&u) {
            return Ok(Some(u));
        }
    }
    if !old.is_ascii() {
        if escaped_len(old) > units(file) || !file.contains("\\u") {
            return Ok(None);
        }
        return Ok(escaped_match(old, file, budget)?.map(str::to_owned));
    }
    Ok(None)
}

/// Whether the character before position `i` opens a quote (`G`).
fn opens(chars: &[char], i: usize) -> bool {
    i == 0
        || matches!(
            chars[i - 1],
            ' ' | '\t' | '\n' | '\r' | '(' | '[' | '{' | '\u{2014}' | '\u{2013}'
        )
}

/// Straight quotes in `new` made curly when the file's text was curly (`mNi`).
fn curl_quotes(old: &str, actual: &str, new: &str) -> String {
    if old == actual {
        return new.to_owned();
    }
    let dq = actual.contains(['\u{201c}', '\u{201d}']);
    let sq = actual.contains(['\u{2018}', '\u{2019}']);
    let mut out: Vec<char> = new.chars().collect();
    if dq {
        let src = out.clone();
        for (i, c) in out.iter_mut().enumerate() {
            if *c == '"' {
                *c = if opens(&src, i) {
                    '\u{201c}'
                } else {
                    '\u{201d}'
                };
            }
        }
    }
    if sq {
        let src = out.clone();
        for (i, c) in out.iter_mut().enumerate() {
            if *c == '\'' {
                let letter = |j: Option<usize>| {
                    j.and_then(|j| src.get(j))
                        .is_some_and(|c| c.is_alphabetic())
                };
                *c = if letter(i.checked_sub(1)) && letter(Some(i + 1)) {
                    '\u{2019}'
                } else if opens(&src, i) {
                    '\u{2018}'
                } else {
                    '\u{2019}'
                };
            }
        }
    }
    out.into_iter().collect()
}

/// `new` written in the file's escaping when the file held escapes (`fe`).
fn match_escapes(old: &str, actual: &str, new: &str, budget: &mut u64) -> Result<String, ()> {
    if old == actual {
        return Ok(new.to_owned());
    }
    if !old.is_ascii()
        && escaped_len(old) == units(actual)
        && escaped_match(old, actual, budget)?.is_some()
    {
        // The hex digits the file uses for each unit, and its letter case.
        let a = actual.as_bytes();
        let mut map: Vec<(u16, String)> = Vec::new();
        let (mut upper, mut lower) = (0usize, 0usize);
        let mut p = 0;
        for u in needle_units(old) {
            match u {
                Unit::Ascii(_) => p += 1,
                Unit::Escaped(v) => {
                    let hex = String::from_utf8_lossy(&a[p + 2..p + 6]).into_owned();
                    upper += hex.bytes().filter(|b| (b'A'..=b'F').contains(b)).count();
                    lower += hex.bytes().filter(|b| (b'a'..=b'f').contains(b)).count();
                    map.retain(|(k, _)| *k != v);
                    map.push((v, hex));
                    p += 6;
                }
            }
        }
        let mut out = String::with_capacity(new.len());
        for c in new.chars() {
            if c.is_ascii() {
                out.push(c);
                continue;
            }
            let mut buf = [0u16; 2];
            for &unit in c.encode_utf16(&mut buf).iter() {
                out.push_str("\\u");
                match map.iter().find(|(k, _)| *k == unit) {
                    Some((_, hex)) => out.push_str(hex),
                    None if upper > lower => out.push_str(&format!("{unit:04X}")),
                    None => out.push_str(&format!("{unit:04x}")),
                }
            }
        }
        return Ok(out);
    }
    if has_unicode_escape(old) && unescape(old) == actual {
        return Ok(unescape(new));
    }
    Ok(new.to_owned())
}

/// Why an edit cannot be reproduced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotApplied {
    /// `old_string` is not in the file: Claude Code fails the edit too.
    NotFound,
    /// The escaped search went past its budget.
    TooComplex,
}

/// `file` after one Claude Code `Edit`.
///
/// # Errors
/// [`NotApplied`] when the edit cannot be reproduced.
pub fn apply(file: &str, old: &str, new: &str, replace_all: bool) -> Result<String, NotApplied> {
    // The check before the edit reads the file without its BOM (`fC`); the
    // edit itself works on the text with it (`buildNewText`).
    let checked = file.strip_prefix('\u{feff}').unwrap_or(file);
    if old.is_empty() {
        // An empty `old_string` writes the whole file, keeping its BOM (`nQt`).
        // Claude Code also takes a file of blanks; judging fewer cases is stricter.
        return match (checked.is_empty(), file.starts_with('\u{feff}')) {
            (false, _) => Err(NotApplied::NotFound),
            (true, true) if !new.is_empty() && !new.starts_with('\u{feff}') => {
                Ok(format!("\u{feff}{new}"))
            }
            (true, _) => Ok(new.to_owned()),
        };
    }
    let mut budget = 0u64;
    let too = |()| NotApplied::TooComplex;
    if find_actual(checked, old, &mut budget)
        .map_err(too)?
        .is_none()
    {
        return Err(NotApplied::NotFound);
    }
    let actual = find_actual(file, old, &mut budget)
        .map_err(too)?
        .unwrap_or_else(|| old.to_owned());
    let new =
        match_escapes(old, &actual, &curl_quotes(old, &actual, new), &mut budget).map_err(too)?;
    // Deleting text also deletes the newline right after it (`gEs`).
    let target =
        if new.is_empty() && !actual.ends_with('\n') && file.contains(&format!("{actual}\n")) {
            format!("{actual}\n")
        } else {
            actual
        };
    if !file.contains(&target) {
        // Claude Code leaves the file unchanged and fails the edit.
        return Err(NotApplied::NotFound);
    }
    Ok(if replace_all {
        file.replace(&target, &new)
    } else {
        file.replacen(&target, &new, 1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_first_or_all() {
        assert_eq!(apply("a b a", "a", "c", false).as_deref(), Ok("c b a"));
        assert_eq!(apply("a b a", "a", "c", true).as_deref(), Ok("c b c"));
        assert_eq!(apply("a", "z", "c", false), Err(NotApplied::NotFound));
        assert_eq!(apply("", "", "new", false).as_deref(), Ok("new"));
        assert_eq!(apply("x", "", "new", false), Err(NotApplied::NotFound));
    }

    #[test]
    fn curly_quotes_match_and_carry_over() {
        let file = "say \u{201c}hi\u{201d} now";
        assert_eq!(
            apply(file, "\"hi\"", "\"yo\"", false).as_deref(),
            Ok("say \u{201c}yo\u{201d} now")
        );
        // Deleting a quote the file has curly.
        assert_eq!(apply("a\u{2018}b", "'", "", false).as_deref(), Ok("ab"));
    }

    #[test]
    fn escapes_in_old_string_match_characters() {
        let file = "x = 'caf\u{e9}'\n";
        assert_eq!(
            apply(file, "caf\\u00e9", "\\u202e", false).as_deref(),
            Ok("x = '\u{202e}'\n")
        );
    }

    #[test]
    fn characters_in_old_string_match_escapes() {
        let file = "s = \"caf\\u00E9\"\n";
        assert_eq!(
            apply(file, "caf\u{e9}", "\u{202e}", false).as_deref(),
            Ok("s = \"\\u202E\"\n")
        );
    }

    #[test]
    fn an_escape_after_an_odd_run_of_backslashes_is_not_a_character() {
        // `\\u00e9` is an escaped backslash and the text `u00e9`, not `é`.
        assert_eq!(
            apply("\\\\u00e9", "\u{e9}", "x", false),
            Err(NotApplied::NotFound)
        );
    }

    #[test]
    fn an_escaped_match_must_be_the_first_occurrence_of_its_text() {
        // The escaped text first occurs inside `\\u00e9`, where it is no escape.
        assert_eq!(
            apply("\\\\u00e9 \\u00e9", "\u{e9}", "x", false),
            Err(NotApplied::NotFound)
        );
    }

    #[test]
    fn the_check_ignores_the_bom_and_the_edit_keeps_it() {
        // Red-team round 2: the check finds the escaped text in the body, the
        // edit then matches the BOM and the `X` after it at the start.
        let file = "\u{feff}X = 1\nm = \"\\ufeffX\"\n";
        assert_eq!(
            apply(file, "\u{feff}X", "\u{202e}X", false).as_deref(),
            Ok("\u{202e}X = 1\nm = \"\\ufeffX\"\n")
        );
        assert_eq!(
            apply("\u{feff}", "", "a", false).as_deref(),
            Ok("\u{feff}a")
        );
        assert_eq!(
            apply("\u{feff}a", "a", "b", false).as_deref(),
            Ok("\u{feff}b")
        );
    }

    #[test]
    fn deletion_takes_the_newline() {
        assert_eq!(apply("a ZZ\nb", "ZZ", "", false).as_deref(), Ok("a b"));
        assert_eq!(apply("a ZZ b", "ZZ", "", false).as_deref(), Ok("a  b"));
    }

    #[test]
    fn decoding() {
        assert_eq!(decode(b"a\r\nb").as_deref(), Some("a\nb"));
        assert_eq!(decode(b"\xef\xbb\xbfa").as_deref(), Some("\u{feff}a"));
        assert_eq!(decode(b"\xff\xfea\0b\0").as_deref(), Some("\u{feff}ab"));
        assert_eq!(decode(b"\xfe\xff\0a"), None);
        assert_eq!(decode(b"a\0b"), None);
        assert_eq!(decode(b"caf\xe9"), None);
    }
}
