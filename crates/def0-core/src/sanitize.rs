//! Agent output barrier (SPEC §6).
//!
//! Every attacker-controlled string that reaches a report goes through
//! [`sanitize_for_agent`]. File content never reaches a report at all: this
//! module only exists for metadata such as paths.

/// Default cap for a sanitized string, in output characters.
pub const DEFAULT_MAX_CHARS: usize = 256;

const TRUNCATED: &str = "...[truncated]";

fn is_allowed(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '/' | '+' | '@' | '-' | ' ')
}

/// Keeps ASCII `[A-Za-z0-9._/+@-]` and space; every other character becomes
/// `\u{XXXX}` (so a backslash in the output always starts an escape). The
/// result never exceeds `max_chars` plus the truncation suffix.
#[must_use]
pub fn sanitize_for_agent(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars) + TRUNCATED.len());
    let mut used = 0usize;
    for ch in s.chars() {
        let piece = if is_allowed(ch) {
            ch.to_string()
        } else {
            format!("\\u{{{:04X}}}", u32::from(ch))
        };
        if used + piece.len() > max_chars {
            out.push_str(TRUNCATED);
            return out;
        }
        used += piece.len();
        out.push_str(&piece);
    }
    out
}

/// True when `s` has exactly the shape [`sanitize_for_agent`] produces:
/// allowed characters, `\u{XXXX}` escapes and an optional truncation suffix.
#[must_use]
pub fn is_sanitized(s: &str) -> bool {
    let body = s.strip_suffix(TRUNCATED).unwrap_or(s);
    let mut rest = body;
    while let Some(ch) = rest.chars().next() {
        if ch == '\\' {
            let Some(esc) = rest.strip_prefix("\\u{") else {
                return false;
            };
            let Some(end) = esc.find('}') else {
                return false;
            };
            let hex = &esc[..end];
            let valid = (4..=6).contains(&hex.len())
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                && u32::from_str_radix(hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .is_some_and(|c| !is_allowed(c));
            if !valid {
                return false;
            }
            rest = &esc[end + 1..];
        } else if is_allowed(ch) {
            rest = &rest[ch.len_utf8()..];
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_plain_paths() {
        assert_eq!(
            sanitize_for_agent("src/main.rs", DEFAULT_MAX_CHARS),
            "src/main.rs"
        );
    }

    #[test]
    fn escapes_bidi_controls_and_backslash() {
        let hostile = "a\u{202E}b\x1b[31m\\c\n";
        let out = sanitize_for_agent(hostile, DEFAULT_MAX_CHARS);
        assert_eq!(out, "a\\u{202E}b\\u{001B}\\u{005B}31m\\u{005C}c\\u{000A}");
        assert!(out.chars().all(|c| c.is_ascii() && !c.is_ascii_control()));
    }

    #[test]
    fn escapes_markup_and_quotes() {
        let out = sanitize_for_agent("<b>\"x\"`y`", DEFAULT_MAX_CHARS);
        assert!(!out.contains('<') && !out.contains('"') && !out.contains('`'));
    }

    #[test]
    fn truncates_without_splitting_an_escape() {
        let out = sanitize_for_agent("abc\u{202E}def", 5);
        assert_eq!(out, "abc...[truncated]");
        let long = "x".repeat(1000);
        assert_eq!(
            sanitize_for_agent(&long, 10).len(),
            10 + "...[truncated]".len()
        );
    }

    #[test]
    fn is_sanitized_accepts_output_and_rejects_raw() {
        for raw in [
            "src/a.rs",
            "evil\u{202E}x\n{\"x\":1}",
            "\\",
            "\u{1F600}",
            &"y".repeat(500),
        ] {
            let out = sanitize_for_agent(raw, DEFAULT_MAX_CHARS);
            assert!(is_sanitized(&out), "{out}");
        }
        for bad in [
            "a\u{202E}b",
            "a\nb",
            "\\u{41}",
            "\\u{0041}",
            "\\u{zz}",
            "\\x",
            "a\"b",
            "[x]",
        ] {
            assert!(!is_sanitized(bad), "{bad:?}");
        }
    }
}
