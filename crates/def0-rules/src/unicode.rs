//! Unicode, line-hiding and source-encoding rules D0-BYTE-001..005, 009 (SPEC §14).

use std::sync::LazyLock;

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{ErrorKind, Finding, Level, RuleId, ScanError};
use regex::Regex;

use crate::hit;
use crate::lex;
use crate::text::{decode, is_source, position};

const BIDI: RuleId = RuleId::from_static("D0-BYTE-001");
const TAGS: RuleId = RuleId::from_static("D0-BYTE-002");
const HOMOGLYPH: RuleId = RuleId::from_static("D0-BYTE-003");
const INVISIBLE: RuleId = RuleId::from_static("D0-BYTE-004");
const LINE_HIDING: RuleId = RuleId::from_static("D0-BYTE-005");
const ENCODING_COOKIE: RuleId = RuleId::from_static("D0-BYTE-009");

fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// D0-BYTE-001: bidirectional control characters (Trojan Source).
pub struct Bidi;

impl Rule for Bidi {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if let Some(text) = decode(file)
            && let Some((i, _)) = text.char_indices().find(|(_, c)| is_bidi(*c))
        {
            hit(
                out,
                BIDI,
                Level::Block,
                file,
                position(&text, i),
                "Bidirectional control character: the code compiles differently from how it reads. Remove it.",
            );
        }
        Ok(())
    }
}

fn is_tag(c: char) -> bool {
    ('\u{E0000}'..='\u{E007F}').contains(&c)
}

/// The only emoji tag sequences in the Unicode RGI set: the flags of England,
/// Scotland and Wales (U+1F3F4, tag letters, U+E007F). Any other run of tag
/// characters can spell hidden text, even wrapped in a black flag.
const RGI_TAG_FLAGS: &[&str] = &["gbeng", "gbsct", "gbwls"];

/// Byte offset of the first tag character that is not part of an RGI flag.
fn stray_tag(text: &str) -> Option<usize> {
    let mut rest = text;
    let mut base = 0;
    while let Some(pos) = rest.find(|c: char| is_tag(c)) {
        let flag_len = RGI_TAG_FLAGS.iter().find_map(|f| {
            let seq: String = f
                .chars()
                .map(|c| char::from_u32(0xE0000 + u32::from(c)).unwrap_or('?'))
                .collect();
            let full = format!("\u{1F3F4}{seq}\u{E007F}");
            let start = pos.checked_sub('\u{1F3F4}'.len_utf8())?;
            rest.get(start..)?
                .starts_with(&full)
                .then(|| full.len() - '\u{1F3F4}'.len_utf8())
        });
        match flag_len {
            Some(len) => {
                base += pos + len;
                rest = rest.get(pos + len..)?;
            }
            None => return Some(base + pos),
        }
    }
    None
}

/// D0-BYTE-002: Unicode tag characters outside an emoji tag sequence.
pub struct Tags;

impl Rule for Tags {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if let Some(text) = decode(file)
            && let Some(i) = stray_tag(&text)
        {
            hit(
                out,
                TAGS,
                Level::Block,
                file,
                position(&text, i),
                "Invisible Unicode tag characters: they can smuggle hidden instructions into an AI agent. Remove them.",
            );
        }
        Ok(())
    }
}

fn is_latin(c: char) -> bool {
    c.is_ascii_alphabetic()
        || matches!(c, '\u{00C0}'..='\u{024F}' | '\u{1E00}'..='\u{1EFF}')
            && c != '\u{00D7}'
            && c != '\u{00F7}'
}

/// Cyrillic and Greek letters that render like Latin ones, and fullwidth Latin.
fn is_confusable(c: char) -> bool {
    matches!(
        c,
        // Cyrillic lowercase: a c e i j o p s x y, d, q, w, h, l
        '\u{0430}' | '\u{0441}' | '\u{0435}' | '\u{0456}' | '\u{0458}' | '\u{043E}' | '\u{0440}'
            | '\u{0455}' | '\u{0445}' | '\u{0443}' | '\u{0501}' | '\u{051B}' | '\u{051D}'
            | '\u{04BB}' | '\u{04CF}'
            // Cyrillic uppercase: A B E K M H O P C T X I J S Y
            | '\u{0410}' | '\u{0412}' | '\u{0415}' | '\u{041A}' | '\u{041C}' | '\u{041D}'
            | '\u{041E}' | '\u{0420}' | '\u{0421}' | '\u{0422}' | '\u{0425}' | '\u{0406}'
            | '\u{0408}' | '\u{0405}' | '\u{04AE}'
            // Greek uppercase: A B E Z H I K M N O P T Y X
            | '\u{0391}' | '\u{0392}' | '\u{0395}' | '\u{0396}' | '\u{0397}' | '\u{0399}'
            | '\u{039A}' | '\u{039C}' | '\u{039D}' | '\u{039F}' | '\u{03A1}' | '\u{03A4}'
            | '\u{03A5}' | '\u{03A7}'
            // Greek lowercase: alpha omicron nu rho iota upsilon
            | '\u{03B1}' | '\u{03BF}' | '\u{03BD}' | '\u{03C1}' | '\u{03B9}' | '\u{03C5}'
            // Greek lowercase: kappa chi, lunate sigma, yot
            | '\u{03BA}' | '\u{03C7}' | '\u{03F2}' | '\u{03F3}'
            // Cyrillic: izhitsa, palochka
            | '\u{0475}' | '\u{04C0}'
            // Armenian: o u n h q p g j, O S T
            | '\u{0585}' | '\u{057D}' | '\u{0578}' | '\u{0570}' | '\u{0566}' | '\u{0584}'
            | '\u{0581}' | '\u{0575}' | '\u{0555}' | '\u{054D}' | '\u{054F}'
            // Cherokee (uppercase and lowercase blocks): many letters copy Latin shapes.
            | '\u{13A0}'..='\u{13F5}' | '\u{AB70}'..='\u{ABBF}'
            // Letterlike symbols that NFKC folds to Latin (Python identifiers do this).
            | '\u{210E}' | '\u{2113}' | '\u{212A}' | '\u{212B}' | '\u{212F}' | '\u{2134}'
            // Fullwidth Latin
            | '\u{FF21}'..='\u{FF3A}' | '\u{FF41}'..='\u{FF5A}'
            // Mathematical alphanumerics: NFKC folds them to ASCII letters and digits.
            | '\u{1D400}'..='\u{1D7FF}'
    )
}

/// A token that mixes Latin and look-alike letters: its byte range and the
/// offset of its first look-alike letter.
struct Mixed {
    start: usize,
    end: usize,
    at: usize,
}

/// Every token that mixes Latin letters with look-alike ones, in text order.
fn mixed_tokens(text: &str) -> impl Iterator<Item = Mixed> + '_ {
    let mut start = 0;
    let mut token_has_latin = false;
    let mut first_confusable: Option<usize> = None;
    text.char_indices()
        .chain(std::iter::once((text.len(), ' ')))
        .filter_map(move |(i, c)| {
            if c.is_alphanumeric() || c == '_' || c == '$' {
                if is_confusable(c) {
                    first_confusable.get_or_insert(i);
                } else if is_latin(c) {
                    token_has_latin = true;
                }
                None
            } else {
                let found = match first_confusable {
                    Some(at) if token_has_latin => Some(Mixed { start, end: i, at }),
                    _ => None,
                };
                token_has_latin = false;
                first_confusable = None;
                start = i + c.len_utf8();
                found
            }
        })
}

/// Byte offset of the first confusable letter inside a token that also has Latin letters.
pub(crate) fn mixed_token(text: &str) -> Option<usize> {
    mixed_tokens(text).next().map(|m| m.at)
}

/// The literal spans of every reading of a whole source file (D-040,
/// D-046). None for a patch fragment (the lexer cannot know whether an added
/// line starts inside a string), a language without a lexer, a file the
/// lexer refuses, or a file whose reading could differ from its
/// interpreter's (`downgrade_withheld`): then everything is code.
fn literal_readings(file: &FileInput<'_>, text: &str) -> Vec<Vec<lex::Span>> {
    if file.mode != InputMode::Whole {
        return Vec::new();
    }
    let Some(lang) = lex::lang(file.path.as_match(), text) else {
        return Vec::new();
    };
    if downgrade_withheld(file.path.as_match(), lang, text) {
        return Vec::new();
    }
    lex::literal_readings(lang, text).unwrap_or_default()
}

/// A file whose literal spans could differ from what its interpreter reads
/// (SPEC §13, D-046).
fn downgrade_withheld(path: &str, lang: lex::Lang, text: &str) -> bool {
    // Line terminators the lexer does not end a comment at: a lone CR for
    // Python and JavaScript, U+2028 and U+2029 for JavaScript. Go, Rust and
    // shell end comments at LF only, as the lexer does.
    let bytes = text.as_bytes();
    let lone_cr = matches!(lang, lex::Lang::Python | lex::Lang::Js { .. })
        && bytes
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'));
    let other_terminator =
        matches!(lang, lex::Lang::Js { .. }) && text.contains(['\u{2028}', '\u{2029}']);
    let foreign_shebang = lex::shebang(text).is_some_and(|s| !same_family(s, lang));
    let notebook_cells = path.to_ascii_lowercase().contains(".ipynb.cells");
    let html_comment =
        matches!(lang, lex::Lang::Js { .. }) && (text.contains("<!--") || text.contains("-->"));
    lone_cr || other_terminator || foreign_shebang || notebook_cells || html_comment
}

/// A shebang's language is the file's lexer language (JSX aside).
fn same_family(shebang: Option<lex::Lang>, lang: lex::Lang) -> bool {
    match (shebang, lang) {
        (Some(lex::Lang::Js { .. }), lex::Lang::Js { .. }) => true,
        (Some(s), l) => s == l,
        (None, _) => false,
    }
}

/// `from..to` lies inside one literal span (spans are sorted and disjoint).
fn in_literal(spans: &[lex::Span], from: usize, to: usize) -> bool {
    let k = spans.partition_point(|&(s, _)| s <= from);
    k.checked_sub(1)
        .and_then(|k| spans.get(k))
        .is_some_and(|&(_, end)| to <= end)
}

/// `from..to` lies inside a literal in every reading (and there is one).
fn in_every_reading(readings: &[Vec<lex::Span>], from: usize, to: usize) -> bool {
    !readings.is_empty() && readings.iter().all(|spans| in_literal(spans, from, to))
}

/// One hit of D0-BYTE-003/004: where it is reported, the byte range that
/// must lie inside a literal for FLAG, and whether it is BLOCK anywhere.
struct Hit {
    at: usize,
    from: usize,
    to: usize,
    anywhere: bool,
}

/// The verdict over all hits of a file (D-040): BLOCK at the first hit that
/// is BLOCK anywhere or lies outside a literal span, else FLAG at the first.
/// The file is lexed only when it has a hit.
fn judge(hits: &[Hit], file: &FileInput<'_>, text: &str) -> Option<(Level, usize)> {
    let first = hits.first()?.at;
    let readings = if hits.iter().any(|h| !h.anywhere) {
        literal_readings(file, text)
    } else {
        Vec::new()
    };
    match hits
        .iter()
        .find(|h| h.anywhere || !in_every_reading(&readings, h.from, h.to))
    {
        Some(h) => Some((Level::Block, h.at)),
        None => Some((Level::Flag, first)),
    }
}

/// D0-BYTE-003: homoglyph identifiers in source files.
pub struct Homoglyph;

impl Rule for Homoglyph {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if !is_source(file.path.as_match()) {
            return Ok(());
        }
        let Some(text) = decode(file) else {
            return Ok(());
        };
        let hits: Vec<Hit> = mixed_tokens(&text)
            .map(|m| Hit {
                at: m.at,
                from: m.start,
                to: m.end,
                anywhere: false,
            })
            .collect();
        if let Some((level, at)) = judge(&hits, file, &text) {
            let message = if level == Level::Block {
                "Identifier mixes Latin letters with look-alike Cyrillic, Greek or fullwidth letters. Use one script."
            } else {
                "A string or comment mixes Latin letters with look-alike letters. Check that it is meant as data."
            };
            hit(out, HOMOGLYPH, level, file, position(&text, at), message);
        }
        Ok(())
    }
}

pub(crate) fn is_invisible_in_source(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{2060}'..='\u{2064}'
            | '\u{180E}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{2800}'
            | '\u{FE00}'..='\u{FE0E}'
            // Directional marks: reorder neutral characters without a visible glyph.
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            // Mongolian variation selectors, deprecated format characters,
            // interlinear annotation controls.
            | '\u{180B}'..='\u{180F}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FFF9}'..='\u{FFFB}'
    )
}

/// U+200D or U+FE0F right after an identifier character, where JavaScript
/// reads it as part of the name (D-046); a keycap emoji (`1`, U+FE0F,
/// U+20E3) is not one, nor an emoji after a letterlike symbol (U+2139 is a
/// letter to Unicode).
fn joins_identifier(text: &str, i: usize, c: char) -> bool {
    if c != '\u{200D}' && c != '\u{FE0F}' {
        return false;
    }
    let before = text
        .get(..i)
        .and_then(|t| t.chars().next_back())
        .is_some_and(|p| {
            p.is_ascii_alphanumeric()
                || p == '_'
                || p == '$'
                || (p.is_alphanumeric()
                    && !matches!(p, '\u{2000}'..='\u{2BFF}' | '\u{3000}'..='\u{303F}'))
        });
    let keycap = c == '\u{FE0F}'
        && text
            .get(i + c.len_utf8()..)
            .is_some_and(|t| t.starts_with('\u{20E3}'));
    before && !keycap
}

fn is_vs_supplement(c: char) -> bool {
    ('\u{E0100}'..='\u{E01EF}').contains(&c)
}

/// D0-BYTE-004: invisible characters in source, variation-selector payloads anywhere.
pub struct Invisible;

impl Rule for Invisible {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let Some(text) = decode(file) else {
            return Ok(());
        };
        let source = is_source(file.path.as_match());
        let hits: Vec<Hit> = text
            .char_indices()
            .filter_map(|(i, c)| {
                let anywhere = is_vs_supplement(c);
                let in_source = source
                    && (is_invisible_in_source(c)
                        || (c == '\u{FEFF}' && (i > 0 || file.mode == InputMode::Fragment))
                        || joins_identifier(&text, i, c));
                (anywhere || in_source).then(|| Hit {
                    at: i,
                    from: i,
                    to: i + c.len_utf8(),
                    anywhere,
                })
            })
            .collect();
        if let Some((level, at)) = judge(&hits, file, &text) {
            let message = if level == Level::Block {
                "Invisible character: it hides code or data from reviewers. Remove it."
            } else {
                "Invisible character in a string or comment: it hides data from reviewers. Check that it is meant, or write it as an escape."
            };
            hit(out, INVISIBLE, level, file, position(&text, at), message);
        }
        Ok(())
    }
}

/// Minimum run of blank characters that pushes the rest of a line off screen.
pub const PADDING_RUN: usize = 150;

/// Spaces, tabs, Unicode spaces (NBSP, ideographic space, ...) and the blank
/// fillers that render as nothing (Braille blank, Hangul fillers).
fn is_blank(c: char) -> bool {
    (c != '\n' && c != '\r' && c.is_whitespace())
        || matches!(
            c,
            '\u{2800}' | '\u{3164}' | '\u{FFA0}' | '\u{115F}' | '\u{1160}'
        )
}

fn line_hiding(text: &str) -> Option<usize> {
    let mut run = 0usize;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\r' if chars.peek().map(|&(_, n)| n) != Some('\n') => return Some(i),
            // ESC starts terminal sequences; BS overstrikes what was printed.
            '\u{1b}' | '\u{8}' => return Some(i),
            '\n' | '\r' => run = 0,
            c if is_blank(c) => run += 1,
            _ => {
                if run >= PADDING_RUN {
                    return Some(i);
                }
                run = 0;
            }
        }
    }
    None
}

/// D0-BYTE-005: content hidden from terminals and narrow viewers.
pub struct LineHiding;

impl Rule for LineHiding {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        if let Some(text) = decode(file)
            && let Some(i) = line_hiding(&text)
        {
            hit(
                out,
                LINE_HIDING,
                Level::Flag,
                file,
                position(&text, i),
                "Line hiding: a carriage return, an escape sequence or long padding hides part of a line. Review the raw bytes.",
            );
        }
        Ok(())
    }
}

/// PEP 263 encoding declaration, on line 1 or 2 of a Python file.
static CODING_COOKIE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[ \t\x0c]*#.*?coding[:=][ \t]*([-\w.]+)").ok());

/// Codecs that keep ASCII bytes as ASCII, as Python names them (Emacs-style
/// suffixes such as `utf-8-unix` are what `tokenize` normalizes too).
fn ascii_compatible_codec(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    matches!(
        n.as_str(),
        "utf-8"
            | "utf8"
            | "utf-8-sig"
            | "ascii"
            | "us-ascii"
            | "latin-1"
            | "latin1"
            | "l1"
            | "cp1252"
            | "windows-1252"
    ) || [
        "utf-8-",
        "latin-1-",
        "iso-latin-1-",
        "iso-8859-",
        "iso8859-",
    ]
    .iter()
    .any(|p| n.starts_with(p))
}

/// UTF-8 and ASCII under the names Python accepts: the codecs def0 reads a
/// file with (D-013); ASCII refuses any other byte.
fn utf8_or_ascii_codec(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('_', "-");
    matches!(
        n.as_str(),
        "utf-8" | "utf8" | "utf-8-sig" | "ascii" | "us-ascii"
    ) || n.starts_with("utf-8-")
}

fn is_python(file: &FileInput<'_>, text: &str) -> bool {
    matches!(
        crate::text::extension(file.path.as_match()).as_deref(),
        Some("py" | "pyw" | "pyi")
    ) || (file.first_line == 1
        && text
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("#!") && l.contains("python")))
}

/// D0-BYTE-009: a Python source encoding that is not ASCII-compatible (utf-7,
/// utf-16, ...): plain ASCII bytes then decode to hidden code or bidi controls.
pub struct EncodingCookie;

impl Rule for EncodingCookie {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let Some(content) = file.content else {
            return Ok(());
        };
        if !(1..=2).contains(&file.first_line) {
            return Ok(());
        }
        let text = String::from_utf8_lossy(content);
        if !is_python(file, &text) {
            return Ok(());
        }
        let re = cookie_re()?;
        let lines = 3 - file.first_line;
        for (idx, line) in (0u32..).zip(text.lines().take(lines as usize)) {
            let Some(codec) = re.captures(line).and_then(|c| c.get(1)) else {
                continue;
            };
            let message = if !ascii_compatible_codec(codec.as_str()) {
                "Python encoding declaration that is not ASCII-compatible: the file runs differently from how it reads. Use utf-8."
            } else if !utf8_or_ascii_codec(codec.as_str()) && !content.is_ascii() {
                "Python encoding declaration other than UTF-8 in a file with non-ASCII bytes: Python reads letters and marks that the other checks do not see. Use utf-8."
            } else {
                continue;
            };
            hit(
                out,
                ENCODING_COOKIE,
                Level::Block,
                file,
                (file.first_line + idx, 0),
                message,
            );
            return Ok(());
        }
        Ok(())
    }
}

fn cookie_re() -> Result<&'static Regex, ScanError> {
    CODING_COOKIE.as_ref().ok_or_else(|| {
        ScanError::new(
            ErrorKind::Output,
            "internal: rule pattern failed to compile",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_sequences() {
        // England flag: valid emoji tag sequence.
        let england = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}";
        assert_eq!(stray_tag(&format!("flag {england} ok")), None);
        // ASCII smuggling: "hi" as tags.
        assert_eq!(stray_tag("x\u{E0068}\u{E0069}"), Some(1));
        // Black flag followed by tags but no cancel tag.
        assert!(stray_tag("\u{1F3F4}\u{E0067}\u{E0062}").is_some());
        // Smuggled text wrapped in black-flag sequences that are not RGI flags.
        assert_eq!(
            stray_tag("\u{1F3F4}\u{E0072}\u{E0075}\u{E006E}\u{E007F}"),
            Some(4)
        );
        // Two RGI flags in a row, then stray tags.
        let wales = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0077}\u{E006C}\u{E0073}\u{E007F}";
        assert_eq!(stray_tag(&format!("{england}{wales}")), None);
        assert_eq!(
            stray_tag(&format!("{england}\u{E0041}")),
            Some(england.len())
        );
    }

    #[test]
    fn in_literal_needs_the_whole_range_inside_one_span() {
        let spans = [(2, 6), (10, 12)];
        assert!(in_literal(&spans, 2, 6));
        assert!(in_literal(&spans, 3, 4));
        assert!(!in_literal(&spans, 5, 7));
        assert!(!in_literal(&spans, 0, 1));
        assert!(!in_literal(&spans, 6, 7));
        assert!(!in_literal(&spans, 4, 11));
        assert!(in_literal(&spans, 10, 12));
        assert!(!in_literal(&[], 0, 1));
    }

    #[test]
    fn homoglyph_tokens() {
        assert_eq!(mixed_token("let p\u{0430}ypal = 1;"), Some(5));
        assert_eq!(
            mixed_token("let \u{0394}t = 0.1;"),
            None,
            "Greek Delta is not a Latin look-alike"
        );
        assert_eq!(
            mixed_token("\"\u{043F}\u{0440}\u{0438}\u{0432}\u{0435}\u{0442}\" world"),
            None,
            "pure Cyrillic word"
        );
        assert!(mixed_token("ad\u{FF4D}in").is_some(), "fullwidth m");
        assert!(
            mixed_token("r\u{1D41E}turn").is_some(),
            "mathematical bold e"
        );
        assert!(mixed_token("g\u{0585}ogle").is_some(), "Armenian o");
        assert_eq!(mixed_token("x.\u{0430}"), None, "separate tokens");
    }

    #[test]
    fn coding_cookies() {
        assert!(!ascii_compatible_codec("utf-7"));
        assert!(!ascii_compatible_codec("UTF_16"));
        assert!(!ascii_compatible_codec("unicode_escape"));
        for ok in [
            "utf-8",
            "UTF8",
            "utf-8-unix",
            "latin-1",
            "iso-8859-15",
            "ascii",
            "cp1252",
        ] {
            assert!(ascii_compatible_codec(ok), "{ok}");
        }
        let re = cookie_re().unwrap();
        assert_eq!(&re.captures("# -*- coding: utf-7 -*-").unwrap()[1], "utf-7");
        assert!(re.captures("x = 1  # coding: utf-7").is_none());
    }

    #[test]
    fn line_hiding_cases() {
        assert_eq!(line_hiding("ok\r\nok\n"), None);
        assert_eq!(line_hiding("visible\rhidden"), Some(7));
        assert_eq!(line_hiding("a\x1b[2Kb"), Some(1));
        let pad = format!("x{}payload", " ".repeat(PADDING_RUN));
        assert!(line_hiding(&pad).is_some());
        let short = format!("x{}y", " ".repeat(PADDING_RUN - 1));
        assert_eq!(line_hiding(&short), None);
        let nbsp = format!("x{}payload", "\u{00A0}".repeat(PADDING_RUN));
        assert!(line_hiding(&nbsp).is_some(), "Unicode spaces count");
        assert_eq!(
            line_hiding("abc\u{8}\u{8}xyz"),
            Some(3),
            "backspace overstrike"
        );
        let trailing = format!("x{}\nnext", " ".repeat(400));
        assert_eq!(
            line_hiding(&trailing),
            None,
            "trailing whitespace hides nothing"
        );
    }

    #[test]
    fn downgrade_withheld_d046() {
        use lex::Lang;
        let js = Lang::Js { jsx: true };
        let ok = |p: &str, l: Lang, t: &str| !downgrade_withheld(p, l, t);
        assert!(ok("a.js", js, "// x\r\nconst y = 1;\r\n"), "CRLF");
        assert!(!ok("a.js", js, "// x\rconst y = 1;\n"), "lone CR");
        assert!(!ok("a.js", js, "// x\u{2028}y = 1\n"));
        assert!(!ok("a.js", js, "// x\u{2029}y = 1\n"));
        assert!(
            ok("a.js", js, "// x\u{85}y = 1\n"),
            "NEL ends no JavaScript comment"
        );
        assert!(
            ok("a.py", Lang::Python, "# x\u{2028}y = 1\n"),
            "nor a Python one"
        );
        assert!(!ok("a.py", Lang::Python, "# x\ry = 1\n"));
        assert!(
            ok("a.go", Lang::Go, "// x\ry := 1\n"),
            "Go ends comments at LF only"
        );
        assert!(
            !ok("a.js", js, "#!/usr/bin/env python3\nx = 1\n"),
            "foreign shebang"
        );
        assert!(
            !ok("a.py", Lang::Python, "#!/usr/bin/perl\nx = 1\n"),
            "unknown shebang"
        );
        assert!(ok("a.js", js, "#!/usr/bin/env node\nx = 1\n"));
        assert!(ok("a.rs", Lang::Rust, "#![forbid(unsafe_code)]\n"));
        assert!(
            !ok("n.ipynb.cells.py", Lang::Python, "x = 1\n"),
            "notebook cells"
        );
        assert!(!ok("a.js", js, "<!-- x\n"));
        assert!(!ok("a.js", js, "x\n--> y\n"));
        assert!(
            ok("a.py", Lang::Python, "x = '<!--'\n"),
            "HTML comments are JavaScript only"
        );
    }

    #[test]
    fn identifier_joiners_d046() {
        assert!(joins_identifier("isAdmin\u{200D}", 7, '\u{200D}'));
        assert!(joins_identifier("isAdmin\u{FE0F}", 7, '\u{FE0F}'));
        assert!(joins_identifier("x$\u{200D}", 2, '\u{200D}'));
        assert!(
            !joins_identifier("1\u{FE0F}\u{20E3}", 1, '\u{FE0F}'),
            "keycap"
        );
        assert!(
            !joins_identifier("\u{2764}\u{FE0F}", 3, '\u{FE0F}'),
            "emoji"
        );
        assert!(
            !joins_identifier("\u{2139}\u{FE0F}", 3, '\u{FE0F}'),
            "information emoji"
        );
        assert!(
            joins_identifier("\u{0434}\u{200D}", 2, '\u{200D}'),
            "Cyrillic letter"
        );
        assert!(
            !joins_identifier("\u{1F468}\u{200D}\u{1F4BB}", 4, '\u{200D}'),
            "emoji ZWJ sequence"
        );
        assert!(is_invisible_in_source('\u{180F}'));
        assert_eq!(mixed_token("x$\u{0430} = 1"), Some(2), "`$` joins a token");
    }

    #[test]
    fn utf8_codecs() {
        for ok in [
            "utf-8",
            "UTF8",
            "utf_8",
            "utf-8-sig",
            "utf-8-unix",
            "ascii",
            "us-ascii",
        ] {
            assert!(utf8_or_ascii_codec(ok), "{ok}");
        }
        for other in ["latin-1", "iso-8859-5", "cp1252", "iso8859-8"] {
            assert!(!utf8_or_ascii_codec(other), "{other}");
        }
    }
}
