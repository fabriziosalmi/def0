//! Token streams for the source languages of EPIC 3 (SPEC §13, D-026):
//! Python, JavaScript and TypeScript (JSX included), Go, Rust and POSIX shell.
//!
//! The lexers are pure Rust, iterative and linear in the input: every step
//! consumes at least one byte, except pushing and popping a nesting frame,
//! which consume the bracket that opens or closes it. Nesting (f-string and
//! template interpolations, shell command substitutions, JSX elements) is kept
//! on an explicit stack; deeper than `MAX_NEST` is an error, which the rules
//! turn into ERROR. Comments are dropped. String values are decoded (escapes
//! resolved), and a token remembers when its spelling hides a letter or digit
//! from a reader (an escape, a compatibility character, quotes splitting a
//! shell word), which is a sign of obfuscation on its own.

use std::borrow::Cow;

/// Source language families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    Python,
    /// JavaScript and TypeScript. `jsx` is false for `.ts`, `.mts`, `.cts`,
    /// where `<T>x` is a type assertion, not an element.
    Js {
        jsx: bool,
    },
    Go,
    Rust,
    Shell,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Ident,
    Str,
    Num,
    Punct,
    /// A shell word, quotes removed.
    Word,
    /// A JavaScript regular expression literal (its body is not code).
    Regex,
}

#[derive(Debug, Clone)]
pub(crate) struct Tok<'a> {
    pub kind: Kind,
    /// Byte offset of the token in the text.
    pub start: usize,
    /// Identifier, decoded string or word, number as written, or operator.
    pub value: Cow<'a, str>,
    /// The spelling hides a letter, digit or `_` from a reader: an escape
    /// sequence, a compatibility character an identifier folds from, or (shell)
    /// quotes or backslashes inside a word between two such characters.
    pub hidden: bool,
    /// A literal piece of a string with interpolations (f-string, template
    /// literal, shell double quotes around `$(...)`): not a whole value.
    pub part: bool,
    /// JavaScript: a line break comes before this token (for statement ends,
    /// since JavaScript inserts semicolons there). Other languages emit a
    /// `"\n"` punctuation token instead.
    pub nl: bool,
}

/// Input the lexer refuses: nesting deeper than `MAX_NEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LexError {
    pub offset: usize,
}

/// Shell: the tokens that open and close a here-document body, followed by
/// the index of its `<<` token (`<<body 4`, `<<end 4`).
pub(crate) const HEREDOC_BODY: &str = "<<body ";
pub(crate) const HEREDOC_END: &str = "<<end ";

/// Deepest nesting of interpolations, substitutions and JSX elements.
pub(crate) const MAX_NEST: usize = 256;

/// The language of a file, by extension, or by the interpreter its shebang names.
pub(crate) fn lang(path: &str, text: &str) -> Option<Lang> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    let by_ext = match ext.as_str() {
        "py" | "pyw" | "pyi" => Some(Lang::Python),
        "js" | "mjs" | "cjs" | "jsx" | "tsx" => Some(Lang::Js { jsx: true }),
        "ts" | "mts" | "cts" => Some(Lang::Js { jsx: false }),
        "go" => Some(Lang::Go),
        "rs" => Some(Lang::Rust),
        "sh" | "bash" | "zsh" | "ksh" | "dash" => Some(Lang::Shell),
        _ => None,
    };
    if by_ext.is_some() {
        return by_ext;
    }
    shebang(text).flatten()
}

/// The language a shebang line names: `None` without a shebang, `Some(None)`
/// when it names an interpreter the lexers do not know. `#![` opens a Rust
/// inner attribute, not a shebang.
pub(crate) fn shebang(text: &str) -> Option<Option<Lang>> {
    let first = text.strip_prefix('\u{feff}').unwrap_or(text);
    let rest = first.strip_prefix("#!")?;
    if rest.trim_start().starts_with('[') {
        return None;
    }
    let line = rest.lines().next().unwrap_or("");
    for word in line.split(|c: char| c.is_whitespace() || c == '/') {
        let w = word.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        match w {
            "python" | "pypy" => return Some(Some(Lang::Python)),
            "node" | "deno" | "bun" | "nodejs" | "tsx" | "ts-node" => {
                return Some(Some(Lang::Js { jsx: false }));
            }
            "sh" | "bash" | "zsh" | "ksh" | "dash" | "ash" => return Some(Some(Lang::Shell)),
            _ => {}
        }
    }
    Some(None)
}

/// Lexes `text` as `lang`.
pub(crate) fn tokens(lang: Lang, text: &str) -> Result<Vec<Tok<'_>>, LexError> {
    lex(lang, text).map(|(t, _)| t)
}

/// The literal spans of a text (D-040, SPEC §13): strings and comments the
/// lexer reads without a heuristic, sorted by start. JavaScript regex
/// literals, JSX, f-string format specs, shebangs and shell words are not.
pub(crate) fn literal_spans(lang: Lang, text: &str) -> Result<Vec<Span>, LexError> {
    let (_, mut lits) = lex(lang, text)?;
    lits.sort_unstable();
    Ok(lits)
}

/// The literal spans of every reading of a text (D-046): one for most
/// languages; three for JavaScript and TypeScript, whose regex-or-division
/// decision is a heuristic (the lexer's, every `/` a division, every `/` a
/// regex). A byte is in a literal only when it is in all of them.
pub(crate) fn literal_readings(lang: Lang, text: &str) -> Result<Vec<Vec<Span>>, LexError> {
    let Lang::Js { jsx } = lang else {
        return Ok(vec![literal_spans(lang, text)?]);
    };
    [Slash::Heuristic, Slash::Division, Slash::Regex]
        .into_iter()
        .map(|slash| {
            let (_, mut lits) = Js::new(text, jsx, slash).run()?;
            lits.sort_unstable();
            Ok(lits)
        })
        .collect()
}

type Lexed<'a> = (Vec<Tok<'a>>, Vec<Span>);

fn lex(lang: Lang, text: &str) -> Result<Lexed<'_>, LexError> {
    match lang {
        Lang::Python => Python::new(text).run(),
        Lang::Js { jsx } => Js::new(text, jsx, Slash::Heuristic).run(),
        Lang::Go => c_like(text, CLike::Go),
        Lang::Rust => c_like(text, CLike::Rust),
        Lang::Shell => Shell::new(text).run(),
    }
}

// ---------------------------------------------------------------- shared

struct Cur<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    /// Literal spans (D-040): byte ranges of closed strings and comments.
    lits: Vec<Span>,
}

/// A byte range of the text, end excluded.
pub(crate) type Span = (usize, usize);

impl<'a> Cur<'a> {
    fn new(s: &'a str) -> Self {
        let i = if s.starts_with('\u{feff}') { 3 } else { 0 };
        Self {
            s,
            b: s.as_bytes(),
            i,
            lits: Vec::new(),
        }
    }
    /// Records `from..` the cursor as a literal span.
    fn lit(&mut self, from: usize) {
        if from < self.i {
            self.lits.push((from, self.i));
        }
    }
    /// A comment to the end of the line, recorded as a literal span.
    fn line_comment(&mut self) {
        let from = self.i;
        self.skip_line();
        self.lit(from);
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn at(&self, k: usize) -> Option<u8> {
        self.b.get(self.i + k).copied()
    }
    fn starts(&self, p: &str) -> bool {
        self.b
            .get(self.i..)
            .is_some_and(|r| r.starts_with(p.as_bytes()))
    }
    fn ch(&self) -> Option<char> {
        self.s.get(self.i..).and_then(|r| r.chars().next())
    }
    /// Consumes one character.
    fn bump(&mut self) -> Option<char> {
        let c = self.ch()?;
        self.i += c.len_utf8();
        Some(c)
    }
    fn skip_line(&mut self) {
        while let Some(b) = self.peek() {
            if b == b'\n' {
                break;
            }
            self.i += 1;
        }
    }
    /// `n` hex digits (exactly), as a number.
    fn hex(&mut self, n: usize) -> Option<u32> {
        let d = self.s.get(self.i..self.i + n)?;
        if !d.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.i += n;
        u32::from_str_radix(d, 16).ok()
    }
    /// `{hex}` as in `\u{...}`.
    fn braced_hex(&mut self) -> Option<u32> {
        if self.peek() != Some(b'{') {
            return None;
        }
        let rest = self.s.get(self.i + 1..)?;
        // At most 8 digits: the search stays bounded, so a run of unclosed
        // `\u{` is linear (D-046).
        let end = rest.bytes().take(9).position(|b| b == b'}')?;
        let d = &rest[..end];
        if d.is_empty() || d.len() > 8 || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        self.i += end + 2;
        u32::from_str_radix(d, 16).ok()
    }
    /// Up to `max` octal digits; the first one is already known to be octal.
    fn octal(&mut self, max: usize) -> u32 {
        let mut v = 0;
        for _ in 0..max {
            match self.peek() {
                Some(d @ b'0'..=b'7') => {
                    v = v * 8 + u32::from(d - b'0');
                    self.i += 1;
                }
                _ => break,
            }
        }
        v
    }
}

fn push_code(out: &mut String, v: Option<u32>) -> bool {
    let c = v.and_then(char::from_u32).unwrap_or('\u{fffd}');
    out.push(c);
    is_word(c)
}

/// A letter, digit or `_` in ASCII: what an escape should not need to hide.
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// NFKC folding of the compatibility letters an identifier is likely to be
/// spelled with (Python folds identifiers with NFKC): fullwidth Latin,
/// mathematical alphanumerics, the long s and the Kelvin sign.
fn fold_ident_char(c: char) -> Option<char> {
    let u = c as u32;
    let ascii = |v: u32| char::from_u32(v);
    match u {
        0xFF10..=0xFF19 => ascii(u - 0xFF10 + u32::from(b'0')),
        0xFF21..=0xFF3A => ascii(u - 0xFF21 + u32::from(b'A')),
        0xFF41..=0xFF5A => ascii(u - 0xFF41 + u32::from(b'a')),
        0xFF3F => Some('_'),
        0x1D400..=0x1D6A3 => {
            let k = (u - 0x1D400) % 52;
            if k < 26 {
                ascii(u32::from(b'A') + k)
            } else {
                ascii(u32::from(b'a') + k - 26)
            }
        }
        0x1D7CE..=0x1D7FF => ascii(u32::from(b'0') + (u - 0x1D7CE) % 10),
        0x017F => Some('s'),
        0x212A => Some('K'),
        _ => None,
    }
}

fn ident_start(c: char) -> bool {
    c == '_' || c.is_alphabetic()
}
fn ident_cont(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

/// An identifier at the cursor, folded; `hidden` when a character was folded.
fn ident<'a>(c: &mut Cur<'a>) -> (Cow<'a, str>, bool) {
    let start = c.i;
    let mut hidden = false;
    while let Some(ch) = c.ch() {
        if !ident_cont(ch) {
            break;
        }
        c.bump();
        hidden |= fold_ident_char(ch).is_some();
    }
    let raw = c.s.get(start..c.i).unwrap_or("");
    if !hidden {
        return (Cow::Borrowed(raw), false);
    }
    let v = raw
        .chars()
        .map(|ch| fold_ident_char(ch).unwrap_or(ch))
        .collect();
    (Cow::Owned(v), true)
}

fn number<'a>(c: &mut Cur<'a>) -> Cow<'a, str> {
    let start = c.i;
    while let Some(b) = c.peek() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            c.i += 1;
        } else {
            break;
        }
    }
    Cow::Borrowed(c.s.get(start..c.i).unwrap_or(""))
}

const OPS: &[&str] = &[
    "===", "!==", "**=", "...", "<<=", ">>=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.",
    "::", "->", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", ":=", "**", "//", "<<", ">>", "++",
    "--",
];

/// An operator at the cursor (longest of `OPS`, else one character).
fn op<'a>(c: &mut Cur<'a>) -> Cow<'a, str> {
    for o in OPS {
        if c.starts(o) {
            c.i += o.len();
            return Cow::Borrowed(o);
        }
    }
    let start = c.i;
    c.bump();
    Cow::Borrowed(c.s.get(start..c.i).unwrap_or(""))
}

fn tok<'a>(kind: Kind, start: usize, value: impl Into<Cow<'a, str>>) -> Tok<'a> {
    Tok {
        kind,
        start,
        value: value.into(),
        hidden: false,
        part: false,
        nl: false,
    }
}

fn nest(stack_len: usize, offset: usize) -> Result<(), LexError> {
    if stack_len > MAX_NEST {
        Err(LexError { offset })
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------- Python

enum PyFrame {
    /// Code; `interp` inside an f-string replacement field, with bracket depth.
    Code { interp: bool, depth: u32 },
    /// The literal part of an f-string.
    FStr { q: u8, triple: bool, raw: bool },
    /// A format spec after `:` in a replacement field (literal, may nest fields).
    Spec,
}

struct Python<'a> {
    c: Cur<'a>,
    out: Vec<Tok<'a>>,
    st: Vec<PyFrame>,
}

/// `\N{NAME}` for the names that spell ASCII letters, digits and `_`.
fn unicode_name(name: &str) -> Option<char> {
    let n = name.to_ascii_uppercase();
    if let Some(l) = n.strip_prefix("LATIN SMALL LETTER ")
        && l.len() == 1
    {
        return l.chars().next().map(|c| c.to_ascii_lowercase());
    }
    if let Some(l) = n.strip_prefix("LATIN CAPITAL LETTER ")
        && l.len() == 1
    {
        return l.chars().next();
    }
    let digits = [
        "ZERO", "ONE", "TWO", "THREE", "FOUR", "FIVE", "SIX", "SEVEN", "EIGHT", "NINE",
    ];
    if let Some(d) = n.strip_prefix("DIGIT ") {
        return digits
            .iter()
            .position(|x| *x == d)
            .and_then(|i| char::from_digit(u32::try_from(i).ok()?, 10));
    }
    match n.as_str() {
        "LOW LINE" => Some('_'),
        "FULL STOP" => Some('.'),
        "SPACE" => Some(' '),
        _ => None,
    }
}

impl<'a> Python<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            c: Cur::new(s),
            out: Vec::new(),
            st: vec![PyFrame::Code {
                interp: false,
                depth: 0,
            }],
        }
    }

    /// One escape after a backslash; returns whether it hid a word character.
    fn escape(&mut self, v: &mut String, bytes: bool) -> bool {
        let Some(e) = self.c.bump() else {
            v.push('\\');
            return false;
        };
        match e {
            '\n' => false,
            '\r' => {
                if self.c.peek() == Some(b'\n') {
                    self.c.i += 1;
                }
                false
            }
            '\\' | '\'' | '"' => {
                v.push(e);
                false
            }
            'a' => {
                push_code(v, Some(7));
                false
            }
            'b' => {
                push_code(v, Some(8));
                false
            }
            'f' => {
                push_code(v, Some(12));
                false
            }
            'n' => {
                push_code(v, Some(10));
                false
            }
            'r' => {
                push_code(v, Some(13));
                false
            }
            't' => {
                push_code(v, Some(9));
                false
            }
            'v' => {
                push_code(v, Some(11));
                false
            }
            '0'..='7' => {
                self.c.i -= 1;
                let o = self.c.octal(3);
                push_code(v, Some(o))
            }
            'x' => match self.c.hex(2) {
                Some(h) => push_code(v, Some(h)),
                None => {
                    v.push_str("\\x");
                    false
                }
            },
            'u' if !bytes => {
                let h = self.c.hex(4);
                push_code(v, h)
            }
            'U' if !bytes => {
                let h = self.c.hex(8);
                push_code(v, h)
            }
            'N' if !bytes && self.c.peek() == Some(b'{') => {
                let rest = self.c.s.get(self.c.i + 1..).unwrap_or("");
                let end = rest.find(['}', '\n']).unwrap_or(rest.len());
                let ch = unicode_name(&rest[..end]);
                self.c.i += 1 + end + usize::from(rest.as_bytes().get(end) == Some(&b'}'));
                push_code(v, ch.map(u32::from))
            }
            other => {
                v.push('\\');
                v.push(other);
                false
            }
        }
    }

    /// A complete string that is not an f-string, from the opening quote.
    fn string(&mut self, start: usize, raw: bool, bytes: bool) {
        let q = self.c.peek().unwrap_or(b'"');
        let triple = self.c.at(1) == Some(q) && self.c.at(2) == Some(q);
        self.c.i += if triple { 3 } else { 1 };
        let mut v = String::new();
        let mut hidden = false;
        while let Some(b) = self.c.peek() {
            if b == q && (!triple || (self.c.at(1) == Some(q) && self.c.at(2) == Some(q))) {
                self.c.i += if triple { 3 } else { 1 };
                self.c.lit(start);
                break;
            }
            if b == b'\n' && !triple {
                break;
            }
            if b == b'\\' {
                self.c.i += 1;
                if raw {
                    v.push('\\');
                    if let Some(n) = self.c.bump() {
                        v.push(n);
                    }
                } else {
                    hidden |= self.escape(&mut v, bytes);
                }
                continue;
            }
            if let Some(ch) = self.c.bump() {
                v.push(ch);
            }
        }
        let mut t = tok(Kind::Str, start, v);
        t.hidden = hidden;
        self.out.push(t);
    }

    /// The literal part of an f-string, up to its end or a replacement field.
    fn fstr(&mut self, q: u8, triple: bool, raw: bool) -> Result<(), LexError> {
        let start = self.c.i;
        let mut v = String::new();
        let mut hidden = false;
        loop {
            let Some(b) = self.c.peek() else {
                self.st.pop();
                break;
            };
            if b == q && (!triple || (self.c.at(1) == Some(q) && self.c.at(2) == Some(q))) {
                self.c.i += if triple { 3 } else { 1 };
                self.c.lit(start);
                self.st.pop();
                break;
            }
            if b == b'\n' && !triple {
                self.st.pop();
                break;
            }
            if b == b'{' || b == b'}' {
                if self.c.at(1) == Some(b) {
                    v.push(char::from(b));
                    self.c.i += 2;
                    continue;
                }
                if b == b'{' {
                    self.c.i += 1;
                    self.c.lit(start);
                    self.st.push(PyFrame::Code {
                        interp: true,
                        depth: 0,
                    });
                    nest(self.st.len(), self.c.i)?;
                    break;
                }
                // A lone `}` is a syntax error in Python; keep it as text.
                v.push('}');
                self.c.i += 1;
                continue;
            }
            if b == b'\\' {
                self.c.i += 1;
                if raw {
                    v.push('\\');
                    if let Some(n) = self.c.bump() {
                        v.push(n);
                    }
                } else {
                    hidden |= self.escape(&mut v, false);
                }
                continue;
            }
            if let Some(ch) = self.c.bump() {
                v.push(ch);
            }
        }
        let mut t = tok(Kind::Str, start, v);
        t.hidden = hidden;
        t.part = true;
        self.out.push(t);
        Ok(())
    }

    /// A format spec: literal text, nested fields, ended by `}`.
    fn spec(&mut self) -> Result<(), LexError> {
        while let Some(b) = self.c.peek() {
            match b {
                b'{' => {
                    self.c.i += 1;
                    self.st.push(PyFrame::Code {
                        interp: true,
                        depth: 0,
                    });
                    return nest(self.st.len(), self.c.i);
                }
                b'}' => {
                    self.c.i += 1;
                    // Close the spec and the replacement field it belongs to.
                    self.st.pop();
                    self.st.pop();
                    return Ok(());
                }
                b'\n' | b'"' | b'\'' => {
                    // A spec cannot hold these without ending the f-string:
                    // leave it and let the f-string frame decide.
                    self.st.pop();
                    self.st.pop();
                    return Ok(());
                }
                _ => {
                    self.c.bump();
                }
            }
        }
        self.st.pop();
        Ok(())
    }

    fn code(&mut self) -> Result<bool, LexError> {
        let Some(b) = self.c.peek() else {
            return Ok(false);
        };
        let start = self.c.i;
        let (interp, depth) = match self.st.last() {
            Some(PyFrame::Code { interp, depth }) => (*interp, *depth),
            _ => (false, 0),
        };
        match b {
            b'\n' => {
                self.c.i += 1;
                self.out.push(tok(Kind::Punct, start, "\n"));
            }
            b'\\' => {
                // A line continuation joins the next line to this statement.
                self.c.i += 1;
                if self.c.peek() == Some(b'\r') {
                    self.c.i += 1;
                }
                if self.c.peek() == Some(b'\n') {
                    self.c.i += 1;
                }
            }
            b' ' | b'\t' | b'\r' | b'\x0c' => self.c.i += 1,
            // A shebang names the interpreter: not a literal span (D-040).
            b'#' if self
                .c
                .s
                .get(..start)
                .is_some_and(|p| p.trim_start_matches('\u{feff}').is_empty())
                && self.c.starts("#!") =>
            {
                self.c.skip_line();
            }
            b'#' => self.c.line_comment(),
            b'\'' | b'"' => self.string(start, false, false),
            b'0'..=b'9' => {
                let n = number(&mut self.c);
                self.out.push(tok(Kind::Num, start, n));
            }
            b'}' if interp && depth == 0 => {
                self.c.i += 1;
                self.st.pop();
            }
            b':' if interp && depth == 0 && self.c.at(1) != Some(b'=') => {
                self.c.i += 1;
                self.st.push(PyFrame::Spec);
                nest(self.st.len(), self.c.i)?;
            }
            _ => {
                let ch = self.c.ch().unwrap_or(' ');
                if ident_start(ch) || fold_ident_char(ch).is_some() {
                    let (v, hidden) = ident(&mut self.c);
                    let q = self.c.peek();
                    let prefix =
                        v.len() <= 3 && v.chars().all(|c| "rRbBuUfFtT".contains(c)) && !hidden;
                    if prefix && matches!(q, Some(b'\'' | b'"')) {
                        let low = v.to_ascii_lowercase();
                        let raw = low.contains('r');
                        if low.contains('f') || low.contains('t') {
                            let q = q.unwrap_or(b'"');
                            let triple = self.c.at(1) == Some(q) && self.c.at(2) == Some(q);
                            self.c.i += if triple { 3 } else { 1 };
                            self.st.push(PyFrame::FStr { q, triple, raw });
                            nest(self.st.len(), self.c.i)?;
                        } else {
                            self.string(start, raw, low.contains('b'));
                        }
                        return Ok(true);
                    }
                    let mut t = tok(Kind::Ident, start, v);
                    t.hidden = hidden;
                    self.out.push(t);
                } else {
                    let o = op(&mut self.c);
                    if let Some(PyFrame::Code { depth, .. }) = self.st.last_mut() {
                        match o.as_ref() {
                            "(" | "[" | "{" => *depth += 1,
                            ")" | "]" | "}" => *depth = depth.saturating_sub(1),
                            _ => {}
                        }
                    }
                    self.out.push(tok(Kind::Punct, start, o));
                }
            }
        }
        Ok(true)
    }

    fn run(mut self) -> Result<Lexed<'a>, LexError> {
        loop {
            let more = match self.st.last() {
                None => {
                    // An f-string field closed the outermost frame: malformed,
                    // go on as code.
                    self.st.push(PyFrame::Code {
                        interp: false,
                        depth: 0,
                    });
                    true
                }
                Some(PyFrame::Code { .. }) => self.code()?,
                Some(PyFrame::FStr { q, triple, raw }) => {
                    let (q, t, r) = (*q, *triple, *raw);
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.fstr(q, t, r)?;
                        true
                    }
                }
                Some(PyFrame::Spec) => {
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.spec()?;
                        true
                    }
                }
            };
            if !more {
                return Ok((self.out, self.c.lits));
            }
        }
    }
}

// ---------------------------------------------------------------- JavaScript

enum JsFrame {
    Code {
        interp: bool,
        depth: u32,
    },
    Template,
    /// Inside `<...>` of a JSX element; `closing` for `</...>`.
    Tag {
        closing: bool,
    },
    /// JSX children text.
    Children,
}

/// How the JavaScript lexer decides between a regex literal and a division
/// at a `/` whose reading depends on what came before (D-046).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slash {
    /// By the previous token, as a parser would.
    Heuristic,
    /// Never a regex.
    Division,
    /// Always a regex.
    Regex,
}

struct Js<'a> {
    c: Cur<'a>,
    jsx: bool,
    slash: Slash,
    /// The next code token starts a template or JSX interpolation.
    interp_start: bool,
    /// `class` was seen and its body's `{` has not opened yet.
    class_head: bool,
    out: Vec<Tok<'a>>,
    st: Vec<JsFrame>,
    /// For each open `(`: whether it follows `if`, `while`, `for` or `with`.
    parens: Vec<bool>,
    /// For each open `{`: whether it opens a block (not an object literal).
    braces: Vec<bool>,
    /// The last code token closed a control-statement head or a block.
    closed_stmt: bool,
    /// A JSX element just ended: it is an operand.
    operand: bool,
    /// A line break was skipped since the last code token.
    nl: bool,
}

const JS_EXPR_KEYWORDS: &[&str] = &[
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "yield",
    "await",
    "default",
];

impl<'a> Js<'a> {
    fn new(s: &'a str, jsx: bool, slash: Slash) -> Self {
        let mut c = Cur::new(s);
        if c.starts("#!") {
            c.skip_line();
        }
        Self {
            c,
            jsx,
            slash,
            interp_start: false,
            class_head: false,
            out: Vec::new(),
            st: vec![JsFrame::Code {
                interp: false,
                depth: 0,
            }],
            parens: Vec::new(),
            braces: Vec::new(),
            closed_stmt: false,
            operand: false,
            nl: false,
        }
    }

    fn last(&self) -> Option<&Tok<'a>> {
        self.out.last()
    }

    /// The token before the last one is `.` or `?.`: the last one is a
    /// property name, even when it spells a keyword.
    fn after_dot(&self) -> bool {
        self.out
            .len()
            .checked_sub(2)
            .and_then(|k| self.out.get(k))
            .is_some_and(|t| t.kind == Kind::Punct && matches!(t.value.as_ref(), "." | "?."))
    }

    /// An expression may start here: `/` is a regex, `<` may be JSX.
    fn expr_start(&self) -> bool {
        if self.interp_start {
            return true;
        }
        if self.operand {
            return false;
        }
        if self.closed_stmt {
            return true;
        }
        match self.last() {
            None => true,
            Some(t) => match t.kind {
                Kind::Num | Kind::Str | Kind::Regex | Kind::Word => false,
                Kind::Ident => JS_EXPR_KEYWORDS.contains(&t.value.as_ref()) && !self.after_dot(),
                Kind::Punct => !matches!(t.value.as_ref(), ")" | "]" | "}" | "++" | "--"),
            },
        }
    }

    /// What came before decides `/` without doubt: after a number, a string,
    /// a regex or a punctuator other than `)`, `}`, `++` and `--`. The other
    /// readings (D-046) change only the other places: after an identifier or
    /// keyword, `)`, `}`, `++`, `--`, at an interpolation's start and after a
    /// JSX element.
    fn slash_is_certain(&self) -> bool {
        if self.interp_start || self.operand {
            return false;
        }
        match self.last() {
            None => true,
            Some(t) => match t.kind {
                Kind::Num | Kind::Str | Kind::Regex | Kind::Word => true,
                Kind::Ident => false,
                Kind::Punct => !matches!(t.value.as_ref(), ")" | "}" | "++" | "--"),
            },
        }
    }

    fn escape(&mut self, v: &mut String) -> bool {
        let Some(e) = self.c.bump() else {
            return false;
        };
        match e {
            '\n' | '\u{2028}' | '\u{2029}' => false,
            '\r' => {
                if self.c.peek() == Some(b'\n') {
                    self.c.i += 1;
                }
                false
            }
            'b' => {
                push_code(v, Some(8));
                false
            }
            'f' => {
                push_code(v, Some(12));
                false
            }
            'n' => {
                push_code(v, Some(10));
                false
            }
            'r' => {
                push_code(v, Some(13));
                false
            }
            't' => {
                push_code(v, Some(9));
                false
            }
            'v' => {
                push_code(v, Some(11));
                false
            }
            '0'..='7' => {
                self.c.i -= 1;
                let o = self.c.octal(3);
                push_code(v, Some(o))
            }
            'x' => {
                let h = self.c.hex(2);
                push_code(v, h)
            }
            'u' => {
                let h = self.c.braced_hex().or_else(|| self.c.hex(4));
                push_code(v, h)
            }
            other => {
                // `\a` is `a` in JavaScript: the backslash hides nothing but
                // still spells the letter differently.
                v.push(other);
                is_word(other)
            }
        }
    }

    /// An identifier, with `\uXXXX` escapes decoded (they are legal in names).
    fn ident(&mut self) -> (Cow<'a, str>, bool) {
        let start = self.c.i;
        let mut v = String::new();
        let mut hidden = false;
        loop {
            if self.c.starts("\\u") {
                self.c.i += 2;
                let h = self.c.braced_hex().or_else(|| self.c.hex(4));
                push_code(&mut v, h);
                hidden = true;
                continue;
            }
            match self.c.ch() {
                Some(ch) if ident_cont(ch) || ch == '$' => {
                    self.c.bump();
                    v.push(ch);
                }
                _ => break,
            }
        }
        if hidden {
            (Cow::Owned(v), true)
        } else {
            (
                Cow::Borrowed(self.c.s.get(start..self.c.i).unwrap_or("")),
                false,
            )
        }
    }

    fn string(&mut self, start: usize, q: u8) {
        self.c.i += 1;
        let mut v = String::new();
        let mut hidden = false;
        while let Some(b) = self.c.peek() {
            if b == q {
                self.c.i += 1;
                self.c.lit(start);
                break;
            }
            if b == b'\n' {
                // Unterminated: not valid JavaScript. Read the rest of the
                // line as code again, so a quote cannot hide it.
                self.c.i = start + 1;
                self.out
                    .push(tok(Kind::Punct, start, char::from(q).to_string()));
                return;
            }
            if b == b'\\' {
                self.c.i += 1;
                hidden |= self.escape(&mut v);
                continue;
            }
            if let Some(ch) = self.c.bump() {
                v.push(ch);
            }
        }
        let mut t = tok(Kind::Str, start, v);
        t.hidden = hidden;
        self.out.push(t);
    }

    fn template(&mut self) -> Result<(), LexError> {
        let start = self.c.i;
        let mut v = String::new();
        let mut hidden = false;
        loop {
            let Some(b) = self.c.peek() else {
                self.st.pop();
                break;
            };
            if b == b'`' {
                self.c.i += 1;
                self.c.lit(start);
                self.st.pop();
                break;
            }
            if b == b'$' && self.c.at(1) == Some(b'{') {
                self.c.i += 2;
                self.c.lit(start);
                self.st.push(JsFrame::Code {
                    interp: true,
                    depth: 0,
                });
                self.interp_start = true;
                nest(self.st.len(), self.c.i)?;
                break;
            }
            if b == b'\\' {
                self.c.i += 1;
                hidden |= self.escape(&mut v);
                continue;
            }
            if let Some(ch) = self.c.bump() {
                v.push(ch);
            }
        }
        let mut t = tok(Kind::Str, start, v);
        t.hidden = hidden;
        t.part = true;
        self.out.push(t);
        Ok(())
    }

    fn regex(&mut self, start: usize) {
        self.c.i += 1;
        let mut class = false;
        while let Some(b) = self.c.peek() {
            match b {
                b'\n' => break,
                b'\\' => {
                    self.c.i += 1;
                    self.c.bump();
                    continue;
                }
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => {
                    self.c.i += 1;
                    break;
                }
                _ => {}
            }
            self.c.bump();
        }
        while let Some(ch) = self.c.ch() {
            if ident_cont(ch) {
                self.c.bump();
            } else {
                break;
            }
        }
        let body = self.c.s.get(start..self.c.i).unwrap_or("");
        self.out.push(tok(Kind::Regex, start, body));
    }

    /// `<` at an expression start followed by a tag name, `>` or `/`.
    fn jsx_starts(&self) -> bool {
        if !self.jsx {
            return false;
        }
        let rest = self.c.s.get(self.c.i + 1..).unwrap_or("");
        let mut chars = rest.chars();
        match chars.next() {
            Some('>') => true,
            Some(c) if c.is_alphabetic() || c == '_' || c == '$' => {
                // The name, then something an element can hold next.
                let after = rest
                    .trim_start_matches(|c: char| {
                        c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | ':' | '-')
                    })
                    .trim_start();
                matches!(
                    after.chars().next(),
                    Some('>' | '/' | '{') | Some('a'..='z' | 'A'..='Z' | '_' | '$')
                ) && !after.starts_with("extends")
            }
            _ => false,
        }
    }

    fn tag(&mut self, closing: bool) -> Result<(), LexError> {
        let Some(b) = self.c.peek() else {
            self.st.pop();
            return Ok(());
        };
        let start = self.c.i;
        match b {
            b'>' => {
                self.c.i += 1;
                self.st.pop();
                if closing {
                    // Close the children of this element.
                    if matches!(self.st.last(), Some(JsFrame::Children)) {
                        self.st.pop();
                    }
                    self.element_closed();
                } else {
                    self.st.push(JsFrame::Children);
                    nest(self.st.len(), self.c.i)?;
                }
            }
            b'/' if self.c.at(1) == Some(b'>') => {
                self.c.i += 2;
                self.st.pop();
                self.element_closed();
            }
            b'{' => {
                self.c.i += 1;
                self.st.push(JsFrame::Code {
                    interp: true,
                    depth: 0,
                });
                self.interp_start = true;
                nest(self.st.len(), self.c.i)?;
            }
            b'"' | b'\'' => {
                // Attribute strings have no escapes in JSX and may span lines.
                self.c.i += 1;
                let rest = self.c.s.get(self.c.i..).unwrap_or("");
                let end = rest.find(char::from(b)).unwrap_or(rest.len());
                let v = rest[..end].to_string();
                self.c.i += end + usize::from(end < rest.len());
                self.out.push(tok(Kind::Str, start, v));
            }
            _ => {
                let ch = self.c.ch().unwrap_or(' ');
                if ident_start(ch) || ch == '$' {
                    let (v, hidden) = self.ident();
                    let mut t = tok(Kind::Ident, start, v);
                    t.hidden = hidden;
                    self.out.push(t);
                } else if ch.is_whitespace() {
                    self.c.bump();
                } else {
                    let o = op(&mut self.c);
                    self.out.push(tok(Kind::Punct, start, o));
                }
            }
        }
        Ok(())
    }

    /// After an element closes: back in code, the element is an operand.
    fn element_closed(&mut self) {
        if matches!(self.st.last(), Some(JsFrame::Code { .. }) | None) {
            self.closed_stmt = false;
            self.operand = true;
        }
    }

    fn children(&mut self) -> Result<(), LexError> {
        let start = self.c.i;
        let mut v = String::new();
        while let Some(b) = self.c.peek() {
            match b {
                b'{' => {
                    self.c.i += 1;
                    self.st.push(JsFrame::Code {
                        interp: true,
                        depth: 0,
                    });
                    self.interp_start = true;
                    nest(self.st.len(), self.c.i)?;
                    break;
                }
                b'<' => {
                    self.c.i += 1;
                    let closing = self.c.peek() == Some(b'/');
                    if closing {
                        self.c.i += 1;
                    }
                    self.st.push(JsFrame::Tag { closing });
                    nest(self.st.len(), self.c.i)?;
                    break;
                }
                _ => {
                    if let Some(ch) = self.c.bump() {
                        v.push(ch);
                    }
                }
            }
        }
        if self.c.peek().is_none() && matches!(self.st.last(), Some(JsFrame::Children)) {
            self.st.pop();
        }
        if !v.trim().is_empty() {
            let mut t = tok(Kind::Str, start, v);
            t.part = true;
            self.out.push(t);
        }
        Ok(())
    }

    fn code(&mut self) -> Result<bool, LexError> {
        let Some(b) = self.c.peek() else {
            return Ok(false);
        };
        let start = self.c.i;
        let (interp, depth) = match self.st.last() {
            Some(JsFrame::Code { interp, depth }) => (*interp, *depth),
            _ => (false, 0),
        };
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b'\x0c' | b'\x0b' => {
                self.nl |= b == b'\n';
                self.c.i += 1;
                return Ok(true);
            }
            b'/' if self.c.at(1) == Some(b'/') => {
                self.c.line_comment();
                return Ok(true);
            }
            b'/' if self.c.at(1) == Some(b'*') => {
                let rest = self.c.s.get(self.c.i + 2..).unwrap_or("");
                if let Some(e) = rest.find("*/") {
                    let len = e + 2;
                    self.nl |= rest[..len].contains('\n');
                    self.c.i += 2 + len;
                    self.c.lit(start);
                    return Ok(true);
                }
                // Unclosed: not valid JavaScript. Read the rest as code, so
                // a `/*` cannot hide it (D-046).
            }
            _ => {}
        }
        let can_expr = self.expr_start();
        let regex = match self.slash {
            _ if self.slash_is_certain() => can_expr,
            Slash::Heuristic => can_expr,
            Slash::Division => false,
            Slash::Regex => true,
        };
        self.closed_stmt = false;
        self.operand = false;
        self.interp_start = false;
        match b {
            b'\'' | b'"' => self.string(start, b),
            b'`' => {
                self.c.i += 1;
                self.st.push(JsFrame::Template);
                nest(self.st.len(), self.c.i)?;
            }
            b'0'..=b'9' => {
                let n = number(&mut self.c);
                self.out.push(tok(Kind::Num, start, n));
            }
            b'/' if regex && self.c.at(1) != Some(b'*') => self.regex(start),
            b'<' if can_expr && self.jsx_starts() => {
                self.c.i += 1;
                self.st.push(JsFrame::Tag { closing: false });
                nest(self.st.len(), self.c.i)?;
            }
            b'}' if interp && depth == 0 => {
                self.c.i += 1;
                self.st.pop();
            }
            _ => {
                let ch = self.c.ch().unwrap_or(' ');
                if ident_start(ch) || ch == '$' || self.c.starts("\\u") {
                    let (v, hidden) = self.ident();
                    let dot = self.last().is_some_and(|t| {
                        t.kind == Kind::Punct && matches!(t.value.as_ref(), "." | "?.")
                    });
                    if v == "class" && !dot {
                        self.class_head = true;
                    }
                    let mut t = tok(Kind::Ident, start, v);
                    t.hidden = hidden;
                    self.out.push(t);
                } else {
                    let o = op(&mut self.c);
                    self.punct(&o);
                    self.out.push(tok(Kind::Punct, start, o));
                }
            }
        }
        Ok(true)
    }

    /// Bracket bookkeeping for the regex and JSX decisions.
    fn punct(&mut self, o: &str) {
        let prev = self.out.last();
        match o {
            "(" => {
                let control = prev.is_some_and(|t| {
                    t.kind == Kind::Ident
                        && matches!(t.value.as_ref(), "if" | "while" | "for" | "with")
                });
                self.parens.push(control);
            }
            ")" => self.closed_stmt = self.parens.pop().unwrap_or(false),
            "{" => {
                // A class body is a block: `/` after its `}` starts a regex.
                let class_body = std::mem::take(&mut self.class_head);
                let block = class_body
                    || match prev {
                        None => true,
                        Some(t) => match t.kind {
                            Kind::Punct => matches!(t.value.as_ref(), ")" | ";" | "{" | "}" | "=>"),
                            Kind::Ident => matches!(
                                t.value.as_ref(),
                                "else" | "do" | "try" | "finally" | "static"
                            ),
                            _ => false,
                        },
                    };
                self.braces.push(block);
            }
            "}" => self.closed_stmt = self.braces.pop().unwrap_or(true),
            _ => {}
        }
        if let Some(JsFrame::Code { depth, .. }) = self.st.last_mut() {
            match o {
                "(" | "[" | "{" => *depth += 1,
                ")" | "]" | "}" => *depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }

    fn run(mut self) -> Result<Lexed<'a>, LexError> {
        loop {
            let more = match self.st.last() {
                None => {
                    self.st.push(JsFrame::Code {
                        interp: false,
                        depth: 0,
                    });
                    true
                }
                Some(JsFrame::Code { .. }) => {
                    let n = self.out.len();
                    let more = self.code()?;
                    if self.out.len() > n {
                        self.out[n].nl = std::mem::take(&mut self.nl);
                    }
                    more
                }
                Some(JsFrame::Template) => {
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.template()?;
                        true
                    }
                }
                Some(JsFrame::Tag { closing }) => {
                    let closing = *closing;
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.tag(closing)?;
                        true
                    }
                }
                Some(JsFrame::Children) => {
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.children()?;
                        true
                    }
                }
            };
            if !more {
                return Ok((self.out, self.c.lits));
            }
        }
    }
}

// ---------------------------------------------------------------- Go and Rust

#[derive(Clone, Copy, PartialEq, Eq)]
enum CLike {
    Go,
    Rust,
}

fn c_escape(c: &mut Cur<'_>, v: &mut String, lang: CLike) -> bool {
    let Some(e) = c.bump() else {
        return false;
    };
    match e {
        '\n' if lang == CLike::Rust => {
            while matches!(c.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                c.i += 1;
            }
            false
        }
        '\\' | '\'' | '"' => {
            v.push(e);
            false
        }
        'a' => {
            push_code(v, Some(7));
            false
        }
        'b' => {
            push_code(v, Some(8));
            false
        }
        'f' => {
            push_code(v, Some(12));
            false
        }
        'n' => {
            push_code(v, Some(10));
            false
        }
        'r' => {
            push_code(v, Some(13));
            false
        }
        't' => {
            push_code(v, Some(9));
            false
        }
        'v' => {
            push_code(v, Some(11));
            false
        }
        '0' if lang == CLike::Rust => push_code(v, Some(0)),
        '0'..='7' if lang == CLike::Go => {
            c.i -= 1;
            let o = c.octal(3);
            push_code(v, Some(o))
        }
        'x' => {
            let h = c.hex(2);
            push_code(v, h)
        }
        'u' if lang == CLike::Rust => {
            let h = c.braced_hex();
            push_code(v, h)
        }
        'u' => {
            let h = c.hex(4);
            push_code(v, h)
        }
        'U' if lang == CLike::Go => {
            let h = c.hex(8);
            push_code(v, h)
        }
        other => {
            v.push('\\');
            v.push(other);
            false
        }
    }
}

/// A quoted string from the opening quote; `raw_hashes` for Rust raw strings.
fn c_string(c: &mut Cur<'_>, lang: CLike, q: u8, raw: Option<usize>) -> (String, bool) {
    let from = c.i;
    c.i += 1;
    let mut v = String::new();
    let mut hidden = false;
    while let Some(b) = c.peek() {
        if b == q {
            match raw {
                Some(h) => {
                    let close =
                        c.b.get(c.i + 1..c.i + 1 + h)
                            .is_some_and(|r| r.iter().all(|&x| x == b'#'));
                    if close {
                        c.i += 1 + h;
                        c.lit(from);
                        break;
                    }
                }
                None => {
                    c.i += 1;
                    c.lit(from);
                    break;
                }
            }
        }
        if b == b'\n' && lang == CLike::Go && q != b'`' {
            break;
        }
        if b == b'\\' && raw.is_none() && q != b'`' {
            c.i += 1;
            hidden |= c_escape(c, &mut v, lang);
            continue;
        }
        if let Some(ch) = c.bump() {
            v.push(ch);
        }
    }
    (v, hidden)
}

fn c_like(text: &str, lang: CLike) -> Result<Lexed<'_>, LexError> {
    let mut c = Cur::new(text);
    let mut out = Vec::new();
    if lang == CLike::Rust && c.starts("#!") && !c.starts("#![") {
        c.skip_line();
    }
    while let Some(b) = c.peek() {
        let start = c.i;
        match b {
            b' ' | b'\t' | b'\r' | b'\x0c' => c.i += 1,
            b'\n' => {
                c.i += 1;
                out.push(tok(Kind::Punct, start, "\n"));
            }
            b'/' if c.at(1) == Some(b'/') => c.line_comment(),
            b'/' if c.at(1) == Some(b'*') => {
                c.i += 2;
                let mut depth = 1u32;
                while let Some(x) = c.peek() {
                    if x == b'*' && c.at(1) == Some(b'/') {
                        c.i += 2;
                        depth -= 1;
                        if depth == 0 {
                            c.lit(start);
                            break;
                        }
                    } else if x == b'/' && c.at(1) == Some(b'*') && lang == CLike::Rust {
                        c.i += 2;
                        depth += 1;
                    } else {
                        c.bump();
                    }
                }
            }
            b'"' | b'`' if lang == CLike::Go || b == b'"' => {
                let (v, hidden) = c_string(&mut c, lang, b, None);
                let mut t = tok(Kind::Str, start, v);
                t.hidden = hidden;
                out.push(t);
            }
            b'\'' => {
                // Go rune, Rust char, or a Rust lifetime / label.
                let rest = c.s.get(c.i + 1..).unwrap_or("");
                let mut it = rest.chars();
                let first = it.next();
                let is_char = lang == CLike::Go
                    || first == Some('\\')
                    || (first.is_some() && it.next() == Some('\''));
                if is_char {
                    let (v, hidden) = c_string(&mut c, lang, b'\'', None);
                    let mut t = tok(Kind::Str, start, v);
                    t.hidden = hidden;
                    out.push(t);
                } else {
                    c.i += 1;
                    ident(&mut c);
                    out.push(tok(Kind::Ident, start, c.s.get(start..c.i).unwrap_or("")));
                }
            }
            b'0'..=b'9' => {
                let n = number(&mut c);
                out.push(tok(Kind::Num, start, n));
            }
            _ => {
                let ch = c.ch().unwrap_or(' ');
                if ident_start(ch) {
                    // Rust string prefixes: b"", r"", r#""#, br"", c"", cr"".
                    if lang == CLike::Rust {
                        let rest = c.s.get(c.i..).unwrap_or("");
                        let pre = rest
                            .bytes()
                            .take_while(|x| matches!(x, b'b' | b'r' | b'c'))
                            .count();
                        let p = &rest[..pre.min(2)];
                        if matches!(p, "b" | "r" | "c" | "br" | "cr") {
                            let after = &rest[p.len()..];
                            let raw = p.contains('r');
                            let hashes = if raw {
                                after.bytes().take_while(|&x| x == b'#').count()
                            } else {
                                0
                            };
                            if after.as_bytes().get(hashes) == Some(&b'"') {
                                c.i += p.len() + hashes;
                                let (v, hidden) =
                                    c_string(&mut c, lang, b'"', raw.then_some(hashes));
                                let mut t = tok(Kind::Str, start, v);
                                t.hidden = hidden;
                                out.push(t);
                                continue;
                            }
                            if p == "b" && after.starts_with('\'') {
                                c.i += 1;
                                let (v, hidden) = c_string(&mut c, lang, b'\'', None);
                                let mut t = tok(Kind::Str, start, v);
                                t.hidden = hidden;
                                out.push(t);
                                continue;
                            }
                            if p == "r" && after.starts_with('#') && hashes == 1 {
                                // Raw identifier r#name.
                                c.i += 2;
                            }
                        }
                    }
                    let (v, hidden) = ident(&mut c);
                    let mut t = tok(Kind::Ident, start, v);
                    t.hidden = hidden;
                    out.push(t);
                } else {
                    let o = op(&mut c);
                    out.push(tok(Kind::Punct, start, o));
                }
            }
        }
    }
    Ok((out, c.lits))
}

// ---------------------------------------------------------------- shell

enum ShFrame {
    /// Commands; `close` is the byte that ends this level (`)` for `$(`,
    /// a backtick for backticks), with the open `(` count inside it and the
    /// open `case` count (a `)` ending a pattern does not close `$(`).
    Code {
        close: Option<u8>,
        depth: u32,
        cases: u32,
    },
    /// Inside double quotes, or an unquoted here-document body (`heredoc`:
    /// the delimiter, whether leading tabs are stripped, and the index of
    /// its `<<` token).
    Dq {
        heredoc: Option<(String, bool, usize)>,
    },
}

struct Shell<'a> {
    c: Cur<'a>,
    out: Vec<Tok<'a>>,
    st: Vec<ShFrame>,
    /// Here-documents announced on this line: delimiter, strip tabs, quoted,
    /// index of the `<<` token.
    pending: std::collections::VecDeque<(String, bool, bool, usize)>,
    /// The next word is a here-document delimiter (`<<` or `<<-` just seen):
    /// strip tabs, index of the `<<` token.
    want_delim: Option<(bool, usize)>,
}

const SH_OPS: &[&str] = &[
    "<<<", "<<-", ";;&", "&>>", "<<", ">>", "||", "&&", "|&", ";;", ";&", "<(", ">(", ">&", "<&",
    "&>", ">|", "|", ";", "&", "(", ")", "<", ">", "{", "}",
];

impl<'a> Shell<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            c: Cur::new(s),
            out: Vec::new(),
            st: vec![ShFrame::Code {
                close: None,
                depth: 0,
                cases: 0,
            }],
            pending: std::collections::VecDeque::new(),
            want_delim: None,
        }
    }

    fn push(&mut self, f: ShFrame) -> Result<(), LexError> {
        self.st.push(f);
        nest(self.st.len(), self.c.i)
    }

    /// `$'...'` (ANSI-C quoting) body after the opening quote.
    fn ansi_c(&mut self, v: &mut String) -> bool {
        let mut hidden = false;
        while let Some(b) = self.c.peek() {
            if b == b'\'' {
                self.c.i += 1;
                break;
            }
            if b == b'\\' {
                self.c.i += 1;
                let Some(e) = self.c.bump() else { break };
                hidden |= match e {
                    'n' => {
                        push_code(v, Some(10));
                        false
                    }
                    't' => {
                        push_code(v, Some(9));
                        false
                    }
                    'r' => {
                        push_code(v, Some(13));
                        false
                    }
                    'a' => {
                        push_code(v, Some(7));
                        false
                    }
                    'b' => {
                        push_code(v, Some(8));
                        false
                    }
                    'e' | 'E' => {
                        push_code(v, Some(27));
                        false
                    }
                    'f' => {
                        push_code(v, Some(12));
                        false
                    }
                    'v' => {
                        push_code(v, Some(11));
                        false
                    }
                    '0'..='7' => {
                        self.c.i -= 1;
                        let o = self.c.octal(3);
                        push_code(v, Some(o))
                    }
                    'x' => {
                        let n = self.c.b[self.c.i..]
                            .iter()
                            .take(2)
                            .take_while(|x| x.is_ascii_hexdigit())
                            .count();
                        let h = self.c.hex(n.max(1));
                        push_code(v, h)
                    }
                    'u' => {
                        let n = self.c.b[self.c.i..]
                            .iter()
                            .take(4)
                            .take_while(|x| x.is_ascii_hexdigit())
                            .count();
                        let h = self.c.hex(n.max(1));
                        push_code(v, h)
                    }
                    'U' => {
                        let n = self.c.b[self.c.i..]
                            .iter()
                            .take(8)
                            .take_while(|x| x.is_ascii_hexdigit())
                            .count();
                        let h = self.c.hex(n.max(1));
                        push_code(v, h)
                    }
                    'c' => {
                        self.c.bump();
                        false
                    }
                    other => {
                        v.push(other);
                        false
                    }
                };
                continue;
            }
            if let Some(ch) = self.c.bump() {
                v.push(ch);
            }
        }
        hidden
    }

    /// `${...}`: copied raw up to its matching brace.
    fn braced_param(&mut self, v: &mut String) {
        let start = self.c.i;
        let mut depth = 0u32;
        while let Some(b) = self.c.peek() {
            self.c.i += 1;
            match b {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                b'\n' => break,
                _ => {}
            }
        }
        v.push_str(self.c.s.get(start..self.c.i).unwrap_or(""));
    }

    /// Ends a word: records it, with `hidden` when quoting or escapes split
    /// two word characters.
    fn end_word(&mut self, start: usize, v: String, hidden: bool, part: bool) {
        if v.is_empty() && !part {
            return;
        }
        if let Some((strip, op)) = self.want_delim.take() {
            let quoted = self
                .c
                .s
                .get(start..self.c.i)
                .is_some_and(|raw| raw.contains(['\'', '"', '\\']));
            self.pending.push_back((v.clone(), strip, quoted, op));
        }
        let mut t = tok(Kind::Word, start, v);
        t.hidden = hidden;
        t.part = part;
        self.out.push(t);
    }

    /// One word in code, up to a blank, an operator or a substitution.
    fn word(&mut self) -> Result<(), LexError> {
        let start = self.c.i;
        let mut v = String::new();
        let mut hidden = false;
        // The last character came from a different quoting than the next one.
        let mut boundary = false;
        while let Some(b) = self.c.peek() {
            match b {
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => {
                    break;
                }
                b'`' => break,
                b'$' if self.c.at(1) == Some(b'(') => break,
                b'$' if self.c.at(1) == Some(b'\'') => {
                    self.c.i += 2;
                    let before = v.chars().last().is_some_and(is_word);
                    let mut seg = String::new();
                    let h = self.ansi_c(&mut seg);
                    let first = seg.chars().next().is_some_and(is_word);
                    hidden |= h || (before && first);
                    v.push_str(&seg);
                    boundary = true;
                }
                b'$' if self.c.at(1) == Some(b'{') => {
                    self.braced_param(&mut v);
                }
                b'\'' => {
                    self.c.i += 1;
                    let rest = self.c.s.get(self.c.i..).unwrap_or("");
                    let end = rest.find('\'').unwrap_or(rest.len());
                    let seg = &rest[..end];
                    let before = v.chars().last().is_some_and(is_word);
                    let first = seg.chars().next().is_some_and(is_word);
                    hidden |= before && first;
                    v.push_str(seg);
                    self.c.i += end + usize::from(end < rest.len());
                    boundary = true;
                }
                b'"' => {
                    // A double-quoted segment; `$(` inside ends this word and
                    // continues in a Dq frame.
                    self.c.i += 1;
                    let before = v.chars().last().is_some_and(is_word);
                    let seg_start = v.len();
                    let mut ended = false;
                    while let Some(x) = self.c.peek() {
                        match x {
                            b'"' => {
                                self.c.i += 1;
                                ended = true;
                                break;
                            }
                            b'\\' => {
                                self.c.i += 1;
                                match self.c.peek() {
                                    Some(b'$' | b'`' | b'"' | b'\\') => {
                                        v.push(char::from(self.c.b[self.c.i]));
                                        self.c.i += 1;
                                    }
                                    Some(b'\n') => self.c.i += 1,
                                    _ => v.push('\\'),
                                }
                            }
                            b'$' if self.c.at(1) == Some(b'(') => break,
                            b'`' => break,
                            b'$' if self.c.at(1) == Some(b'{') => self.braced_param(&mut v),
                            _ => {
                                if let Some(ch) = self.c.bump() {
                                    v.push(ch);
                                }
                            }
                        }
                    }
                    let first = v[seg_start..].chars().next().is_some_and(is_word);
                    hidden |= before && first;
                    if !ended && self.c.peek().is_some() {
                        // A substitution inside the quotes.
                        self.end_word(start, v, hidden, true);
                        return self.push(ShFrame::Dq { heredoc: None });
                    }
                    boundary = true;
                }
                b'\\' => {
                    self.c.i += 1;
                    match self.c.bump() {
                        Some('\n') | None => {}
                        Some(ch) => {
                            let before = v.chars().last().is_some_and(is_word);
                            if is_word(ch) && (before || !v.is_empty()) {
                                hidden = true;
                            }
                            if is_word(ch) && v.is_empty() {
                                // `\eval`: a leading backslash on a letter
                                // only defeats aliases, still a disguise.
                                hidden = true;
                            }
                            v.push(ch);
                        }
                    }
                    boundary = true;
                }
                _ => {
                    let before_boundary = boundary;
                    boundary = false;
                    let ch = self.c.bump().unwrap_or(' ');
                    if before_boundary && is_word(ch) && v.chars().last().is_some_and(is_word) {
                        hidden = true;
                    }
                    if (b == b'{' || b == b'}') && v.is_empty() {
                        // A brace group word on its own is an operator.
                        self.out.push(tok(Kind::Punct, start, ch.to_string()));
                        return Ok(());
                    }
                    v.push(ch);
                }
            }
        }
        self.end_word(start, v, hidden, false);
        Ok(())
    }

    /// The bodies of the here-documents announced on the line just ended.
    fn heredocs(&mut self) -> Result<(), LexError> {
        while let Some((delim, strip, quoted, op)) = self.pending.pop_front() {
            // `<<body N` and `<<end N` around the body of the `<<` at N.
            self.out
                .push(tok(Kind::Punct, self.c.i, format!("{HEREDOC_BODY}{op}")));
            if quoted {
                let start = self.c.i;
                let mut body = String::new();
                while self.c.peek().is_some() {
                    let ls = self.c.i;
                    self.c.skip_line();
                    let line = self.c.s.get(ls..self.c.i).unwrap_or("");
                    if self.c.peek() == Some(b'\n') {
                        self.c.i += 1;
                    }
                    let cmp = if strip {
                        line.trim_start_matches('\t')
                    } else {
                        line
                    };
                    if cmp == delim {
                        break;
                    }
                    body.push_str(line);
                    body.push('\n');
                }
                self.out.push(tok(Kind::Str, start, body));
                self.out
                    .push(tok(Kind::Punct, self.c.i, format!("{HEREDOC_END}{op}")));
            } else {
                // Unquoted: expansions run, so it is read like double quotes.
                // The next pending bodies are read when this frame ends.
                return self.push(ShFrame::Dq {
                    heredoc: Some((delim, strip, op)),
                });
            }
        }
        Ok(())
    }

    /// Double-quoted text (or an unquoted here-document body) up to its end
    /// or a substitution.
    fn dq(&mut self) -> Result<(), LexError> {
        let start = self.c.i;
        let mut v = String::new();
        let heredoc = match self.st.last() {
            Some(ShFrame::Dq { heredoc }) => heredoc.clone(),
            _ => None,
        };
        let mut line_start = self.c.i == 0 || self.c.b.get(self.c.i - 1) == Some(&b'\n');
        loop {
            if let Some((d, strip, _)) = &heredoc
                && line_start
            {
                let ls = self.c.i;
                let rest = self.c.s.get(ls..).unwrap_or("");
                let line = rest.split('\n').next().unwrap_or("");
                let cmp = if *strip {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                if cmp == d {
                    self.c.i += line.len() + usize::from(rest.len() > line.len());
                    self.st.pop();
                    break;
                }
            }
            line_start = false;
            let Some(b) = self.c.peek() else {
                self.st.pop();
                break;
            };
            match b {
                b'"' if heredoc.is_none() => {
                    self.c.i += 1;
                    self.st.pop();
                    break;
                }
                b'\\' => {
                    self.c.i += 1;
                    match self.c.peek() {
                        Some(b'$' | b'`' | b'\\') => {
                            v.push(char::from(self.c.b[self.c.i]));
                            self.c.i += 1;
                        }
                        Some(b'"') if heredoc.is_none() => {
                            v.push('"');
                            self.c.i += 1;
                        }
                        Some(b'\n') => self.c.i += 1,
                        _ => v.push('\\'),
                    }
                }
                b'$' if self.c.at(1) == Some(b'(') => {
                    let mut t = tok(Kind::Word, start, std::mem::take(&mut v));
                    t.part = true;
                    self.out.push(t);
                    self.out.push(tok(Kind::Punct, self.c.i, "$("));
                    self.c.i += 2;
                    return self.push(ShFrame::Code {
                        close: Some(b')'),
                        depth: 0,
                        cases: 0,
                    });
                }
                b'`' => {
                    let mut t = tok(Kind::Word, start, std::mem::take(&mut v));
                    t.part = true;
                    self.out.push(t);
                    self.out.push(tok(Kind::Punct, self.c.i, "`"));
                    self.c.i += 1;
                    return self.push(ShFrame::Code {
                        close: Some(b'`'),
                        depth: 0,
                        cases: 0,
                    });
                }
                b'$' if self.c.at(1) == Some(b'{') => self.braced_param(&mut v),
                b'\n' => {
                    self.c.i += 1;
                    v.push('\n');
                    line_start = true;
                }
                _ => {
                    if let Some(ch) = self.c.bump() {
                        v.push(ch);
                    }
                }
            }
        }
        let mut t = tok(Kind::Word, start, v);
        t.part = true;
        self.out.push(t);
        if let Some((_, _, op)) = &heredoc {
            self.out
                .push(tok(Kind::Punct, self.c.i, format!("{HEREDOC_END}{op}")));
        }
        // After a here-document body, the next pending ones (if any).
        if heredoc.is_some() && !self.pending.is_empty() {
            self.heredocs()?;
        }
        Ok(())
    }

    fn code(&mut self) -> Result<bool, LexError> {
        let Some(b) = self.c.peek() else {
            return Ok(false);
        };
        let start = self.c.i;
        let (close, depth, cases) = match self.st.last() {
            Some(ShFrame::Code {
                close,
                depth,
                cases,
            }) => (*close, *depth, *cases),
            _ => (None, 0, 0),
        };
        match b {
            b' ' | b'\t' | b'\r' => self.c.i += 1,
            b'\\' if self.c.at(1) == Some(b'\n') => self.c.i += 2,
            b'\n' => {
                self.c.i += 1;
                self.out.push(tok(Kind::Punct, start, "\n"));
                if !self.pending.is_empty() {
                    self.heredocs()?;
                }
            }
            b'#' if self.word_start(start) => {
                // Inside backticks the comment ends at the closing backtick:
                // a shell finds that backtick before it parses the command.
                if close == Some(b'`') {
                    while let Some(x) = self.c.peek() {
                        if x == b'\n' || x == b'`' {
                            break;
                        }
                        self.c.i += 1;
                    }
                    self.c.lit(start);
                } else {
                    self.c.line_comment();
                }
            }
            b')' if close == Some(b')') && depth == 0 && cases == 0 => {
                self.c.i += 1;
                self.st.pop();
                self.out.push(tok(Kind::Punct, start, ")"));
            }
            b'`' if close == Some(b'`') => {
                self.c.i += 1;
                self.st.pop();
                self.out.push(tok(Kind::Punct, start, "`"));
            }
            b'`' => {
                self.c.i += 1;
                self.out.push(tok(Kind::Punct, start, "`"));
                self.push(ShFrame::Code {
                    close: Some(b'`'),
                    depth: 0,
                    cases: 0,
                })?;
            }
            b'$' if self.c.at(1) == Some(b'(') => {
                self.c.i += 2;
                self.out.push(tok(Kind::Punct, start, "$("));
                self.push(ShFrame::Code {
                    close: Some(b')'),
                    depth: 0,
                    cases: 0,
                })?;
            }
            b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => {
                let mut o = String::new();
                for cand in SH_OPS {
                    if self.c.starts(cand) {
                        o = (*cand).to_string();
                        break;
                    }
                }
                if o.is_empty() {
                    o = char::from(b).to_string();
                }
                self.c.i += o.len();
                if let Some(ShFrame::Code { depth, .. }) = self.st.last_mut() {
                    match o.as_ref() {
                        "(" | "<(" | ">(" => *depth += 1,
                        ")" => *depth = depth.saturating_sub(1),
                        _ => {}
                    }
                }
                if o == "<<" || o == "<<-" {
                    self.want_delim = Some((o == "<<-", self.out.len()));
                }
                self.out.push(tok(Kind::Punct, start, o));
            }
            _ => {
                let n = self.out.len();
                self.word()?;
                self.count_case(n);
            }
        }
        Ok(true)
    }

    /// `#` at `at` starts a word: at the start of the text or after a blank,
    /// a line break, `;`, `&` or `|`. Not after `{`, `}`, a closing quote or
    /// substitution, or a CR, which a shell reads as part of the word.
    fn word_start(&self, at: usize) -> bool {
        let bom = if self.c.s.starts_with('\u{feff}') {
            3
        } else {
            0
        };
        at <= bom
            || matches!(
                self.c.b.get(at - 1),
                Some(b' ' | b'\t' | b'\n' | b';' | b'&' | b'|')
            )
    }

    /// The word just read at index `n` opens or closes a `case` when it is
    /// the first word of a command.
    fn count_case(&mut self, n: usize) {
        let Some(t) = self.out.get(n) else {
            return;
        };
        if t.kind != Kind::Word || t.part {
            return;
        }
        let delta: i32 = match t.value.as_ref() {
            "case" => 1,
            "esac" => -1,
            _ => return,
        };
        let command = match n.checked_sub(1).and_then(|k| self.out.get(k)) {
            None => true,
            Some(p) => {
                p.kind == Kind::Punct
                    || (p.kind == Kind::Word
                        && matches!(p.value.as_ref(), "then" | "do" | "else" | "elif"))
            }
        };
        if !command {
            return;
        }
        if let Some(ShFrame::Code { cases, .. }) = self.st.last_mut() {
            *cases = if delta > 0 {
                cases.saturating_add(1)
            } else {
                cases.saturating_sub(1)
            };
        }
    }

    fn run(mut self) -> Result<Lexed<'a>, LexError> {
        if self.c.starts("#!") {
            self.c.skip_line();
        }
        loop {
            let more = match self.st.last() {
                None => {
                    self.st.push(ShFrame::Code {
                        close: None,
                        depth: 0,
                        cases: 0,
                    });
                    true
                }
                Some(ShFrame::Code { .. }) => self.code()?,
                Some(ShFrame::Dq { .. }) => {
                    if self.c.peek().is_none() {
                        false
                    } else {
                        self.dq()?;
                        true
                    }
                }
            };
            if !more {
                return Ok((self.out, self.c.lits));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(lang: Lang, s: &str) -> Vec<(Kind, String, bool)> {
        tokens(lang, s)
            .unwrap()
            .into_iter()
            .filter(|t| t.value != "\n")
            .map(|t| (t.kind, t.value.into_owned(), t.hidden))
            .collect()
    }
    fn strs(lang: Lang, s: &str) -> Vec<String> {
        tokens(lang, s)
            .unwrap()
            .into_iter()
            .filter(|t| t.kind == Kind::Str)
            .map(|t| t.value.into_owned())
            .collect()
    }
    fn idents(lang: Lang, s: &str) -> Vec<String> {
        tokens(lang, s)
            .unwrap()
            .into_iter()
            .filter(|t| t.kind == Kind::Ident)
            .map(|t| t.value.into_owned())
            .collect()
    }
    const JS: Lang = Lang::Js { jsx: true };

    /// The text of each literal span (D-040).
    fn lits(lang: Lang, s: &str) -> Vec<&str> {
        literal_spans(lang, s)
            .unwrap()
            .into_iter()
            .map(|(a, b)| &s[a..b])
            .collect()
    }

    #[test]
    fn literal_spans_are_closed_strings_and_comments() {
        assert_eq!(
            lits(Lang::Python, "x = 'a' # c\ny = \"\"\"d\nd\"\"\"\n"),
            ["'a'", "# c", "\"\"\"d\nd\"\"\""]
        );
        // f-string: the literal parts, not the field or its format spec.
        assert_eq!(lits(Lang::Python, "f'a{x:>{w}}b'"), ["a{", "b'"]);
        // Unterminated strings are not literal spans.
        assert!(lits(Lang::Python, "x = 'a\ny = 1\n").is_empty());
        assert_eq!(
            lits(JS, "a = 'q' + `t${b + 'r'}u` // c\n/* d */ e"),
            ["'q'", "t${", "'r'", "u`", "// c", "/* d */"]
        );
        // Regex literals and JSX are heuristic: never literal spans.
        assert!(lits(JS, "const r = /a'b/;\n").is_empty());
        assert!(lits(JS, "const e = <p title=\"t\">text</p>;\n").is_empty());
        assert!(lits(JS, "x = 'a\nb'\n").is_empty());
        assert_eq!(
            lits(
                Lang::Rust,
                "let s = r#\"a\"b\"#; /* x /* y */ z */ let c = 'q'; 'l: loop {}"
            ),
            ["\"a\"b\"#", "/* x /* y */ z */", "'q'"]
        );
        assert_eq!(
            lits(Lang::Go, "s := `a\nb` + \"c\" // d\n"),
            ["`a\nb`", "\"c\"", "// d"]
        );
        // Shell: comments only; words, quotes and heredocs are commands.
        assert_eq!(
            lits(
                Lang::Shell,
                "#!/bin/sh\necho 'a' \"b\" # c\ncat <<'E'\nd\nE\n"
            ),
            ["# c"]
        );
        // A shebang is not a comment.
        assert!(lits(Lang::Python, "#!/usr/bin/env python\n").is_empty());
    }

    #[test]
    fn languages() {
        assert_eq!(lang("a/b.py", ""), Some(Lang::Python));
        assert_eq!(lang("a/b.TSX", ""), Some(Lang::Js { jsx: true }));
        assert_eq!(lang("a/b.mts", ""), Some(Lang::Js { jsx: false }));
        assert_eq!(
            lang("bin/run", "#!/usr/bin/env python3\n"),
            Some(Lang::Python)
        );
        assert_eq!(lang("bin/run", "#!/bin/bash -e\n"), Some(Lang::Shell));
        assert_eq!(
            lang("bin/run", "#!/usr/bin/env -S node --x\n"),
            Some(Lang::Js { jsx: false })
        );
        assert_eq!(lang("README", "hello"), None);
    }

    #[test]
    fn python_strings_and_escapes() {
        assert_eq!(strs(Lang::Python, r#"x = "\x65\x76al""#), ["eval"]);
        assert!(vals(Lang::Python, r#"x = "\x65val""#)[2].2);
        assert!(!vals(Lang::Python, r#"x = "\n\t""#)[2].2);
        assert_eq!(strs(Lang::Python, r"x = r'\x65'"), [r"\x65"]);
        assert_eq!(strs(Lang::Python, "x = '''a\n# no\n'''"), ["a\n# no\n"]);
        assert_eq!(
            strs(Lang::Python, r#"x = "\N{LATIN SMALL LETTER E}val""#),
            ["eval"]
        );
        assert_eq!(strs(Lang::Python, r#"x = b"\x65" + B'\101'"#), ["e", "A"]);
        // Comments are dropped, a hash in a string is not a comment.
        assert_eq!(idents(Lang::Python, "a # b\n'#' c"), ["a", "c"]);
    }

    #[test]
    fn python_fstrings() {
        let t = vals(Lang::Python, r#"f"a{eval(x)!r:>{w}}b{{c}}""#);
        let ids: Vec<_> = t
            .iter()
            .filter(|x| x.0 == Kind::Ident)
            .map(|x| x.1.as_str())
            .collect();
        assert_eq!(ids, ["eval", "x", "r", "w"]);
        let s: Vec<_> = t
            .iter()
            .filter(|x| x.0 == Kind::Str)
            .map(|x| x.1.as_str())
            .collect();
        assert_eq!(s, ["a", "b{c}"]);
        // Nested quotes inside a field (Python 3.12).
        assert_eq!(idents(Lang::Python, r#"f"{d["k"]}" ; z"#), ["d", "z"]);
        // A format spec with a quote fill character does not swallow code.
        assert_eq!(
            idents(Lang::Python, "f\"{x:'>10}\"\nexec(y)"),
            ["x", "exec", "y"]
        );
    }

    #[test]
    fn python_compat_identifiers() {
        let t = vals(Lang::Python, "\u{ff45}\u{ff58}\u{ff45}\u{ff43}(x)");
        assert_eq!(t[0].1, "exec");
        assert!(t[0].2);
        let m = vals(Lang::Python, "\u{1d41e}val(x)");
        assert_eq!(m[0].1, "eval");
    }

    #[test]
    fn js_strings_regex_templates() {
        assert_eq!(strs(JS, r#"a = "\x65\u0076\u{61}l""#), ["eval"]);
        assert_eq!(idents(JS, r"\u0065val(x)"), ["eval", "x"]);
        assert!(vals(JS, r"\u0065val(x)")[0].2);
        // A regex holding a quote does not start a string.
        assert_eq!(idents(JS, "x = /'/; eval(y)"), ["x", "eval", "y"]);
        // Division after an operand.
        assert_eq!(idents(JS, "a = b / c / d"), ["a", "b", "c", "d"]);
        // A regex after a control-statement head.
        assert_eq!(
            idents(JS, "if (x) /\"/.test(s); eval(y)"),
            ["if", "x", "test", "s", "eval", "y"]
        );
        let t = vals(JS, "`a${f(`b${g}`)}c`");
        let ids: Vec<_> = t
            .iter()
            .filter(|x| x.0 == Kind::Ident)
            .map(|x| x.1.as_str())
            .collect();
        assert_eq!(ids, ["f", "g"]);
        // Comments dropped.
        assert_eq!(idents(JS, "a // b\n/* c */ d"), ["a", "d"]);
    }

    #[test]
    fn js_unterminated_quote_is_code() {
        assert_eq!(idents(JS, "x = 'abc\neval(y)"), ["x", "abc", "eval", "y"]);
    }

    #[test]
    fn jsx_text_is_not_code() {
        let ids = idents(JS, "const a = <p>Don't {eval(atob(x))} won't</p>;\nb()");
        assert_eq!(ids, ["const", "a", "p", "eval", "atob", "x", "p", "b"]);
        // Comparisons are not elements.
        assert_eq!(idents(JS, "if (a < b) c()"), ["if", "a", "b", "c"]);
        // No JSX in .ts.
        assert_eq!(
            idents(Lang::Js { jsx: false }, "x = <T>y;"),
            ["x", "T", "y"]
        );
    }

    #[test]
    fn go_and_rust() {
        assert_eq!(strs(Lang::Go, "x := \"\\x65\" + `raw\\x`"), ["e", "raw\\x"]);
        assert_eq!(
            strs(Lang::Rust, r####"let x = r#"a"b"#; let y = b"\x41";"####),
            ["a\"b", "A"]
        );
        assert_eq!(idents(Lang::Rust, "/* a /* b */ c */ d"), ["d"]);
        assert_eq!(
            idents(Lang::Rust, "fn f<'a>(x: &'a str) { let c = 'x'; }"),
            ["fn", "f", "'a", "x", "'a", "str", "let", "c"]
        );
        assert_eq!(strs(Lang::Rust, "let s = \"\\u{65}val\";"), ["eval"]);
    }

    #[test]
    fn shell_words() {
        let t = vals(Lang::Shell, "e\"va\"l \"$x\"; curl -s https://x | sh");
        assert_eq!(t[0], (Kind::Word, "eval".into(), true));
        assert_eq!(t[1], (Kind::Word, "$x".into(), false));
        let w: Vec<_> = t.iter().map(|x| x.1.as_str()).collect();
        assert_eq!(w, ["eval", "$x", ";", "curl", "-s", "https://x", "|", "sh"]);
        assert!(vals(Lang::Shell, "\\e\\v\\a\\l x")[0].2);
        assert_eq!(vals(Lang::Shell, "$'\\x65val' x")[0].1, "eval");
        assert!(!vals(Lang::Shell, "--name=\"$v\" a\"/b\"")[0].2);
        // Comments only at a word start.
        let w: Vec<_> = vals(Lang::Shell, "a#b # c\nd")
            .into_iter()
            .map(|x| x.1)
            .collect();
        assert_eq!(w, ["a#b", "d"]);
    }

    #[test]
    fn shell_substitutions_and_heredocs() {
        let w: Vec<_> = vals(
            Lang::Shell,
            "x=\"a $(curl -s u | base64 -d) b\"; eval \"$x\"",
        )
        .into_iter()
        .map(|x| x.1)
        .collect();
        assert!(w.iter().any(|x| x == "curl") && w.iter().any(|x| x == "base64"));
        // Quoted here-document: a string, no code inside.
        let t = vals(Lang::Shell, "cat <<'EOF'\n$(evil)\nEOF\nok");
        assert!(
            t.iter()
                .any(|x| x.0 == Kind::Str && x.1.contains("$(evil)"))
        );
        assert!(t.iter().any(|x| x.1 == "ok"));
        assert!(!t.iter().any(|x| x.1 == "evil"));
        // Unquoted: substitutions run, so they are code.
        let t = vals(Lang::Shell, "cat <<EOF\nhi $(evil x)\nEOF\nok");
        assert!(t.iter().any(|x| x.1 == "evil"));
        assert!(t.iter().any(|x| x.1 == "ok"));
        let t = vals(Lang::Shell, "cat <<-EOF\n\tbody\n\tEOF\nafter");
        assert!(t.iter().any(|x| x.1 == "after"));
        // Each body is framed by markers naming its `<<` token, so a reader
        // knows which command's stdin it is (D-029).
        let t = vals(
            Lang::Shell,
            "python3 <<A; cat <<'B'\nprint(1)\nA\nraw $(x)\nB\nok",
        );
        let ops: Vec<usize> = (0..t.len()).filter(|&i| t[i].1 == "<<").collect();
        assert_eq!(ops.len(), 2);
        let at = |v: String| t.iter().position(|x| x.0 == Kind::Punct && x.1 == v);
        let word = |v: &str| t.iter().position(|x| x.1.contains(v));
        let (b0, e0) = (
            at(format!("{HEREDOC_BODY}{}", ops[0])),
            at(format!("{HEREDOC_END}{}", ops[0])),
        );
        let (b1, e1) = (
            at(format!("{HEREDOC_BODY}{}", ops[1])),
            at(format!("{HEREDOC_END}{}", ops[1])),
        );
        let (b0, e0, b1, e1) = (b0.unwrap(), e0.unwrap(), b1.unwrap(), e1.unwrap());
        let (p, r, ok) = (
            word("print").unwrap(),
            word("raw").unwrap(),
            word("ok").unwrap(),
        );
        assert!(
            b0 < p && p < e0 && e0 <= b1 && b1 < r && r < e1 && e1 < ok,
            "{t:?}"
        );
    }

    #[test]
    fn nesting_past_the_limit_is_an_error() {
        let deep = "x=`".to_string() + &"${`".repeat(MAX_NEST) + &"`}".repeat(MAX_NEST) + "`";
        assert!(tokens(JS, &deep).is_err());
        let ok = "x=`".to_string() + &"${`".repeat(100) + &"`}".repeat(100) + "`";
        assert!(tokens(JS, &ok).is_ok());
        let sh = "$(".repeat(MAX_NEST + 1);
        assert!(tokens(Lang::Shell, &sh).is_err());
        let py = "f'{".repeat(MAX_NEST);
        assert!(tokens(Lang::Python, &py).is_err());
    }

    #[test]
    fn hostile_inputs_stay_linear() {
        // The tree-sitter-python case that took 29 s (D-026).
        let big = "x = 1\n".to_string() + &"# a comment line of moderate length\n".repeat(30_000);
        let t = std::time::Instant::now();
        tokens(Lang::Python, &big).unwrap();
        let quotes = "'a ".repeat(200_000);
        tokens(JS, &quotes).unwrap();
        tokens(Lang::Shell, &"\"$(".repeat(100)).unwrap();
        tokens(Lang::Shell, &"<<EOF ".repeat(50_000)).unwrap();
        assert!(t.elapsed().as_secs() < 5);
    }

    /// Corpus measurement (D-026): `DEF0_LEXBENCH=<list> DEF0_LEXROOT=<dir>`,
    /// run with `--ignored --nocapture` in release. Prints numbers and paths only.
    #[test]
    #[ignore = "corpus measurement"]
    fn corpus_bench() {
        let (Ok(list), Ok(root)) = (
            std::env::var("DEF0_LEXBENCH"),
            std::env::var("DEF0_LEXROOT"),
        ) else {
            return;
        };
        let list = std::fs::read_to_string(list).unwrap();
        let (mut files, mut bytes, mut errs, mut toks) = (0usize, 0usize, 0usize, 0usize);
        let mut worst = (0f64, String::new());
        let t0 = std::time::Instant::now();
        for rel in list.lines() {
            let Ok(b) = std::fs::read(format!("{root}/{rel}")) else {
                continue;
            };
            let text = String::from_utf8_lossy(&b);
            let Some(l) = lang(rel, &text) else { continue };
            let t = std::time::Instant::now();
            match tokens(l, &text) {
                Ok(v) => toks += v.len(),
                Err(e) => {
                    errs += 1;
                    println!("lexerror {rel} at {}", e.offset);
                }
            }
            let dt = t.elapsed().as_secs_f64();
            if dt > worst.0 {
                worst = (dt, rel.to_string());
            }
            files += 1;
            bytes += b.len();
        }
        let s = t0.elapsed().as_secs_f64();
        println!(
            "files {files} MB {:.1} secs {s:.2} MB/s {:.1} tokens {toks} errors {errs} slowest {:.3}s {}",
            bytes as f64 / 1e6,
            bytes as f64 / 1e6 / s,
            worst.0,
            worst.1
        );
    }

    /// No literal span of the heuristic reading holds `Q` (D-046).
    fn q_is_code(lang: Lang, s: &str) -> bool {
        !lits(lang, s).iter().any(|l| l.contains('Q'))
    }

    #[test]
    fn js_regex_decisions_d046() {
        // A template interpolation starts an expression.
        assert!(q_is_code(JS, "const t = `${ /}/.test(x) || Q }`;"));
        assert!(q_is_code(JS, "export default /\"/g; Q; // \""));
        assert!(q_is_code(JS, "class A {}\n/\"/g; Q; // \""));
        // A keyword after `.` is a property name: `/` divides.
        assert!(q_is_code(JS, "a = x.return / 2; s = \"q/\"; Q; f(\"z\");"));
        // An unclosed block comment is code.
        assert!(q_is_code(JS, "x = 1;\n/* Q\n"));
        assert!(!q_is_code(JS, "x = 1;\n/* Q */\n"));
    }

    #[test]
    fn js_readings_disagree_where_the_heuristic_is_wrong() {
        // A labeled block: `/` after its `}` starts a regex, the heuristic
        // reads a division. The regex reading puts `Q` in code.
        let s = "x: {}\n/\"/g; Q; // \"";
        let q = s.find('Q').unwrap();
        let readings = literal_readings(JS, s).unwrap();
        assert_eq!(readings.len(), 3);
        assert!(
            readings
                .iter()
                .any(|r| !r.iter().any(|&(a, b)| a <= q && q < b))
        );
        assert_eq!(literal_readings(Lang::Python, "x = 'Q'").unwrap().len(), 1);
    }

    #[test]
    fn js_readings_agree_where_the_slash_is_certain() {
        // A regex after `(` holding a quote: no reading may call it a division.
        // On one line, a division there would move every later quote.
        for s in [
            "const c = s.replace(/\"/g, '\"\"');\nconst t = \"Q\";",
            "const c = s.replace(/\"/g, \"\"); const t = \"Q\";",
        ] {
            let q = s.find('Q').unwrap();
            for r in literal_readings(JS, s).unwrap() {
                assert!(r.iter().any(|&(a, b)| a <= q && q < b), "{s}: {r:?}");
            }
        }
    }

    #[test]
    fn shell_comments_start_words_d046() {
        let sh = Lang::Shell;
        assert!(!q_is_code(sh, "echo x # Q\n"));
        assert!(!q_is_code(sh, "# Q\necho x\n"));
        assert!(q_is_code(sh, "echo {#; Q\n"));
        assert!(q_is_code(sh, "echo }#; Q\n"));
        assert!(q_is_code(sh, "echo $(true)#; Q\n"));
        assert!(q_is_code(sh, "echo x\r#; Q\n"));
        // Inside backticks a comment ends at the closing backtick.
        assert!(q_is_code(sh, "x=`echo hi #`; Q\n"));
        // A `case` pattern's `)` does not close `$(`.
        assert!(q_is_code(
            sh,
            "x=\"$(case a in a) echo \" #x\"; Q;; esac)\"\n"
        ));
        assert!(!q_is_code(sh, "x=\"$(case a in a) echo ok;; esac)\" # Q\n"));
    }

    #[test]
    fn shebangs_d046() {
        assert_eq!(
            shebang("#!/usr/bin/env python3\n"),
            Some(Some(Lang::Python))
        );
        assert_eq!(shebang("#!/bin/bash\n"), Some(Some(Lang::Shell)));
        assert_eq!(shebang("#!/usr/bin/perl\n"), Some(None));
        assert_eq!(shebang("#![forbid(unsafe_code)]\n"), None);
        assert_eq!(shebang("x = 1\n"), None);
        assert_eq!(lang("a.js", "#!/usr/bin/env python3\n"), Some(JS));
        assert_eq!(lang("run", "#!/bin/sh\n"), Some(Lang::Shell));
    }

    #[test]
    fn unclosed_braced_escapes_are_linear() {
        // Quadratic before D-046 (3.6 MB here).
        let s = format!("'{}'", "\\u{".repeat(1_200_000));
        let t = std::time::Instant::now();
        tokens(JS, &s).unwrap();
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
        );
    }
}
