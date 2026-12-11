//! Strict parser for the git-config syntax used by `.gitmodules`.
//! Anything it does not understand is an error, never a skipped line.

/// One `key = value` entry with its section, subsection and line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub section: String,
    pub subsection: Option<String>,
    /// Lowercased key.
    pub key: String,
    /// `None` for a bare key (boolean true).
    pub value: Option<String>,
    pub line: u32,
}

fn parse_header(line: &str) -> Option<(String, Option<String>)> {
    let inner = line.strip_prefix('[')?;
    let end = inner.rfind(']')?;
    let rest = inner[end + 1..].trim();
    if !(rest.is_empty() || rest.starts_with('#') || rest.starts_with(';')) {
        return None;
    }
    let inner = &inner[..end];
    match inner.split_once(' ') {
        Some((name, sub)) => {
            let sub = sub.trim();
            let body = sub.strip_prefix('"')?.strip_suffix('"')?;
            let mut out = String::new();
            let mut chars = body.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => out.push(chars.next()?),
                    '"' => return None,
                    _ => out.push(c),
                }
            }
            valid_name(name).then(|| (name.to_ascii_lowercase(), Some(out)))
        }
        None => match inner.split_once('.') {
            // Legacy [section.subsection] syntax.
            Some((name, sub)) => {
                valid_name(name).then(|| (name.to_ascii_lowercase(), Some(sub.to_owned())))
            }
            None => valid_name(inner).then(|| (inner.to_ascii_lowercase(), None)),
        },
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Parses a value: quotes, escapes, inline comments. `None` when malformed.
fn parse_value(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim_start().chars().peekable();
    let mut pending_space = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' => {
                out.push_str(&pending_space);
                pending_space.clear();
                out.push(match chars.next()? {
                    'n' => '\n',
                    't' => '\t',
                    'b' => '\u{8}',
                    '\\' => '\\',
                    '"' => '"',
                    _ => return None,
                });
            }
            '#' | ';' if !in_quotes => break,
            ' ' | '\t' if !in_quotes => pending_space.push(c),
            _ => {
                out.push_str(&pending_space);
                pending_space.clear();
                out.push(c);
            }
        }
    }
    (!in_quotes).then_some(out)
}

/// Parses a git-config document.
///
/// # Errors
/// Returns the 1-based line of the first line it cannot parse.
pub fn parse(text: &str) -> Result<Vec<Entry>, u32> {
    // git skips a UTF-8 BOM at the start of a config file.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut entries = Vec::new();
    let mut section: Option<(String, Option<String>)> = None;
    let mut lines = text.lines().enumerate().peekable();
    while let Some((i, raw)) = lines.next() {
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let mut line = raw.trim().to_owned();
        // Line continuation.
        while line.ends_with('\\') && !line.ends_with("\\\\") {
            line.pop();
            let Some((_, next)) = lines.next() else {
                return Err(n);
            };
            line.push_str(next.trim());
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            section = Some(parse_header(&line).ok_or(n)?);
            continue;
        }
        let Some((name, sub)) = &section else {
            return Err(n);
        };
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), Some(parse_value(v).ok_or(n)?)),
            None => (line.as_str(), None),
        };
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(n);
        }
        entries.push(Entry {
            section: name.clone(),
            subsection: sub.clone(),
            key: key.to_ascii_lowercase(),
            value,
            line: n,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gitmodules() {
        let e = parse(
            "# c\n[submodule \"lib/a\"]\n\tpath = lib/a\n\turl = \"https://x/a.git\" ; c\n\tShallow\n[submodule.b]\n url=b\n",
        )
        .unwrap();
        assert_eq!(e.len(), 4);
        assert_eq!(e[0].subsection.as_deref(), Some("lib/a"));
        assert_eq!(e[1].value.as_deref(), Some("https://x/a.git"));
        assert_eq!(
            (e[2].key.as_str(), e[2].value.as_deref()),
            ("shallow", None)
        );
        assert_eq!(e[3].subsection.as_deref(), Some("b"));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse("url = x\n"), Err(1));
        assert_eq!(parse("[submodule \"a]\n"), Err(1));
        assert_eq!(parse("[s]\nurl = \"open\n"), Err(2));
        assert_eq!(parse("[s]\nbad key = 1\n"), Err(2));
        assert_eq!(parse("[s]\nurl = a\\q\n"), Err(2));
    }
}
