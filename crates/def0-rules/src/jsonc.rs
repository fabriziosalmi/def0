//! JSON with comments and trailing commas, as VS Code reads `.vscode/*.json`.
//! Comments and trailing commas are removed outside strings, then the result
//! is parsed by `serde_json`, which also decodes `\uXXXX` escapes, so an
//! escaped `"folderOpen"` is seen as what VS Code sees.

use serde_json::Value;

/// Parses JSONC. `None` means the document is not valid JSONC.
#[must_use]
pub fn parse(text: &str) -> Option<Value> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let stripped = strip_comments(text)?;
    let cleaned = strip_trailing_commas(&stripped);
    // VS Code reads an empty or comment-only settings or tasks file as no settings.
    if cleaned.trim().is_empty() {
        return Some(Value::Null);
    }
    serde_json::from_str(&cleaned).ok()
}

fn strip_comments(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let mut in_string = false;
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c);
            if c == b'\\' {
                if let Some(&next) = b.get(i + 1) {
                    out.push(next);
                    i += 1;
                }
            } else if c == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match (c, b.get(i + 1)) {
            (b'"', _) => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            (b'/', Some(b'/')) => {
                // VS Code's scanner ends a line comment at CR as well as LF.
                while i < b.len() && b[i] != b'\n' && b[i] != b'\r' {
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                let end = text.get(i + 2..)?.find("*/")?;
                // Keep a space so tokens on both sides stay apart.
                out.push(b' ');
                i += 2 + end + 2;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn strip_trailing_commas(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut in_string = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c);
            if c == b'\\' {
                if let Some(&next) = b.get(i + 1) {
                    out.push(next);
                    i += 1;
                }
            } else if c == b'"' {
                in_string = false;
            }
        } else if c == b'"' {
            in_string = true;
            out.push(c);
        } else if c == b',' {
            let next = b[i + 1..].iter().find(|x| !x.is_ascii_whitespace());
            if !matches!(next, Some(b'}' | b']')) {
                out.push(c);
            }
        } else {
            out.push(c);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Most bytes of dotted keys [`any_key`] examines before it gives up: a small
/// file with one long key over many array elements would otherwise cost
/// memory and time proportional to their product.
pub const KEY_BUDGET: usize = 16 * 1024 * 1024;

/// Whether any key, as the dotted path of nested object keys (arrays add no
/// component), satisfies `pred`. `None` when the walk exceeds [`KEY_BUDGET`].
#[must_use]
pub fn any_key(v: &Value, pred: &dyn Fn(&str) -> bool) -> Option<bool> {
    fn walk(
        v: &Value,
        buf: &mut String,
        spent: &mut usize,
        pred: &dyn Fn(&str) -> bool,
    ) -> Option<bool> {
        match v {
            Value::Object(map) => {
                for (k, child) in map {
                    let len = buf.len();
                    if !buf.is_empty() {
                        buf.push('.');
                    }
                    buf.push_str(k);
                    *spent = spent.saturating_add(buf.len());
                    if *spent > KEY_BUDGET {
                        return None;
                    }
                    if pred(buf) || walk(child, buf, spent, pred)? {
                        return Some(true);
                    }
                    buf.truncate(len);
                }
            }
            Value::Array(items) => {
                for item in items {
                    if walk(item, buf, spent, pred)? {
                        return Some(true);
                    }
                }
            }
            _ => {}
        }
        Some(false)
    }
    walk(v, &mut String::new(), &mut 0, pred)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comments_and_trailing_commas() {
        let v = parse(
            "\u{feff}{\n // line comment with \"quotes\"\n \"a\": \"x // not a comment\", /* block */ \"b\": [1, 2,],\n}",
        )
        .unwrap();
        assert_eq!(v["a"], "x // not a comment");
        assert_eq!(v["b"][1], 2);
    }

    #[test]
    fn decodes_escapes() {
        let v = parse("{\"run\\u004fn\": \"folder\\u004Fpen\"}").unwrap();
        assert_eq!(v["runOn"], "folderOpen");
    }

    #[test]
    fn line_comment_ends_at_cr() {
        let v = parse("{//c\r\"a\": 1}").unwrap();
        assert_eq!(v["a"], 1);
    }

    #[test]
    fn empty_and_comment_only_are_no_settings() {
        assert_eq!(parse(""), Some(Value::Null));
        assert_eq!(parse("  // nothing\n/* here */\n"), Some(Value::Null));
    }

    #[test]
    fn rejects_broken_documents() {
        assert!(parse("{\"a\": 1 /* unterminated").is_none());
        assert!(parse("{\"a\": }").is_none());
        assert!(parse(&"[".repeat(1000)).is_none());
    }

    #[test]
    fn walks_dotted_keys() {
        let v = parse(r#"{"x": {"y": [{"z": 1}]}, "w": 2}"#).unwrap();
        assert_eq!(any_key(&v, &|k| k == "x.y.z"), Some(true));
        assert_eq!(any_key(&v, &|k| k == "y.z"), Some(false));
    }

    #[test]
    fn key_walk_has_a_budget() {
        let long = "k".repeat(200_000);
        let doc = format!("{{\"{long}\": [{}]}}", vec!["{\"x\":0}"; 200].join(","));
        let v = parse(&doc).unwrap();
        assert_eq!(any_key(&v, &|_| false), None);
    }
}
