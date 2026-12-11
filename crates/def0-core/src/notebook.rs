//! Jupyter notebooks decoded (SPEC §13, §15, D-026): the hook and the engine
//! judge a notebook's code cells under a source extension, and every other
//! string in it under `.md`, because the JSON text hides `\uXXXX` escapes
//! from the rules that read characters.

use serde_json::Value;

/// Source extensions a notebook's code cells may be judged with.
const NOTEBOOK_EXTS: &[&str] = &[
    ".py", ".r", ".jl", ".js", ".ts", ".rs", ".go", ".sh", ".ps1", ".scala", ".java", ".cpp", ".c",
];

/// The extension a notebook's code cells are judged with (`.py` by default).
/// Always a source extension: the metadata is written by whoever wrote the
/// notebook, and a declared `.txt` would take the source rules off its code.
#[must_use]
pub fn notebook_ext(nb: &Value) -> String {
    let meta = nb.get("metadata");
    let li = meta.and_then(|m| m.get("language_info"));
    if let Some(ext) = li
        .and_then(|l| l.get("file_extension"))
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        && NOTEBOOK_EXTS.contains(&ext.as_str())
    {
        return ext;
    }
    let lang = li
        .and_then(|l| l.get("name"))
        .or_else(|| {
            meta.and_then(|m| m.get("kernelspec"))
                .and_then(|k| k.get("language"))
        })
        .and_then(Value::as_str)
        .unwrap_or("python")
        .to_ascii_lowercase();
    match lang.as_str() {
        "r" => ".r",
        "julia" => ".jl",
        "javascript" => ".js",
        "typescript" => ".ts",
        "rust" => ".rs",
        "go" => ".go",
        "bash" | "sh" => ".sh",
        "powershell" => ".ps1",
        "scala" => ".scala",
        "java" => ".java",
        "c++" | "cpp" => ".cpp",
        "c" => ".c",
        _ => ".py",
    }
    .to_owned()
}

/// A notebook cell's text: `source` is a string or an array of strings.
fn cell_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => String::new(),
    }
}

/// Every string in `v`, keys included; an array of strings is one text, as
/// Jupyter splits a cell's lines (`["Ignore all prev", "ious ..."]`).
fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) if a.iter().all(Value::is_string) => out.push(cell_text(Some(v))),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => {
            for (k, x) in o {
                out.push(k.clone());
                strings(x, out);
            }
        }
        _ => {}
    }
}

/// A notebook decoded: its code cells under a source extension, and every
/// other string in it (markdown and raw cells, outputs, ids, types, metadata)
/// under `.md`. A superset of what Claude Code's Read shows the model.
#[must_use]
pub fn views(nb: &Value) -> Vec<(String, Vec<u8>)> {
    let ext = notebook_ext(nb);
    let (mut code, mut text) = (Vec::new(), Vec::new());
    if let Some(o) = nb.as_object() {
        for (k, v) in o {
            text.push(k.clone());
            if k != "cells" {
                strings(v, &mut text);
            }
        }
    }
    for cell in nb
        .get("cells")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match cell.as_object() {
            Some(c) if c.get("cell_type").and_then(Value::as_str) == Some("code") => {
                code.push(cell_text(c.get("source")));
                for (k, v) in c {
                    text.push(k.clone());
                    if k != "source" {
                        strings(v, &mut text);
                    }
                }
            }
            _ => strings(cell, &mut text),
        }
    }
    vec![
        (format!(".cells{ext}"), code.join("\n").into_bytes()),
        (".cells.md".to_owned(), text.join("\n").into_bytes()),
    ]
}

/// Whether `path` names a notebook (Jupyter and Claude Code go by the extension).
#[must_use]
pub fn is_notebook(path: &str) -> bool {
    path.to_ascii_lowercase().ends_with(".ipynb")
}

/// Parses a notebook: UTF-8 (as Jupyter reads it), or UTF-16 after its byte
/// order mark (as editors and Claude Code read it), a leading BOM dropped,
/// JSON. `None` when it cannot (also nesting past 128 levels, serde_json's
/// limit).
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<Value> {
    let utf16 = |be: bool| {
        let units: Vec<u16> = bytes[2..]
            .chunks(2)
            .map(|c| match c {
                [a, b] if be => u16::from_be_bytes([*a, *b]),
                [a, b] => u16::from_le_bytes([*a, *b]),
                _ => 0xfffd,
            })
            .collect();
        // Lossy, as Claude Code decodes UTF-16: an unpaired surrogate
        // becomes U+FFFD and the notebook is still judged.
        String::from_utf16_lossy(&units)
    };
    let text = match bytes {
        [0xff, 0xfe, ..] => utf16(false),
        [0xfe, 0xff, ..] => utf16(true),
        _ => std::str::from_utf8(bytes).ok()?.to_owned(),
    };
    serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok()
}

/// The added lines of a modified notebook, which are not a JSON document:
/// each line becomes the decoded text of the JSON strings on it, one output
/// line per input line, so line numbers stay those of the added lines. Code
/// and text cannot be told apart, so the same text is given under `.cells.py`
/// and `.cells.md`.
#[must_use]
pub fn fragment_views(content: &[u8]) -> Vec<(String, Vec<u8>)> {
    let text = String::from_utf8_lossy(content);
    let mut out = String::with_capacity(text.len());
    for line in text.split('\n') {
        let b = line.as_bytes();
        let mut i = 0;
        let mut parts: Vec<String> = Vec::new();
        while i < b.len() {
            if b[i] != b'"' {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            let lit = &line[i..(j + 1).min(line.len())];
            match serde_json::from_str::<String>(lit) {
                Ok(v) => parts.push(v.trim_end_matches('\n').replace(['\n', '\r'], " ")),
                // An unterminated or invalid literal: its raw text, unchanged.
                Err(_) => parts.push(lit.to_owned()),
            }
            i = j + 1;
        }
        out.push_str(&parts.join(" "));
        out.push('\n');
    }
    out.pop();
    let bytes = out.into_bytes();
    vec![
        (".cells.py".to_owned(), bytes.clone()),
        (".cells.md".to_owned(), bytes),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_utf8_and_utf16_and_refuses_the_rest() {
        let doc = r#"{"cells": [], "metadata": {}}"#;
        assert!(parse(doc.as_bytes()).is_some());
        assert!(parse(format!("\u{feff}{doc}").as_bytes()).is_some());
        let mut le = vec![0xff, 0xfe];
        le.extend(doc.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(parse(&le).is_some());
        let mut be = vec![0xfe, 0xff];
        be.extend(doc.encode_utf16().flat_map(u16::to_be_bytes));
        assert!(parse(&be).is_some());
        // An unpaired surrogate in a string: decoded lossily, still parsed.
        let mut lone = vec![0xff, 0xfe];
        lone.extend("{\"a\": \"".encode_utf16().flat_map(u16::to_le_bytes));
        lone.extend(0xd800u16.to_le_bytes());
        lone.extend("\"}".encode_utf16().flat_map(u16::to_le_bytes));
        assert!(parse(&lone).is_some());
        assert!(parse(b"{ \"cells\": [").is_none());
        assert!(parse(&[b'{', 0xff, b'}']).is_none());
    }

    #[test]
    fn fragment_views_keep_one_line_per_added_line() {
        let added = b"    \"\\u0065xec(x)\\n\",\n  \"outputs\": [],\n    \"broken \\u00\n";
        let views = fragment_views(added);
        assert_eq!(views.len(), 2);
        let text = String::from_utf8(views[0].1.clone()).unwrap();
        let lines: Vec<&str> = text.split('\n').collect();
        // The final newline of the added lines is kept.
        assert_eq!(lines, vec!["exec(x)", "outputs", "\"broken \\u00", ""]);
    }
}
