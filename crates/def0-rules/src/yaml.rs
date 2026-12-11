//! A YAML document tree for the structural rules of EPIC 4 (compose files,
//! GitHub Actions), built from `saphyr-parser` events (D-024).
//!
//! The tree is built without recursion. Aliases are expanded by copying the
//! anchored node, and every copied node counts against [`MAX_NODES`], so an
//! alias bomb is an error and never a hang. Nesting deeper than [`MAX_DEPTH`]
//! is an error too. Every scalar is kept as its text: tags are ignored, so
//! `on`, `yes` and `true` stay the words they are written as.

use std::collections::HashMap;

use saphyr_parser::{Event, Parser};

/// Nodes in one file after alias expansion; past it the file is not judged (ERROR).
pub(crate) const MAX_NODES: usize = 200_000;
/// Scalar bytes in one file after alias expansion; past it the file is not
/// judged (ERROR). Nodes alone do not bound memory: one long scalar is one
/// node, and every alias to it is a full copy.
pub(crate) const MAX_BYTES: usize = 32 * 1024 * 1024;
/// Nesting of sequences and mappings; past it the file is not judged (ERROR).
pub(crate) const MAX_DEPTH: usize = 128;

#[derive(Clone, Debug)]
pub(crate) enum Value {
    Str(String),
    Seq(Vec<Node>),
    Map(Vec<(Node, Node)>),
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub(crate) value: Value,
    /// 1-based line where the node starts.
    pub(crate) line: u32,
    /// Nodes in this subtree, itself included.
    size: usize,
    /// Scalar bytes in this subtree.
    bytes: usize,
}

/// Why a document was not turned into a tree. `line` is 0 when unknown.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct YamlError {
    pub(crate) line: u32,
}

fn err(line: usize) -> YamlError {
    YamlError {
        line: u32::try_from(line).unwrap_or(0),
    }
}

enum Open {
    Seq(Vec<Node>, u32, usize),
    /// Entries, a key waiting for its value, line, anchor.
    Map(Vec<(Node, Node)>, Option<Node>, u32, usize),
}

/// Every document of `text`, in order.
pub(crate) fn parse(text: &str) -> Result<Vec<Node>, YamlError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut docs = Vec::new();
    let mut stack: Vec<Open> = Vec::new();
    let mut anchors: HashMap<usize, Node> = HashMap::new();
    let mut total = 0usize;
    let mut total_bytes = 0usize;
    for ev in Parser::new_from_str(text) {
        let (ev, span) = ev.map_err(|e| err(e.marker().line()))?;
        let line = u32::try_from(span.start.line()).unwrap_or(0);
        let done: (Node, usize) = match ev {
            Event::SequenceStart(anchor, _) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(err(span.start.line()));
                }
                stack.push(Open::Seq(Vec::new(), line, anchor));
                continue;
            }
            Event::MappingStart(anchor, _) => {
                if stack.len() >= MAX_DEPTH {
                    return Err(err(span.start.line()));
                }
                stack.push(Open::Map(Vec::new(), None, line, anchor));
                continue;
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Open::Seq(items, l, anchor)) => {
                    let size = 1 + items.iter().map(|n| n.size).sum::<usize>();
                    let bytes = items.iter().map(|n| n.bytes).sum::<usize>();
                    (
                        Node {
                            value: Value::Seq(items),
                            line: l,
                            size,
                            bytes,
                        },
                        anchor,
                    )
                }
                _ => return Err(err(span.start.line())),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Open::Map(entries, None, l, anchor)) => {
                    let size = 1 + entries.iter().map(|(k, v)| k.size + v.size).sum::<usize>();
                    let bytes = entries
                        .iter()
                        .map(|(k, v)| k.bytes + v.bytes)
                        .sum::<usize>();
                    (
                        Node {
                            value: Value::Map(entries),
                            line: l,
                            size,
                            bytes,
                        },
                        anchor,
                    )
                }
                _ => return Err(err(span.start.line())),
            },
            Event::Scalar(s, _, anchor, _) => {
                let bytes = s.len();
                total_bytes = total_bytes.saturating_add(bytes);
                if total_bytes > MAX_BYTES {
                    return Err(err(span.start.line()));
                }
                (
                    Node {
                        value: Value::Str(s.into_owned()),
                        line,
                        size: 1,
                        bytes,
                    },
                    anchor,
                )
            }
            Event::Alias(id) => {
                let Some(n) = anchors.get(&id) else {
                    return Err(err(span.start.line()));
                };
                // The copy is as large as the anchored node: count it all.
                total = total.saturating_add(n.size);
                total_bytes = total_bytes.saturating_add(n.bytes);
                if total > MAX_NODES || total_bytes > MAX_BYTES {
                    return Err(err(span.start.line()));
                }
                (n.clone(), 0)
            }
            Event::DocumentStart(_) => {
                // Anchors do not cross documents.
                anchors.clear();
                continue;
            }
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => continue,
        };
        let (node, anchor) = done;
        total = total.saturating_add(1);
        if total > MAX_NODES {
            return Err(err(span.start.line()));
        }
        if anchor != 0 {
            anchors.insert(anchor, node.clone());
        }
        match stack.last_mut() {
            None => docs.push(node),
            Some(Open::Seq(items, ..)) => items.push(node),
            Some(Open::Map(entries, pending, ..)) => match pending.take() {
                None => *pending = Some(node),
                Some(k) => entries.push((k, node)),
            },
        }
    }
    if !stack.is_empty() {
        return Err(err(0));
    }
    Ok(docs)
}

impl Node {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match &self.value {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn items(&self) -> &[Node] {
        match &self.value {
            Value::Seq(items) => items,
            _ => &[],
        }
    }

    /// Key and value of every entry of a mapping, those a `<<` merge brings
    /// in included (whether the reader honours merges or not, D-024).
    pub(crate) fn entries(&self) -> Vec<(&Node, &Node)> {
        let mut out = Vec::new();
        let mut todo: Vec<&Node> = vec![self];
        while let Some(n) = todo.pop() {
            let Value::Map(entries) = &n.value else {
                continue;
            };
            for (k, v) in entries {
                if k.as_str() == Some("<<") {
                    match &v.value {
                        Value::Map(_) => todo.push(v),
                        Value::Seq(items) => todo.extend(items.iter()),
                        Value::Str(_) => out.push((k, v)),
                    }
                } else {
                    out.push((k, v));
                }
            }
        }
        out
    }

    /// Every value whose key is `key`, compared ignoring ASCII case: a
    /// duplicate key is judged in each of its values.
    pub(crate) fn get(&self, key: &str) -> Vec<&Node> {
        self.entries()
            .into_iter()
            .filter(|(k, _)| k.as_str().is_some_and(|s| s.eq_ignore_ascii_case(key)))
            .map(|(_, v)| v)
            .collect()
    }

    /// Text of every scalar in the subtree, keys included, with its line.
    pub(crate) fn scalars(&self) -> Vec<(&str, u32)> {
        let mut out = Vec::new();
        let mut todo: Vec<&Node> = vec![self];
        while let Some(n) = todo.pop() {
            match &n.value {
                Value::Str(s) => out.push((s.as_str(), n.line)),
                Value::Seq(items) => todo.extend(items.iter()),
                Value::Map(entries) => {
                    for (k, v) in entries {
                        todo.push(k);
                        todo.push(v);
                    }
                }
            }
        }
        out
    }
}

/// A YAML scalar a reader takes as true.
pub(crate) fn truthy(n: &Node) -> bool {
    n.as_str().is_some_and(|s| {
        ["true", "yes", "on", "y"]
            .iter()
            .any(|t| s.trim().eq_ignore_ascii_case(t))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(t: &str) -> Node {
        parse(t).unwrap().remove(0)
    }

    #[test]
    fn builds_maps_and_lines() {
        let d = one("a: 1\nb:\n  - x\n  - y: z\n");
        assert_eq!(d.get("A")[0].as_str(), Some("1"));
        let b = d.get("b")[0];
        assert_eq!(b.items().len(), 2);
        assert_eq!(b.items()[1].get("y")[0].line, 4);
    }

    #[test]
    fn follows_aliases_and_merges() {
        let d = one("x: &a {k: v}\ny: *a\nz:\n  <<: *a\n  o: p\n");
        assert_eq!(d.get("y")[0].get("k")[0].as_str(), Some("v"));
        assert_eq!(d.get("z")[0].get("k")[0].as_str(), Some("v"));
        assert_eq!(d.get("z")[0].get("o")[0].as_str(), Some("p"));
    }

    #[test]
    fn duplicate_keys_are_all_seen() {
        let d = one("run: a\nrun: b\n");
        assert_eq!(d.get("run").len(), 2);
    }

    #[test]
    fn alias_bomb_is_an_error() {
        // 1.1 million nodes once expanded: past the budget, yet small enough
        // that the break-test (budget removed) does not exhaust memory.
        let mut t = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..6 {
            let p = i - 1;
            t.push_str(&format!(
                "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"
            ));
        }
        assert!(parse(&t).is_err());
    }

    #[test]
    fn long_scalar_aliases_are_an_error() {
        // 64 copies of a 1 MiB scalar: few nodes, too many bytes.
        let big = "x".repeat(1024 * 1024);
        let refs = vec!["*a"; 64].join(", ");
        let t = format!("a: &a {big}\nb: [{refs}]\n");
        assert!(parse(&t).is_err());
        let ok = format!("a: &a {big}\nb: [*a, *a]\n");
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn deep_nesting_is_an_error() {
        // Valid YAML, so only def0's own limit can refuse it.
        let flow = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(parse(&flow).is_err());
        let block: String = (0..=MAX_DEPTH)
            .map(|i| format!("{}k:\n", "  ".repeat(i)))
            .collect::<String>()
            + &"  ".repeat(MAX_DEPTH + 1)
            + "k: v\n";
        assert!(parse(&block).is_err());
        let ok = format!("{}{}", "[".repeat(10), "]".repeat(10));
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn broken_yaml_is_an_error() {
        assert!(parse("a: [b\n").is_err());
        assert!(parse("a: *nope\n").is_err());
    }
}
