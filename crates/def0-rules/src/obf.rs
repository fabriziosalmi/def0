//! Obfuscation and network behaviour in source code, EPIC 3 (SPEC §14,
//! D-026). One lexer pass and one analysis per file (`code::analyze`) feed:
//! D0-OBF-001 (FLAG) a long encoded blob in a string;
//! D0-OBF-002 (FLAG) obfuscator output or a dynamic lookup of a code-running name;
//! D0-OBF-003 (BLOCK) decoded data reaches code execution;
//! D0-OBF-004 (BLOCK) the name of a code-running function, module or command
//! spelled so a reader cannot see it;
//! D0-NET-001 (BLOCK) downloaded data reaches code execution in a program,
//! or a shell is wired to a network connection;
//! D0-NET-002 (FLAG) an exfiltration service or a raw public IPv4 in `/dev/tcp`;
//! D0-NET-003 (FLAG) a credential file or the whole environment reaches a send;
//! D0-NET-004 (FLAG) a shell script runs what it downloads;
//! D0-OBF-005 (BLOCK) decoded or downloaded data from another file of the
//! scan reaches code execution through an import (Python, JavaScript).

use std::collections::{HashMap, HashSet};

use def0_core::engine::{FileInput, Rule, ScanState};
use def0_core::{ErrorKind, Finding, Level, RuleId, SafePath, ScanError};

use crate::code::{self, Signals};
use crate::text::{decode, line_of};
use crate::{hit, lex};

const BLOB: RuleId = RuleId::from_static("D0-OBF-001");
const OBFUSCATOR: RuleId = RuleId::from_static("D0-OBF-002");
const EXEC_DECODED: RuleId = RuleId::from_static("D0-OBF-003");
const HIDDEN_NAME: RuleId = RuleId::from_static("D0-OBF-004");
const EXEC_DOWNLOADED: RuleId = RuleId::from_static("D0-NET-001");
const ENDPOINT: RuleId = RuleId::from_static("D0-NET-002");
const SEND_CRED: RuleId = RuleId::from_static("D0-NET-003");
const SHELL_DOWNLOAD: RuleId = RuleId::from_static("D0-NET-004");
const CROSS_FILE: RuleId = RuleId::from_static("D0-OBF-005");

const BLOB_MSG: &str = "A string holds a long base64 or hex blob that is not a known media format. Check what it decodes to and where it is used.";
const OBFUSCATOR_MSG: &str = "The code carries obfuscator output (javascript-obfuscator names, a packer, JSFuck, PyArmor, many escaped strings, hidden identifiers) or looks up a code-running name by string. Review it before running it.";
const EXEC_DECODED_MSG: &str = "Decoded or decompressed data reaches code execution (eval, exec, Function, a shell). This is how hidden payloads run. Do not run this code.";
const HIDDEN_NAME_MSG: &str = "The name of a code-running function, module or command is built at run time (concatenated, reversed, decoded, escaped) so a reader cannot see it. Do not run this code.";
const EXEC_DOWNLOADED_MSG: &str = "Data from the network reaches code execution in a program, or a shell is wired to a network connection (a reverse shell). Do not run this code.";
const ENDPOINT_MSG: &str = "The code names an exfiltration service (a request catcher, an out-of-band testing domain, a tunnel, a paste or file drop, a Discord webhook) or a shell connection to a raw public IP. Check what it sends there.";
const SEND_CRED_MSG: &str = "A credential file or the whole environment reaches a network send. Check what is sent and where.";
const CROSS_FILE_MSG: &str = "Data that another scanned file decodes or downloads reaches code execution here through an import. This is how hidden payloads are split across files. Do not run this code.";
const SHELL_DOWNLOAD_MSG: &str = "A shell script pipes or runs what it downloads (curl | sh). Check the source and pin what it fetches before running it.";

/// Most import, export and sink facts one scan keeps for D0-OBF-005; past
/// it the scan is `ERROR` (SPEC §13). The scan limit of 200,000 entries
/// times the 11 facts per source file measured on the largest repository of
/// the corpus; at the measured 111 bytes a fact, about 220 MB.
pub const MAX_FACTS: usize = 2_000_000;

/// Longest chain of re-exports D0-OBF-005 follows; past it, `ERROR`.
const MAX_CHAIN: usize = 256;

/// D0-OBF-001..005 and D0-NET-001..004.
pub struct CodeBehaviour;

impl Rule for CodeBehaviour {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        one_file(file, out).map(|_| ())
    }

    fn scan_state(&self) -> Option<Box<dyn ScanState>> {
        Some(Box::new(CrossFile::new(MAX_FACTS)))
    }
}

/// Judges one file alone; returns its signals for the cross-file pass.
fn one_file(
    file: &FileInput<'_>,
    out: &mut Vec<Finding>,
) -> Result<Option<(lex::Lang, Signals, String)>, ScanError> {
    if file.symlink {
        return Ok(None);
    }
    let Some(text) = decode(file) else {
        return Ok(None);
    };
    let Some(lang) = lex::lang(file.path.as_match(), &text) else {
        return Ok(None);
    };
    let sig = signals(lang, &text).map_err(|e| e.at(file.path.clone()))?;
    report(file, &text, &sig, out);
    Ok(Some((lang, sig, text.into_owned())))
}

/// What D0-OBF-005 keeps of one Python or JavaScript file.
struct Facts {
    path: SafePath,
    python: bool,
    imports: Vec<code::Import>,
    exports: HashMap<String, u64>,
    star: Vec<String>,
    /// Code-execution sinks reached by imports: line, slot bits.
    sinks: Vec<(u32, u64)>,
}

/// D0-OBF-005: the files of one scan, judged together.
struct CrossFile {
    files: Vec<Facts>,
    /// Files by lowercased path: a case-insensitive file system (macOS,
    /// Windows) finds `./M.js` as `m.js`, so every case matches.
    by_path: HashMap<String, Vec<usize>>,
    facts: usize,
    cap: usize,
}

const TAINT: u64 = code::DECODE | code::DOWNLOAD;

impl ScanState for CrossFile {
    fn file(&mut self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let Some((lang, sig, text)) = one_file(file, out)? else {
            return Ok(());
        };
        let python = match lang {
            lex::Lang::Python => true,
            lex::Lang::Js { .. } => false,
            _ => return Ok(()),
        };
        if sig.exports.is_empty() && sig.star.is_empty() && sig.sink_slots.is_empty() {
            return Ok(());
        }
        let sinks: Vec<(u32, u64)> = sig
            .sink_slots
            .iter()
            .map(|&(o, b)| (line_of(text.as_bytes(), o), b))
            .collect();
        self.facts += 1 + sig.imports.len() + sig.exports.len() + sig.star.len() + sinks.len();
        if self.facts > self.cap {
            return Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "the change has more imports and exports than def0 follows across files",
            )
            .at(file.path.clone()));
        }
        self.by_path
            .entry(file.path.as_match().to_lowercase())
            .or_default()
            .push(self.files.len());
        self.files.push(Facts {
            path: file.path.clone(),
            python,
            imports: sig.imports,
            exports: sig.exports.into_iter().collect(),
            star: sig.star,
            sinks,
        });
        Ok(())
    }

    fn finish(self: Box<Self>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let mut memo = HashMap::new();
        for f in 0..self.files.len() {
            let mut line = None;
            for &(l, slots) in &self.files[f].sinks {
                for imp in self.files[f]
                    .imports
                    .iter()
                    .filter(|i| slots & (1 << i.slot) != 0)
                {
                    let mut stack = HashSet::new();
                    if self.taint_of(f, imp, &mut memo, &mut stack, 0)? & TAINT != 0 {
                        line = Some(line.map_or(l, |x: u32| x.min(l)));
                    }
                }
            }
            if let Some(l) = line {
                out.push(Finding::new(
                    CROSS_FILE,
                    Level::Block,
                    self.files[f].path.clone(),
                    l,
                    0,
                    CROSS_FILE_MSG,
                ));
            }
        }
        Ok(())
    }
}

impl CrossFile {
    fn new(cap: usize) -> Self {
        Self {
            files: Vec::new(),
            by_path: HashMap::new(),
            facts: 0,
            cap,
        }
    }

    /// The taint of what `imp`, imported by file `f`, names.
    fn taint_of(
        &self,
        f: usize,
        imp: &code::Import,
        memo: &mut HashMap<(usize, String), u64>,
        stack: &mut HashSet<(usize, String)>,
        depth: usize,
    ) -> Result<u64, ScanError> {
        let mut b = 0;
        for t in self.resolve(f, &imp.module) {
            b |= self.lookup(t, &imp.name, memo, stack, depth + 1)?;
        }
        Ok(b)
    }

    /// The taint of `name` as module `t` gives it.
    fn lookup(
        &self,
        t: usize,
        name: &str,
        memo: &mut HashMap<(usize, String), u64>,
        stack: &mut HashSet<(usize, String)>,
        depth: usize,
    ) -> Result<u64, ScanError> {
        if depth > MAX_CHAIN {
            return Err(ScanError::new(
                ErrorKind::LimitExceeded,
                "imports re-export each other deeper than def0 follows",
            )
            .at(self.files[t].path.clone()));
        }
        let key = (t, name.to_string());
        if let Some(&b) = memo.get(&key) {
            return Ok(b);
        }
        if !stack.insert(key.clone()) {
            return Ok(0);
        }
        let file = &self.files[t];
        let get = |n: &str| file.exports.get(n).copied().unwrap_or(0);
        // `?`: a computed name (`m[k]`), and `*`: the module object itself
        // (`module.exports = require('./a')`), any of the module's names.
        let mut bits = if name == "?" || name == "*" {
            file.exports.values().fold(0, |a, &b| a | b)
        } else {
            get(name)
        };
        if name != "*" {
            bits |= get("*");
        }
        let mut taint = bits & TAINT;
        for imp in file.imports.iter().filter(|i| bits & (1 << i.slot) != 0) {
            taint |= self.taint_of(t, imp, memo, stack, depth)?;
        }
        for m in &file.star {
            for s in self.resolve(t, m) {
                taint |= self.lookup(s, name, memo, stack, depth + 1)?;
            }
        }
        stack.remove(&key);
        memo.insert(key, taint);
        Ok(taint)
    }

    /// The files of the scan that module `spec`, imported by file `f`, may be.
    fn resolve(&self, f: usize, spec: &str) -> Vec<usize> {
        let from = self.files[f].path.as_match();
        let dir: Vec<&str> = from.split('/').collect();
        let dir = &dir[..dir.len().saturating_sub(1)];
        let mut cands: Vec<String> = Vec::new();
        let mut absolute = false;
        if self.files[f].python {
            let dots = spec.bytes().take_while(|&b| b == b'.').count();
            let rest = spec[dots..].replace('.', "/");
            let bases: Vec<Vec<&str>> = if dots > 0 {
                if dots - 1 > dir.len() {
                    return Vec::new();
                }
                vec![dir[..dir.len() - (dots - 1)].to_vec()]
            } else {
                (0..=dir.len()).rev().map(|k| dir[..k].to_vec()).collect()
            };
            for base in bases {
                let mut p = base.join("/");
                if !rest.is_empty() {
                    if !p.is_empty() {
                        p.push('/');
                    }
                    p.push_str(&rest);
                    cands.push(format!("{p}.py"));
                    cands.push(format!("{p}/__init__.py"));
                } else {
                    cands.push(if p.is_empty() {
                        "__init__.py".into()
                    } else {
                        format!("{p}/__init__.py")
                    });
                }
            }
        } else {
            // A URL specifier: no query or fragment, `%xx` decoded, and a
            // `file:` URL is its path.
            let spec = spec.split(['?', '#']).next().unwrap_or_default();
            let spec = percent_decode(spec);
            let spec = spec
                .strip_prefix("file://")
                .or_else(|| spec.strip_prefix("file:"))
                .unwrap_or(&spec);
            absolute = spec.starts_with('/');
            let mut parts: Vec<&str> = if absolute { Vec::new() } else { dir.to_vec() };
            for seg in spec.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        if parts.pop().is_none() {
                            return Vec::new();
                        }
                    }
                    s => parts.push(s),
                }
            }
            let p = parts.join("/");
            const EXT: [&str; 8] = ["js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts"];
            cands.push(p.clone());
            for e in EXT {
                cands.push(format!("{p}.{e}"));
                cands.push(format!("{p}/index.{e}"));
            }
            // TypeScript imports `./m.js` for `./m.ts`.
            if let Some(stem) = p.strip_suffix(".js") {
                for e in ["ts", "tsx", "mts"] {
                    cands.push(format!("{stem}.{e}"));
                }
            }
        }
        let mut out: Vec<usize> = cands
            .iter()
            .filter_map(|c| self.by_path.get(&c.to_lowercase()))
            .flatten()
            .copied()
            .collect();
        // An absolute path is outside the scan's own view of paths: a
        // scanned file matches when one path ends with the other.
        if absolute {
            let tails: Vec<String> = cands
                .iter()
                .map(|c| format!("/{}", c.to_lowercase()))
                .collect();
            for (p, ids) in &self.by_path {
                let slash = format!("/{p}");
                if tails
                    .iter()
                    .any(|t| slash.ends_with(t.as_str()) || t.ends_with(slash.as_str()))
                {
                    out.extend(ids);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// `%xx` decoded (as a URL specifier is); a bad escape stays as written.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).and_then(|&c| hex(c)),
                b.get(i + 2).and_then(|&c| hex(c)),
            )
        {
            out.push(u8::try_from(h * 16 + l).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Analyzes `text`; a file the analysis cannot judge is ERROR.
pub(crate) fn signals(lang: lex::Lang, text: &str) -> Result<Signals, ScanError> {
    code::analyze(lang, text).map_err(|e| match e {
        code::Error::Lex(_) => ScanError::new(
            ErrorKind::Unparseable,
            "source file nests brackets, strings or substitutions deeper than def0 reads",
        ),
        code::Error::Budget => ScanError::new(
            ErrorKind::LimitExceeded,
            "source file needs more analysis work than def0 allows for its size",
        ),
    })
}

fn report(file: &FileInput<'_>, text: &str, s: &Signals, out: &mut Vec<Finding>) {
    let at = |o: usize| (line_of(text.as_bytes(), o), 0);
    let mut put = |id, level, o: Option<usize>, msg| {
        if let Some(o) = o {
            hit(out, id, level, file, at(o), msg);
        }
    };
    put(BLOB, Level::Flag, s.blob, BLOB_MSG);
    put(
        OBFUSCATOR,
        Level::Flag,
        s.obfuscator.map(|o| o.0),
        OBFUSCATOR_MSG,
    );
    put(EXEC_DECODED, Level::Block, s.exec_decoded, EXEC_DECODED_MSG);
    put(HIDDEN_NAME, Level::Block, s.hidden_name, HIDDEN_NAME_MSG);
    let net = match (s.exec_downloaded, s.reverse_shell) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    put(EXEC_DOWNLOADED, Level::Block, net, EXEC_DOWNLOADED_MSG);
    put(ENDPOINT, Level::Flag, s.endpoint.map(|o| o.0), ENDPOINT_MSG);
    put(SEND_CRED, Level::Flag, s.send_cred, SEND_CRED_MSG);
    put(
        SHELL_DOWNLOAD,
        Level::Flag,
        s.shell_exec_downloaded,
        SHELL_DOWNLOAD_MSG,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use def0_core::engine::InputMode;

    fn feed(
        state: &mut CrossFile,
        path: &str,
        text: &str,
        out: &mut Vec<Finding>,
    ) -> Result<(), ScanError> {
        let p = SafePath::new(path);
        let input = FileInput {
            path: &p,
            old_path: None,
            size: text.len() as u64,
            content: Some(text.as_bytes()),
            mode: InputMode::Whole,
            symlink: false,
            first_line: 1,
            patch: false,
        };
        state.file(&input, out)
    }

    /// Corpus measurement of D0-OBF-005, one scan per repository (the first
    /// path segment): `DEF0_LEXBENCH=<list> DEF0_LEXROOT=<dir>`, run with
    /// `--ignored --nocapture` in release. Prints paths, lines and counts only.
    #[test]
    #[ignore = "corpus measurement"]
    fn corpus_cross_file() {
        let (Ok(list), Ok(root)) = (
            std::env::var("DEF0_LEXBENCH"),
            std::env::var("DEF0_LEXROOT"),
        ) else {
            return;
        };
        let list = std::fs::read_to_string(list).unwrap_or_default();
        let mut repos: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for rel in list.lines().filter(|l| !l.is_empty()) {
            let repo = rel.split('/').next().unwrap_or(rel);
            repos.entry(repo).or_default().push(rel);
        }
        let t0 = std::time::Instant::now();
        let (mut hits, mut errors, mut max_facts, mut max_finish) = (0, 0, (0, ""), 0f64);
        for (repo, files) in &repos {
            let mut st = Box::new(CrossFile::new(MAX_FACTS));
            let mut out = Vec::new();
            let mut failed = false;
            for rel in files {
                let Ok(bytes) = std::fs::read(format!("{root}/{rel}")) else {
                    continue;
                };
                let text = String::from_utf8_lossy(&bytes);
                if let Err(e) = feed(&mut st, rel, &text, &mut out) {
                    println!("ERROR {rel} {:?}", e.kind());
                    errors += 1;
                    failed = true;
                    break;
                }
            }
            if failed {
                continue;
            }
            if st.facts > max_facts.0 {
                max_facts = (st.facts, repo);
            }
            let t = std::time::Instant::now();
            if let Err(e) = st.finish(&mut out) {
                println!("ERROR {repo} finish {:?}", e.kind());
                errors += 1;
            }
            max_finish = max_finish.max(t.elapsed().as_secs_f64());
            for f in out.iter().filter(|f| *f.rule_id() == CROSS_FILE) {
                println!("HIT {}:{}", f.path().as_match(), f.line());
                hits += 1;
            }
        }
        println!(
            "repos {} hits {hits} errors {errors} max_facts {} ({}) max_finish {max_finish:.3}s total {:.1}s",
            repos.len(),
            max_facts.0,
            max_facts.1,
            t0.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn facts_cap_fails_closed() {
        let body: String = (0..1000)
            .map(|i| format!("export const a{i} = atob(s);\n"))
            .collect();
        let mut st = CrossFile::new(50_000);
        let mut out = Vec::new();
        let mut err = None;
        for f in 0..60 {
            if let Err(e) = feed(&mut st, &format!("src/m{f}.js"), &body, &mut out) {
                err = Some((f, e));
                break;
            }
        }
        let (f, e) = err.expect("the cap must stop the scan");
        assert_eq!(f, 50_000 / 1001);
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
    }

    #[test]
    fn specifiers_resolve_as_node_and_case_insensitive_paths_do() {
        // Each specifier alone must reach `src/k.mjs` (D-029).
        let hit = |main: &str, spec: &str| {
            let mut st = Box::new(CrossFile::new(MAX_FACTS));
            let mut out = Vec::new();
            feed(
                &mut st,
                "src/k.mjs",
                "export const c = atob(s);\n",
                &mut out,
            )
            .unwrap();
            let code = format!("import {{ c }} from '{spec}';\neval(c);\n");
            feed(&mut st, main, &code, &mut out).unwrap();
            st.finish(&mut out).unwrap();
            out.iter().filter(|f| *f.rule_id() == CROSS_FILE).count()
        };
        for spec in [
            "./k.mjs",
            "./K.mjs",
            "./k.mjs?v=1",
            "./k.mjs#x",
            "./%6b.mjs",
            "file:./k.mjs",
            "/src/k.mjs",
            "file:///repo/src/k.mjs",
        ] {
            assert_eq!(hit("src/main.mjs", spec), 1, "{spec}");
        }
        for spec in ["./j.mjs", "./k.mjs/x", "/other/k.mjs", "k.mjs"] {
            assert_eq!(hit("src/main.mjs", spec), 0, "{spec}");
        }
        assert_eq!(percent_decode("a%2Fb%zz%"), "a/b%zz%");
    }

    #[test]
    fn reexport_chain_is_followed_and_bounded() {
        let run = |n: usize| {
            let mut st = Box::new(CrossFile::new(MAX_FACTS));
            let mut out = Vec::new();
            feed(
                &mut st,
                "src/m0.js",
                "export const c = atob(s);\n",
                &mut out,
            )?;
            for k in 1..=n {
                feed(
                    &mut st,
                    &format!("src/m{k}.js"),
                    &format!("export {{ c }} from './m{}';\n", k - 1),
                    &mut out,
                )?;
            }
            feed(
                &mut st,
                "src/main.js",
                &format!("import {{ c }} from './m{n}';\neval(c);\n"),
                &mut out,
            )?;
            st.finish(&mut out)?;
            Ok::<_, ScanError>(out.iter().filter(|f| *f.rule_id() == CROSS_FILE).count())
        };
        assert_eq!(run(10).ok(), Some(1));
        let e = run(MAX_CHAIN + 10).expect_err("a chain past the bound is ERROR");
        assert_eq!(e.kind(), ErrorKind::LimitExceeded);
        // An import cycle ends without a finding.
        let mut st = Box::new(CrossFile::new(MAX_FACTS));
        let mut out = Vec::new();
        feed(&mut st, "a.js", "export { x } from './b';\n", &mut out).unwrap();
        feed(&mut st, "b.js", "export { x } from './a';\n", &mut out).unwrap();
        feed(
            &mut st,
            "c.js",
            "import { x } from './a';\neval(x);\n",
            &mut out,
        )
        .unwrap();
        st.finish(&mut out).unwrap();
        assert!(out.is_empty());
    }
}
