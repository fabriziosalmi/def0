//! GitHub Actions, EPIC 4 T4.6 (SPEC §14): D0-CI-001 (BLOCK) pwn request,
//! D0-CI-002 (BLOCK) expression injection, D0-CI-003 (FLAG) actions not pinned
//! to a commit, D0-CI-004 (FLAG) settings that widen what a step can do.
//!
//! Workflows (`.github/workflows/*.y(a)ml`) and action metadata
//! (`action.y(a)ml`, whose composite steps run like workflow steps) are read
//! as YAML trees, so anchors, flow style and multi-line scalars are seen as
//! GitHub sees them. Patch fragments are judged line by line.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};
use regex::Regex;

use crate::hit;
use crate::ide::{body, regex, unparseable};
use crate::text::{basename_lower, line_of};
use crate::yaml::{self, Node, Value, truthy};

const PWN: RuleId = RuleId::from_static("D0-CI-001");
const INJECT: RuleId = RuleId::from_static("D0-CI-002");
const UNPINNED: RuleId = RuleId::from_static("D0-CI-003");
const WIDE: RuleId = RuleId::from_static("D0-CI-004");

const PWN_MSG: &str = "A workflow that runs with the repository's secrets checks out or fetches a pull request's code. Remove the checkout of the pull request, or move that work to a pull_request workflow.";
const INJECT_MSG: &str = "A ${{ }} expression puts text an outsider controls into a run script or a github-script. Pass it through env and use the variable instead.";
const UNPINNED_MSG: &str = "A third-party action, reusable workflow or docker:// image is not pinned to a commit SHA or an image digest. Pin it.";
const WIDE_MSG: &str = "A workflow setting widens what a compromised step can do: write-all permissions, secrets: inherit to another repository, unsecure commands, or a self-hosted runner on pull request events.";

/// Triggers whose runs hold the base repository's secrets and write token
/// while an outsider chooses the code or text.
const PRIVILEGED: &[&str] = &["pull_request_target", "workflow_run", "issue_comment"];
/// Triggers an outsider can start.
const OUTSIDER: &[&str] = &[
    "pull_request",
    "pull_request_target",
    "pull_request_review",
    "pull_request_review_comment",
    "issue_comment",
    "workflow_run",
];
/// Parts of `github.event` whose whole value carries outsider text.
const CONTAINERS: &[&str] = &[
    "event",
    "pull_request",
    "issue",
    "comment",
    "review",
    "review_comment",
    "discussion",
    "answer",
    "head_commit",
    "commits",
    "head",
    "pages",
    "workflow_run",
    "check_suite",
    "author",
    "committer",
    "*",
];

/// `x['y']` and `x["y"]` read as `x.y`.
static INDEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\s*\[\s*['"]([^'"\]]*)['"]\s*\]"#).ok());
/// A `github` context path; not a property or a name that only starts so
/// (`inputs.github-token`, `secrets.GITHUB_TOKEN`): group 4 marks those.
static GITHUB_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w-])github((?:\s*\.\s*[A-Za-z0-9_*-]+)*)(\s*\[)?(-)?").ok()
});
/// `env.X` or `matrix.X`, or the whole `env` or `matrix` context (group 2 absent).
static CTX_REF: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w-])(env|matrix)\b(?:\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*))?(-)?").ok()
});
/// A pull request ref by number: `pull/<n>/head`, `refs/pull/$N/merge`.
static PULL_REF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bpull/[^\s/]+/(head|merge)\b").ok());
static SHELL_VAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)").ok());
static GIT_FETCH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\bgit\b[^\n]*\b(fetch|checkout|pull|switch|worktree|reset|clone)\b").ok()
});
static GH_PR_CHECKOUT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bgh\s+pr\s+checkout\b").ok());
static SHA_DIGEST: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)@sha256:[0-9a-f]{64}\s*$").ok());
/// Fragment: a `key:` line (the key decides whether an expression is code).
static KEY_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:-\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*:(?:\s|$)"#).ok());
static USES_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)^\s*(?:-\s+)?["']?uses["']?\s*:\s*["']?([^"'\s#]+)"#).ok());
static WIDE_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)["']?permissions["']?\s*:\s*["']?write-all\b|["']?secrets["']?\s*:\s*["']?inherit\b|actions_allow_unsecure_commands"#,
    )
    .ok()
});
static TRIGGER_WORD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(pull_request_target|workflow_run|issue_comment)\b").ok());

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Workflow,
    Action,
}

fn kind(p: &str) -> Option<Kind> {
    let l = p.to_ascii_lowercase();
    let comps: Vec<&str> = l.split('/').collect();
    let n = comps.len();
    let name = basename_lower(p);
    let yml = name.ends_with(".yml") || name.ends_with(".yaml");
    // Gitea and Forgejo Actions read the same workflow syntax.
    let forge = |c: &str| c == ".github" || c == ".gitea" || c == ".forgejo";
    if yml && n >= 3 && comps[n - 2] == "workflows" && forge(comps[n - 3]) {
        return Some(Kind::Workflow);
    }
    (name == "action.yml" || name == "action.yaml").then_some(Kind::Action)
}

/// What a `github` context path reads, after `x['y']` became `x.y`.
#[derive(Default)]
struct Reads {
    /// Text an outsider controls.
    outsider: bool,
    /// The pull request's code (a head ref, SHA or repository).
    head: bool,
    /// The pull request's number, which names its code in `refs/pull/<n>/head`.
    number: bool,
}

impl Reads {
    fn add(&mut self, o: &Reads) {
        self.outsider |= o.outsider;
        self.head |= o.head;
        self.number |= o.number;
    }

    /// Adds `o`; true when something new came in.
    fn merge(&mut self, o: &Reads) -> bool {
        let before = self.copy();
        self.add(o);
        (self.outsider, self.head, self.number) != (before.outsider, before.head, before.number)
    }

    fn copy(&self) -> Reads {
        Reads {
            outsider: self.outsider,
            head: self.head,
            number: self.number,
        }
    }
}

fn reads(expr: &str) -> Result<Reads, ScanError> {
    let e = regex(&INDEX)?.replace_all(expr, ".$1").to_ascii_lowercase();
    let mut r = Reads::default();
    for c in regex(&GITHUB_PATH)?.captures_iter(&e) {
        let path: String = c
            .get(1)
            .map_or("", |m| m.as_str())
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let segs: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
        if c.get(3).is_some() {
            continue;
        }
        let dynamic = c.get(2).is_some();
        match segs.first().copied() {
            // `github` as a whole (toJSON(github)) holds the event.
            None => r.outsider = true,
            Some("head_ref") => {
                r.outsider = true;
                r.head = true;
            }
            Some("event") => {
                let rest = &segs[1..];
                let last = rest.last().copied().unwrap_or("event");
                let has = |w: &str| rest.contains(&w);
                let after =
                    |a: &str, b: &[&str]| rest.windows(2).any(|w| w[0] == a && b.contains(&w[1]));
                if dynamic
                    || CONTAINERS.contains(&last)
                    || rest.iter().any(|s| {
                        [
                            "title",
                            "body",
                            "message",
                            "page_name",
                            "head_branch",
                            "display_title",
                            "diff_hunk",
                        ]
                        .contains(s)
                    })
                    || after("head", &["ref", "label"])
                    || ((has("head") || has("head_repository"))
                        && rest.iter().any(|s| {
                            ["default_branch", "description", "homepage", "topics"].contains(s)
                        }))
                    || after("author", &["name", "email"])
                    || after("committer", &["name", "email"])
                {
                    r.outsider = true;
                }
                if has("head")
                    || rest.iter().any(|s| s.starts_with("head_"))
                    || has("merge_commit_sha")
                {
                    r.head = true;
                }
                if (last == "number" && (rest.len() == 1 || has("pull_request") || has("issue")))
                    || has("pull_requests")
                {
                    r.number = true;
                }
            }
            _ => {}
        }
    }
    Ok(r)
}

/// The `${{ }}` bodies of `s`. An expression ends at the first `}}` outside
/// a single-quoted string (`'it''s'` escapes a quote); an unclosed one runs
/// to the end of `s`.
fn expr_bodies(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(at) = s[i..].find("${{") {
        let start = i + at + 3;
        let mut j = start;
        let mut quoted = false;
        let mut end = b.len();
        while j < b.len() {
            match b[j] {
                b'\'' if quoted && b.get(j + 1) == Some(&b'\'') => j += 1,
                b'\'' => quoted = !quoted,
                b'}' if !quoted && b.get(j + 1) == Some(&b'}') => {
                    end = j;
                    break;
                }
                _ => {}
            }
            j += 1;
        }
        out.push(&s[start..end]);
        i = (end + 2).min(b.len());
        if end == b.len() {
            break;
        }
    }
    out
}

/// A context variable an expression can read: `env.X` or `matrix.X`, keyed
/// `env.x`, `matrix.x`; `None` for the whole context.
fn ctx_refs(expr: &str) -> Result<Vec<CtxRef>, ScanError> {
    let mut out = Vec::new();
    for c in regex(&CTX_REF)?.captures_iter(expr) {
        if c.get(3).is_some() {
            continue;
        }
        let Some(ctx) = c.get(1) else { continue };
        let ctx = ctx.as_str().to_owned();
        out.push((ctx, c.get(2).map(|m| m.as_str().to_ascii_lowercase())));
    }
    Ok(out)
}

/// A context variable reference: `("env", Some("x"))`, or a whole context.
type CtxRef = (String, Option<String>);
/// One variable definition: its name, what its own text reads, what it refers to.
type Def = (String, Reads, Vec<CtxRef>);

/// What the `env` and `matrix` variables of a workflow read, followed through
/// each other (`env.A` set from `env.B`). Built in one pass over the tree and
/// propagated over the reference graph, so the work is linear in the file.
#[derive(Default)]
struct Taint {
    vars: HashMap<String, Reads>,
    /// Everything any variable of a context reads, by context.
    all: HashMap<String, Reads>,
}

impl Taint {
    fn of(doc: &Node) -> Result<Self, ScanError> {
        // name -> (what its own text reads, the variables it reads)
        let mut defs: Vec<Def> = Vec::new();
        let mut def = |name: String, val: &Node| -> Result<(), ScanError> {
            let mut r = Reads::default();
            let mut deps = Vec::new();
            for (s, _) in val.scalars() {
                for e in expr_bodies(s) {
                    r.add(&reads(e)?);
                    deps.extend(ctx_refs(e)?);
                }
            }
            defs.push((name, r, deps));
            Ok(())
        };
        let mut todo: Vec<&Node> = vec![doc];
        while let Some(n) = todo.pop() {
            match &n.value {
                Value::Str(_) => {}
                Value::Seq(items) => todo.extend(items.iter()),
                Value::Map(_) => {
                    for (k, v) in n.entries() {
                        todo.push(v);
                        let Some(key) = k.as_str().map(str::to_ascii_lowercase) else {
                            continue;
                        };
                        if key != "env" && key != "matrix" {
                            continue;
                        }
                        if let Value::Str(_) = v.value {
                            // `matrix: ${{ fromJSON(...) }}` sets every name at once.
                            def(format!("{key}.*"), v)?;
                            continue;
                        }
                        for (name, val) in v.entries() {
                            let Some(name) = name.as_str().map(str::to_ascii_lowercase) else {
                                continue;
                            };
                            if key == "matrix" && (name == "include" || name == "exclude") {
                                for item in val.items() {
                                    for (n2, v2) in item.entries() {
                                        if let Some(n2) = n2.as_str() {
                                            def(format!("matrix.{}", n2.to_ascii_lowercase()), v2)?;
                                        }
                                    }
                                }
                                if let Value::Str(_) = val.value {
                                    def("matrix.*".to_owned(), val)?;
                                }
                                continue;
                            }
                            def(format!("{key}.{name}"), val)?;
                        }
                    }
                }
            }
        }
        // Propagate along "is read by" edges with a worklist. A reader of a
        // whole context (`toJSON(env)`) reads its aggregate, which changes at
        // most three times, so the work stays linear in the file.
        let mut t = Taint::default();
        let mut readers: HashMap<String, Vec<usize>> = HashMap::new();
        let mut work: Vec<usize> = Vec::new();
        for (i, (name, r, deps)) in defs.iter().enumerate() {
            for (ctx, dep) in deps {
                match dep {
                    Some(d) => {
                        // `matrix.*` (set at once by an expression) feeds every name.
                        for key in [format!("{ctx}.{d}"), format!("{ctx}.*")] {
                            readers.entry(key).or_default().push(i);
                        }
                    }
                    None => readers.entry(format!("{ctx}.<all>")).or_default().push(i),
                }
            }
            t.vars.entry(name.clone()).or_default().add(r);
            work.push(i);
        }
        let mut seen: HashSet<(String, usize)> = HashSet::new();
        while let Some(i) = work.pop() {
            let name = defs[i].0.clone();
            let mine = t.vars.get(&name).map(Reads::copy).unwrap_or_default();
            let ctx = name.split('.').next().unwrap_or("").to_owned();
            let agg = t.all.entry(ctx.clone()).or_default();
            let grew = agg.merge(&mine);
            let agg = agg.copy();
            let feed = |key: &str, val: &Reads, t: &mut Taint, work: &mut Vec<usize>| {
                for &j in readers.get(key).map_or(&[][..], Vec::as_slice) {
                    if t.vars.entry(defs[j].0.clone()).or_default().merge(val) {
                        work.push(j);
                    }
                }
            };
            // Each name's readers are fed once per change of that name.
            let state = (usize::from(mine.outsider) << 2)
                | (usize::from(mine.head) << 1)
                | usize::from(mine.number);
            if seen.insert((name.clone(), state)) {
                feed(&name, &mine, &mut t, &mut work);
            }
            if grew {
                feed(&format!("{ctx}.<all>"), &agg, &mut t, &mut work);
            }
        }
        Ok(t)
    }

    /// What reading `ctx.name` (or the whole context) brings in.
    fn lookup(&self, ctx: &str, name: Option<&str>) -> Reads {
        let mut r = Reads::default();
        match name {
            Some(n) => {
                for key in [format!("{ctx}.{n}"), format!("{ctx}.*")] {
                    if let Some(v) = self.vars.get(&key) {
                        r.add(v);
                    }
                }
            }
            None => {
                if let Some(v) = self.all.get(ctx) {
                    r.add(v);
                }
            }
        }
        r
    }
}

/// What the `${{ }}` expressions of `s` read, tainted `env` and `matrix`
/// variables included.
fn expressions(s: &str, taint: &Taint) -> Result<Reads, ScanError> {
    let mut r = Reads::default();
    for e in expr_bodies(s) {
        r.add(&reads(e)?);
        for (ctx, name) in ctx_refs(e)? {
            r.add(&taint.lookup(&ctx, name.as_deref()));
        }
    }
    Ok(r)
}

/// A `uses` value not pinned to a commit (or, for `docker://`, a digest).
fn unpinned(u: &str) -> Result<bool, ScanError> {
    let u = u.trim();
    if u.starts_with("./") || u.starts_with(".\\") {
        return Ok(false);
    }
    if u.to_ascii_lowercase().starts_with("docker://") {
        return Ok(!regex(&SHA_DIGEST)?.is_match(u));
    }
    let Some((path, rev)) = u.rsplit_once('@') else {
        return Ok(true);
    };
    let owner = path.split('/').next().unwrap_or("");
    if owner.eq_ignore_ascii_case("actions") || owner.eq_ignore_ascii_case("github") {
        return Ok(false);
    }
    let hex = rev.bytes().all(|b| b.is_ascii_hexdigit());
    Ok(!(hex && (rev.len() == 40 || rev.len() == 64)))
}

/// The repository part of a `uses` value, lowercased: `owner/repo`.
fn action_repo(u: &str) -> String {
    let path = u.split('@').next().unwrap_or("").to_ascii_lowercase();
    path.split('/').take(2).collect::<Vec<_>>().join("/")
}

#[derive(Default)]
struct Verdicts {
    pwn: Option<u32>,
    inject: Option<u32>,
    unpinned: Option<u32>,
    wide: Option<u32>,
}

fn first(slot: &mut Option<u32>, line: u32) {
    if slot.is_none() {
        *slot = Some(line);
    }
}

impl Verdicts {
    fn emit(self, file: &FileInput<'_>, out: &mut Vec<Finding>) {
        for (slot, id, level, msg) in [
            (self.pwn, PWN, Level::Block, PWN_MSG),
            (self.inject, INJECT, Level::Block, INJECT_MSG),
            (self.unpinned, UNPINNED, Level::Flag, UNPINNED_MSG),
            (self.wide, WIDE, Level::Flag, WIDE_MSG),
        ] {
            if let Some(l) = slot {
                hit(out, id, level, file, (l, 0), msg);
            }
        }
    }
}

fn triggers(doc: &Node) -> HashSet<String> {
    let mut t = HashSet::new();
    for on in doc.get("on") {
        match &on.value {
            Value::Str(s) => {
                t.insert(s.trim().to_ascii_lowercase());
            }
            Value::Seq(items) => {
                for i in items {
                    if let Some(s) = i.as_str() {
                        t.insert(s.trim().to_ascii_lowercase());
                    }
                }
            }
            Value::Map(_) => {
                for (k, _) in on.entries() {
                    if let Some(s) = k.as_str() {
                        t.insert(s.trim().to_ascii_lowercase());
                    }
                }
            }
        }
    }
    t
}

struct Ctx<'a> {
    taint: &'a Taint,
    privileged: bool,
}

/// One step of a job or of a composite action.
fn step(s: &Node, cx: &Ctx<'_>, v: &mut Verdicts) -> Result<(), ScanError> {
    wide_settings(s, v);
    let uses: Vec<&str> = s.get("uses").iter().filter_map(|u| u.as_str()).collect();
    for u in s.get("uses") {
        match u.as_str() {
            Some(t) if !unpinned(t)? => {}
            _ => first(&mut v.unpinned, u.line),
        }
    }
    for run in s.get("run") {
        for (text, line) in run.scalars() {
            if expressions(text, cx.taint)?.outsider {
                first(&mut v.inject, line);
            }
            if text
                .to_ascii_uppercase()
                .contains("ACTIONS_ALLOW_UNSECURE_COMMANDS")
            {
                first(&mut v.wide, line);
            }
            if cx.privileged && fetches_head(text, cx.taint)? {
                first(&mut v.pwn, line);
            }
        }
    }
    let script = uses
        .iter()
        .any(|u| action_repo(u).ends_with("/github-script"));
    let checkout = uses.iter().any(|u| action_repo(u).ends_with("/checkout"));
    for with in s.get("with") {
        for (k, val) in with.entries() {
            let Some(k) = k.as_str().map(str::to_ascii_lowercase) else {
                continue;
            };
            for (text, line) in val.scalars() {
                if script && k == "script" && expressions(text, cx.taint)?.outsider {
                    first(&mut v.inject, line);
                }
                if cx.privileged
                    && checkout
                    && (k == "ref" || k == "repository")
                    && pr_ref(text, cx.taint)?
                {
                    first(&mut v.pwn, line);
                }
            }
        }
    }
    Ok(())
}

/// A checkout `ref` or `repository` that names the pull request's code: its
/// head, its number (`format('refs/{0}/{1}/head', 'pull', github.event.number)`)
/// or a `refs/pull/` ref.
fn pr_ref(text: &str, taint: &Taint) -> Result<bool, ScanError> {
    let r = expressions(text, taint)?;
    Ok(r.head || r.number || text.contains("refs/pull/") || regex(&PULL_REF)?.is_match(text))
}

/// A `run` script that checks out or fetches the pull request's code. Lines
/// continued with a backslash are joined first, as the shell joins them.
fn fetches_head(text: &str, taint: &Taint) -> Result<bool, ScanError> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let text = joined.as_str();
    if regex(&GH_PR_CHECKOUT)?.is_match(text) {
        return Ok(true);
    }
    if !regex(&GIT_FETCH)?.is_match(text) {
        return Ok(false);
    }
    let vars = regex(&SHELL_VAR)?.captures_iter(text).any(|c| {
        c.get(1).is_some_and(|m| {
            let n = m.as_str().to_ascii_lowercase();
            n == "github_head_ref" || taint.lookup("env", Some(&n)).head
        })
    });
    Ok(vars
        || text.contains("refs/pull/")
        || regex(&PULL_REF)?.is_match(text)
        || expressions(text, taint)?.head)
}

fn workflow(doc: &Node, v: &mut Verdicts) -> Result<(), ScanError> {
    let taint = Taint::of(doc)?;
    let on = triggers(doc);
    let cx = Ctx {
        taint: &taint,
        privileged: PRIVILEGED.iter().any(|t| on.contains(*t)),
    };
    let outsider_trigger = OUTSIDER.iter().any(|t| on.contains(*t));
    wide_settings(doc, v);
    for jobs in doc.get("jobs") {
        for (_, job) in jobs.entries() {
            wide_settings(job, v);
            let local_call = job
                .get("uses")
                .iter()
                .all(|u| u.as_str().is_some_and(|s| s.trim().starts_with("./")));
            for u in job.get("uses") {
                match u.as_str() {
                    Some(t) if !unpinned(t)? => {}
                    _ => first(&mut v.unpinned, u.line),
                }
            }
            for s in job.get("secrets") {
                if !local_call
                    && s.as_str()
                        .is_some_and(|x| x.trim().eq_ignore_ascii_case("inherit"))
                {
                    first(&mut v.wide, s.line);
                }
            }
            if outsider_trigger {
                for r in job.get("runs-on") {
                    if let Some((_, line)) = r
                        .scalars()
                        .into_iter()
                        .find(|(s, _)| s.to_ascii_lowercase().contains("self-hosted"))
                    {
                        first(&mut v.wide, line);
                    }
                }
            }
            for steps in job.get("steps") {
                for s in steps.items() {
                    step(s, &cx, v)?;
                }
            }
        }
    }
    Ok(())
}

/// `permissions: write-all` and `ACTIONS_ALLOW_UNSECURE_COMMANDS` in `env`,
/// at the level of `node` (the workflow, a job or a step).
fn wide_settings(node: &Node, v: &mut Verdicts) {
    for p in node.get("permissions") {
        if p.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("write-all"))
        {
            first(&mut v.wide, p.line);
        }
    }
    for env in node.get("env") {
        for val in env.get("ACTIONS_ALLOW_UNSECURE_COMMANDS") {
            if truthy(val) {
                first(&mut v.wide, val.line);
            }
        }
    }
}

fn action(doc: &Node, v: &mut Verdicts) -> Result<(), ScanError> {
    let taint = Taint::of(doc)?;
    let cx = Ctx {
        taint: &taint,
        privileged: false,
    };
    for runs in doc.get("runs") {
        for img in runs.get("image") {
            if img
                .as_str()
                .is_some_and(|s| s.trim().to_ascii_lowercase().starts_with("docker://"))
                && img.as_str().map(unpinned).transpose()?.unwrap_or(true)
            {
                first(&mut v.unpinned, img.line);
            }
        }
        for steps in runs.get("steps") {
            for s in steps.items() {
                step(s, &cx, v)?;
            }
        }
    }
    Ok(())
}

/// A patch fragment, line by line: its keys and triggers may be out of view.
fn fragment(text: &str, v: &mut Verdicts) -> Result<(), ScanError> {
    let none = Taint::default();
    let mut offset = 0;
    let mut trigger = None;
    let mut head_checkout = None;
    let mut self_hosted = None;
    for line in text.split_inclusive('\n') {
        let at = line_of(text.as_bytes(), offset);
        offset += line.len();
        let key = regex(&KEY_LINE)?
            .captures(line)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_ascii_lowercase());
        let r = expressions(line, &none)?;
        // A `key: ${{ }}` line other than `run` or `script` is a value passed
        // as data (env, with, if); a line without a key may be a script body.
        if r.outsider && key.as_deref().is_none_or(|k| k == "run" || k == "script") {
            first(&mut v.inject, at);
        }
        if let Some(c) = regex(&USES_LINE)?.captures(line)
            && let Some(u) = c.get(1)
            && unpinned(u.as_str())?
        {
            first(&mut v.unpinned, at);
        }
        if regex(&WIDE_LINE)?.is_match(line) {
            first(&mut v.wide, at);
        }
        if regex(&TRIGGER_WORD)?.is_match(line) {
            trigger.get_or_insert(at);
        }
        let ref_line = matches!(key.as_deref(), Some("ref" | "repository"))
            && (r.head || line.contains("refs/pull/"));
        if ref_line || fetches_head(line, &none)? {
            head_checkout.get_or_insert(at);
        }
        if line.to_ascii_lowercase().contains("self-hosted") {
            self_hosted.get_or_insert(at);
        }
    }
    if let (Some(_), Some(l)) = (trigger, head_checkout) {
        first(&mut v.pwn, l);
    }
    if let (Some(_), Some(l)) = (trigger, self_hosted) {
        first(&mut v.wide, l);
    }
    Ok(())
}

/// D0-CI-001..004, judged together because they read the same files.
pub struct GithubActions;

impl Rule for GithubActions {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let Some(k) = kind(file.path.as_match()) else {
            return Ok(());
        };
        let Some(text) = body(file)? else {
            return Ok(());
        };
        let mut v = Verdicts::default();
        if file.mode == InputMode::Fragment {
            fragment(&text, &mut v)?;
        } else {
            let docs = yaml::parse(&text).map_err(|e| unparseable(file, e.line))?;
            for doc in &docs {
                match k {
                    Kind::Workflow => workflow(doc, &mut v)?,
                    Kind::Action => action(doc, &mut v)?,
                }
            }
        }
        v.emit(file, out);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outsider(e: &str) -> bool {
        reads(e).unwrap().outsider
    }

    #[test]
    fn outsider_expressions() {
        for e in [
            "github.head_ref",
            "github.event.issue.title",
            "github.event.pull_request.body",
            "github.event.comment.body",
            "github.event.head_commit.message",
            "github.event.commits[0].message",
            "github.event.pull_request.head.ref",
            "github.event.pull_request.head.label",
            "github.event.workflow_run.head_branch",
            "github.event.head_commit.author.email",
            "github.event.pull_request.head.repo.default_branch",
            "github.event.pages[0].page_name",
            "toJSON(github.event)",
            "toJSON(github)",
            "toJSON(github.event.pull_request)",
            "github['event']['issue']['title']",
            "GITHUB.EVENT.ISSUE.TITLE",
            "github.event.issue[matrix.k]",
        ] {
            assert!(outsider(e), "{e}");
        }
        for e in [
            "github.event.pull_request.number",
            "github.event.issue.number",
            "github.repository",
            "github.event_name",
            "github.ref_name",
            "github.event.repository.default_branch",
            "github.event.pull_request.head.sha",
            "github.event.label.name",
            "github.actor",
            "secrets.TOKEN",
        ] {
            assert!(!outsider(e), "{e}");
        }
    }

    #[test]
    fn head_reads() {
        for e in [
            "github.event.pull_request.head.sha",
            "github.event.pull_request.head.repo.full_name",
            "github.head_ref",
            "github.event.workflow_run.head_sha",
            "github.event.pull_request.merge_commit_sha",
        ] {
            assert!(reads(e).unwrap().head, "{e}");
        }
        assert!(!reads("github.sha").unwrap().head);
        assert!(!reads("github.event.pull_request.base.sha").unwrap().head);
    }

    #[test]
    fn expression_bodies() {
        assert_eq!(expr_bodies("a ${{ x }} b ${{y}}"), vec![" x ", "y"]);
        assert_eq!(
            expr_bodies("${{ format('}}{0}', github.event.issue.title) }}"),
            vec![" format('}}{0}', github.event.issue.title) "]
        );
        assert_eq!(expr_bodies("${{ 'it''s}}' }}"), vec![" 'it''s}}' "]);
        assert_eq!(expr_bodies("${{ open"), vec![" open"]);
        assert!(expr_bodies("no expressions").is_empty());
    }

    #[test]
    fn taint_follows_env_matrix_and_whole_contexts() {
        let doc = yaml::parse(
            "env:\n  A: ${{ github.event.issue.title }}\n  B: ${{ env.A }}\n  C: ${{ toJSON(env) }}\nmatrix:\n  include:\n    - m: ${{ env.B }}\n",
        )
        .unwrap()
        .remove(0);
        let t = Taint::of(&doc).unwrap();
        for (ctx, n) in [
            ("env", Some("b")),
            ("env", Some("c")),
            ("matrix", Some("m")),
            ("env", None),
        ] {
            assert!(t.lookup(ctx, n).outsider, "{ctx}.{n:?}");
        }
        assert!(!t.lookup("matrix", Some("os")).outsider);
    }

    #[test]
    fn number_and_new_fields() {
        for e in [
            "github.event.number",
            "github.event.pull_request.number",
            "github.event.issue.number",
            "github.event.workflow_run.pull_requests[0].number",
        ] {
            assert!(reads(e).unwrap().number, "{e}");
        }
        assert!(!reads("github.run_number").unwrap().number);
        for e in [
            "github.event.workflow_run.display_title",
            "github.event.comment.diff_hunk",
            "github.event.pull_request.head.repo.description",
        ] {
            assert!(outsider(e), "{e}");
        }
        assert!(!outsider("github.event.repository.description"));
    }

    #[test]
    fn pins() {
        for u in [
            "tj-actions/changed-files@v45",
            "owner/repo@main",
            "owner/repo/.github/workflows/w.yml@v1",
            "owner/repo",
            "docker://alpine:3",
            "owner/repo@abc123",
        ] {
            assert!(unpinned(u).unwrap(), "{u}");
        }
        for u in [
            "actions/checkout@v4",
            "github/codeql-action/init@v3",
            "./.github/actions/x",
            "owner/repo@0123456789abcdef0123456789abcdef01234567",
            "docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ] {
            assert!(!unpinned(u).unwrap(), "{u}");
        }
    }

    #[test]
    fn paths() {
        assert!(kind(".github/workflows/ci.yml") == Some(Kind::Workflow));
        assert!(kind("sub/.GitHub/Workflows/ci.YAML") == Some(Kind::Workflow));
        assert!(kind("action.yml") == Some(Kind::Action));
        assert!(kind(".github/actions/x/action.yaml") == Some(Kind::Action));
        assert!(kind("ci.yml").is_none());
        assert!(kind(".github/dependabot.yml").is_none());
    }
}
