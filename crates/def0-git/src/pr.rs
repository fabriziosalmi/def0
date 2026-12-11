//! `scan-pr` (SPEC §16, D-030): a pull request's current diff, each of its
//! commits, and every version a force-push replaced, read from the GitHub
//! timeline and fetched by SHA into a fresh bare repository.

use std::collections::HashSet;
use std::path::Path;

use def0_core::engine::{Rule, scan_patch};
use def0_core::policy::Policy;
use def0_core::{ErrorKind, Finding, Level, Report, RuleId, SafePath, ScanError, Verdict};
use serde_json::{Value, json};

use crate::github::Client;
use crate::runner::{FETCH_TIMEOUT, Git, Sha, TIMEOUT};

pub const REPLACED_BLOCK: RuleId = RuleId::from_static("D0-GIT-001");
pub const REPLACED_UNREAD: RuleId = RuleId::from_static("D0-GIT-002");

const REPLACED_BLOCK_MSG: &str = "A version of this pull request that a force-push replaced carried code def0 blocks. The current head may look clean: treat the author and every CI run of that version as compromised.";
const REPLACED_UNREAD_MSG: &str = "A force-push replaced a version of this pull request that def0 cannot read, so what it carried is unknown. Check the CI runs of that time before trusting the pull request.";

/// More force-push pages than this is ERROR.
pub const MAX_PAGES: usize = 100;
/// More commits across all versions than this is ERROR.
pub const MAX_COMMITS: usize = 1_000;
/// Paths per `git diff` of whole modified files, to stay under the
/// command-line limit.
const PATHS_PER_DIFF: usize = 200;

const QUERY: &str = "query($o:String!,$r:String!,$n:Int!,$c:String){repository(owner:$o,name:$r){pullRequest(number:$n){baseRefOid headRefOid timelineItems(first:100,after:$c,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]){filteredCount pageInfo{hasNextPage endCursor} nodes{__typename ... on HeadRefForcePushedEvent{beforeCommit{oid}}}}}}}";

fn net_err(detail: &'static str) -> ScanError {
    ScanError::new(ErrorKind::Network, detail)
}

/// What the timeline says about a pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    pub base: Sha,
    pub head: Sha,
    /// The head each force-push replaced; `None` when GitHub names none.
    pub replaced: Vec<Option<Sha>>,
}

/// One timeline page.
#[derive(Debug)]
struct Page {
    base: Sha,
    head: Sha,
    /// How many force-push events GitHub counts on the whole timeline.
    count: u64,
    replaced: Vec<Option<Sha>>,
    next: Option<String>,
}

fn parse_page(data: &Value) -> Result<Page, ScanError> {
    let pr = data
        .pointer("/repository/pullRequest")
        .filter(|v| v.is_object())
        .ok_or_else(|| net_err("GitHub has no such pull request"))?;
    let sha = |p: &str| {
        pr.pointer(p)
            .and_then(Value::as_str)
            .and_then(Sha::new)
            .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))
    };
    let (base, head) = (sha("/baseRefOid")?, sha("/headRefOid")?);
    let items = pr
        .get("timelineItems")
        .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))?;
    let count = items
        .get("filteredCount")
        .and_then(Value::as_u64)
        .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))?;
    let nodes = items
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))?;
    let mut replaced = Vec::new();
    for n in nodes {
        if n.get("__typename").and_then(Value::as_str) != Some("HeadRefForcePushedEvent") {
            return Err(net_err("the GitHub answer is not in the expected shape"));
        }
        // A null or malformed SHA is a version def0 cannot read (D0-GIT-002).
        replaced.push(
            n.pointer("/beforeCommit/oid")
                .and_then(Value::as_str)
                .and_then(Sha::new),
        );
    }
    let next = match items
        .pointer("/pageInfo/hasNextPage")
        .and_then(Value::as_bool)
    {
        Some(true) => Some(
            items
                .pointer("/pageInfo/endCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty() && c.len() <= 256)
                .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))?
                .to_owned(),
        ),
        Some(false) => None,
        None => return Err(net_err("the GitHub answer is not in the expected shape")),
    };
    Ok(Page {
        base,
        head,
        count,
        replaced,
        next,
    })
}

/// The pull request's base, head and replaced heads, from GraphQL.
///
/// GitHub counts the force-push events apart from listing them. Every event it
/// counts but does not list is a replaced version def0 cannot read (`None`,
/// D0-GIT-002): an empty list never stands in for "no force-push".
///
/// # Errors
/// ERROR when GitHub fails, the answer changes shape, the base, head or count
/// moves between pages, GitHub lists more events than it counts, or there are
/// more than [`MAX_PAGES`] pages.
pub fn timeline(
    client: &Client,
    owner: &str,
    repo: &str,
    number: u64,
) -> Result<Timeline, ScanError> {
    read_pages(|cursor| {
        let vars = json!({ "o": owner, "r": repo, "n": number, "c": cursor });
        client.graphql(QUERY, &vars)
    })
}

fn read_pages(
    mut fetch: impl FnMut(Option<&str>) -> Result<Value, ScanError>,
) -> Result<Timeline, ScanError> {
    let mut cursor: Option<String> = None;
    let mut pages: Vec<Page> = Vec::new();
    for _ in 0..MAX_PAGES {
        let page = parse_page(&fetch(cursor.as_deref())?)?;
        cursor.clone_from(&page.next);
        pages.push(page);
        if cursor.is_none() {
            return join_pages(pages);
        }
    }
    Err(ScanError::new(
        ErrorKind::LimitExceeded,
        "the pull request has more force-pushes than def0 reads",
    ))
}

fn join_pages(pages: Vec<Page>) -> Result<Timeline, ScanError> {
    let mut it = pages.into_iter();
    let first = it
        .next()
        .ok_or_else(|| net_err("the GitHub answer is not in the expected shape"))?;
    let (base, head, count) = (first.base, first.head, first.count);
    let mut replaced = first.replaced;
    for p in it {
        if p.base != base || p.head != head || p.count != count {
            return Err(net_err("the pull request changed while def0 read it"));
        }
        replaced.extend(p.replaced);
    }
    let listed = u64::try_from(replaced.len()).unwrap_or(u64::MAX);
    if listed > count {
        return Err(net_err("the GitHub answer is not in the expected shape"));
    }
    let unseen = usize::try_from(count - listed)
        .ok()
        .filter(|n| *n <= MAX_PAGES * 100)
        .ok_or_else(|| {
            ScanError::new(
                ErrorKind::LimitExceeded,
                "the pull request has more force-pushes than def0 reads",
            )
        })?;
    replaced.extend(std::iter::repeat_n(None, unseen));
    Ok(Timeline {
        base,
        head,
        replaced,
    })
}

const OBJECT: &str = "query($o:String!,$r:String!,$s:GitObjectID!){repository(owner:$o,name:$r){object(oid:$s){__typename}}}";

/// Whether GitHub still has the commit `sha` (GraphQL `object`).
fn served(client: &Client, owner: &str, repo: &str, sha: &Sha) -> Result<bool, ScanError> {
    let data = client.graphql(OBJECT, &json!({ "o": owner, "r": repo, "s": sha.as_str() }))?;
    parse_served(&data)
}

fn parse_served(data: &Value) -> Result<bool, ScanError> {
    match data.pointer("/repository/object") {
        Some(Value::Null) => Ok(false),
        Some(o) if o.get("__typename").and_then(Value::as_str) == Some("Commit") => Ok(true),
        _ => Err(net_err("the GitHub answer is not in the expected shape")),
    }
}

/// A bare repository in a new private directory, removed when dropped.
pub struct Stage {
    dir: tempfile::TempDir,
}

impl Stage {
    /// # Errors
    /// ERROR when the directory or the repository cannot be made.
    pub fn new(git: &Git) -> Result<Self, ScanError> {
        let dir = tempfile::Builder::new()
            .prefix("def0-stage-")
            .tempdir_in(git.private_dir())
            .map_err(|_| ScanError::new(ErrorKind::Io, "cannot make the staging directory"))?;
        git.run(dir.path(), &["init", "--bare", "-q", "."], TIMEOUT, 1 << 20)?;
        Ok(Self { dir })
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Fetches the given commits by SHA from `url`. Nothing is checked out.
    ///
    /// # Errors
    /// ERROR when git fails (the caller decides what a failure means).
    pub fn fetch(&self, git: &Git, url: &str, shas: &[&Sha]) -> Result<(), ScanError> {
        let mut args = vec![
            "fetch",
            "--no-tags",
            "--quiet",
            "--no-recurse-submodules",
            url,
        ];
        args.extend(shas.iter().map(|s| s.as_str()));
        git.run(self.path(), &args, FETCH_TIMEOUT, 1 << 20)
            .map(|_| ())
    }
}

fn finding(id: RuleId, level: Level, path: String, msg: &'static str) -> Finding {
    Finding::new(id, level, SafePath::new(path), 0, 0, msg)
}

/// Scans every version of the pull request held in `stage` (fetched from
/// `url`): the head's diff from the merge base under `head/`, and each
/// commit of the head and of every replaced head under `commit/<sha>/`.
#[must_use]
pub fn scan_versions(
    git: &Git,
    stage: &Stage,
    url: &str,
    tl: &Timeline,
    served: &mut dyn FnMut(&Sha) -> Result<bool, ScanError>,
    policy: &Policy,
    rules: &[&dyn Rule],
) -> Report {
    let mut report = Report::new();
    if let Err(e) = scan_into(git, stage, url, tl, served, policy, rules, &mut report) {
        report.push_error(e);
    }
    report.sort();
    report
}

/// What a failed fetch of a replaced head means. Only a version GitHub no
/// longer has is one def0 cannot read (`Ok`, D0-GIT-002); a time or size
/// limit, or a version GitHub still has, is ERROR: an attacker can make a
/// version slow or large, never make it FLAG (D-033).
fn failed_fetch(
    e: ScanError,
    served: impl FnOnce() -> Result<bool, ScanError>,
) -> Result<(), ScanError> {
    if e.kind() != ErrorKind::Git {
        return Err(e);
    }
    if served()? {
        return Err(net_err(
            "GitHub has a replaced version that def0 could not fetch",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_into(
    git: &Git,
    stage: &Stage,
    url: &str,
    tl: &Timeline,
    served: &mut dyn FnMut(&Sha) -> Result<bool, ScanError>,
    policy: &Policy,
    rules: &[&dyn Rule],
    report: &mut Report,
) -> Result<(), ScanError> {
    let repo = stage.path();
    stage.fetch(git, url, &[&tl.base, &tl.head])?;
    // The base and head came: a replaced head GitHub does not serve is a
    // version def0 cannot read, not a network failure.
    let mut tips = vec![tl.head.clone()];
    for (k, r) in tl.replaced.iter().enumerate() {
        match r {
            Some(sha) => match stage.fetch(git, url, &[sha]) {
                Ok(()) => tips.push(sha.clone()),
                Err(e) => {
                    failed_fetch(e, || served(sha))?;
                    report.push_finding(finding(
                        REPLACED_UNREAD,
                        Level::Flag,
                        format!("force-push/{k}/{sha}"),
                        REPLACED_UNREAD_MSG,
                    ));
                }
            },
            None => report.push_finding(finding(
                REPLACED_UNREAD,
                Level::Flag,
                format!("force-push/{k}"),
                REPLACED_UNREAD_MSG,
            )),
        }
    }
    let mb = git.merge_base(repo, &tl.base, &tl.head)?;
    let diff = git.diff(repo, &mb, &tl.head)?;
    report.absorb(scan_patch(&diff, policy, rules), "head");
    let empty = git.empty_tree(repo)?;
    // Every file the pull request modifies, whole as the head has it: code
    // that joins a half already in the base is judged together (D-047).
    let modified = git.modified_paths(repo, &mb, &tl.head)?;
    for batch in modified.chunks(PATHS_PER_DIFF) {
        let whole = git.diff_paths(repo, &empty, &tl.head, batch)?;
        report.absorb(scan_patch(&whole, policy, rules), "file");
    }
    let in_head: HashSet<Sha> = git
        .commits(
            repo,
            std::slice::from_ref(&tl.head),
            std::slice::from_ref(&tl.base),
            MAX_COMMITS,
        )?
        .into_iter()
        .map(|(c, _)| c)
        .collect();
    // Each replaced version as a whole, from its merge base: code split
    // across two of its commits is judged together, as the head's is.
    for v in tips.iter().skip(1) {
        let prefix = format!("version/{v}");
        let mb = git.merge_base(repo, &tl.base, v)?;
        let r = scan_patch(&git.diff(repo, &mb, v)?, policy, rules);
        if r.findings().iter().any(|f| f.verdict() == Verdict::Block) {
            report.push_finding(finding(
                REPLACED_BLOCK,
                Level::Block,
                prefix.clone(),
                REPLACED_BLOCK_MSG,
            ));
        }
        report.absorb(r, &prefix);
    }
    let all = git.commits(repo, &tips, std::slice::from_ref(&tl.base), MAX_COMMITS)?;
    for (commit, parent) in &all {
        let prefix = format!("commit/{commit}");
        let r = crate::scan_commit(git, repo, commit, parent.as_ref(), policy, rules, &empty)
            .map_err(|e| e.under(&prefix))?;
        let blocked = r.findings().iter().any(|f| f.verdict() == Verdict::Block);
        if blocked && !in_head.contains(commit) {
            report.push_finding(finding(
                REPLACED_BLOCK,
                Level::Block,
                prefix.clone(),
                REPLACED_BLOCK_MSG,
            ));
        }
        report.absorb(r, &prefix);
    }
    Ok(())
}

/// `scan-pr <OWNER/REPO> <N>` (SPEC §16). Returns the report and the head SHA
/// (for the verdict file), when the timeline gave one.
#[must_use]
pub fn scan_pr(
    owner: &str,
    repo: &str,
    number: u64,
    policy: &Policy,
    rules: &[&dyn Rule],
) -> (Report, Option<Sha>) {
    let run = || -> Result<(Report, Sha), ScanError> {
        let token = crate::github::Token::from_env()?;
        let client = Client::new(token);
        let tl = timeline(&client, owner, repo, number)?;
        let mut git = Git::new()?;
        git.allow_https();
        git.set_env_config(
            "http.https://github.com/.extraheader",
            &client.token().basic_header(),
        );
        let stage = Stage::new(&git)?;
        let url = format!("https://github.com/{owner}/{repo}.git");
        Ok((
            scan_versions(
                &git,
                &stage,
                &url,
                &tl,
                &mut |sha| served(&client, owner, repo, sha),
                policy,
                rules,
            ),
            tl.head,
        ))
    };
    match run() {
        Ok((r, head)) => (r, Some(head)),
        Err(e) => {
            let mut r = Report::new();
            r.push_error(e);
            (r, None)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sha(c: char) -> String {
        c.to_string().repeat(40)
    }

    fn page(nodes: Value, next: Option<&str>) -> Value {
        json!({"repository": {"pullRequest": {
            "baseRefOid": sha('a'), "headRefOid": sha('b'),
            "timelineItems": {"filteredCount": 2, "pageInfo": {"hasNextPage": next.is_some(), "endCursor": next}, "nodes": nodes}
        }}})
    }

    const MARKER: &str = "DEF0CANARY7Q";
    const PAYLOAD: &str = "import base64\nexec(base64.b64decode(B))\n";

    fn g(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    /// A "GitHub" repository: main, then a pull request branch whose first
    /// version (`v1_file` with `v1_text`) a force-push replaced with a
    /// benign version. Returns (dir, base, replaced head, current head).
    fn server(v1_text: &str) -> (tempfile::TempDir, Sha, Sha, Sha) {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        g(r, &["init", "-q", "-b", "main", "."]);
        // GitHub serves any commit of the repository by SHA.
        g(r, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(r.join("a.py"), format!("# {MARKER}\nprint(1)\n")).unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "base"]);
        let base = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["checkout", "-qb", "pr"]);
        std::fs::write(r.join("b.py"), format!("# {MARKER}\n{v1_text}")).unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "v1"]);
        let v1 = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        // The force-push: v1 is no longer on any branch.
        g(r, &["reset", "-q", "--hard", "main"]);
        std::fs::write(r.join("b.py"), format!("# {MARKER}\nprint(2)\n")).unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "v2"]);
        let v2 = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        (d, base, v1, v2)
    }

    fn run(dir: &Path, tl: &Timeline) -> Report {
        let mut git = Git::new().unwrap();
        git.allow_file_remotes();
        let stage = Stage::new(&git).unwrap();
        let url = format!("file://{}", dir.display());
        let policy = Policy::embedded_default().unwrap();
        scan_versions(
            &git,
            &stage,
            &url,
            tl,
            &mut |_| Ok(false),
            &policy,
            def0_rules::ALL,
        )
    }

    fn ids(r: &Report) -> Vec<String> {
        r.findings()
            .iter()
            .map(|f| f.rule_id().as_str().to_owned())
            .collect()
    }

    #[test]
    fn a_replaced_version_that_carried_a_payload_blocks() {
        let (d, base, v1, v2) = server(PAYLOAD);
        let tl = Timeline {
            base,
            head: v2,
            replaced: vec![Some(v1.clone())],
        };
        let r = run(d.path(), &tl);
        assert_eq!(r.verdict(), Verdict::Block, "{r:?}");
        assert!(ids(&r).contains(&"D0-GIT-001".to_owned()), "{r:?}");
        let git001 = r
            .findings()
            .iter()
            .find(|f| f.rule_id().as_str() == "D0-GIT-001")
            .unwrap();
        assert_eq!(git001.path().shown(), format!("commit/{v1}"));
        for f in r.findings() {
            assert!(!f.path().shown().contains(MARKER));
        }
        // Without the timeline's replaced head, the current head is clean.
        let tl = Timeline {
            replaced: vec![],
            ..tl
        };
        assert_eq!(run(d.path(), &tl).verdict(), Verdict::Clean);
    }

    #[test]
    fn a_clean_rebase_is_clean() {
        let (d, base, v1, v2) = server("print(3)\n");
        let tl = Timeline {
            base,
            head: v2,
            replaced: vec![Some(v1)],
        };
        let r = run(d.path(), &tl);
        assert_eq!(r.verdict(), Verdict::Clean, "{r:?}");
        assert!(r.files_scanned() >= 2);
    }

    #[test]
    fn a_version_def0_cannot_read_is_flagged_and_a_missing_head_is_an_error() {
        let (d, base, _v1, v2) = server(PAYLOAD);
        let gone = Sha::new(&"e".repeat(40)).unwrap();
        let tl = Timeline {
            base: base.clone(),
            head: v2.clone(),
            replaced: vec![Some(gone), None],
        };
        let r = run(d.path(), &tl);
        assert_eq!(r.verdict(), Verdict::Flag, "{r:?}");
        assert_eq!(ids(&r), vec!["D0-GIT-002", "D0-GIT-002"]);
        // The head itself cannot be fetched: ERROR, not a clean scan.
        let tl = Timeline {
            base,
            head: Sha::new(&"f".repeat(40)).unwrap(),
            replaced: vec![],
        };
        assert_eq!(run(d.path(), &tl).verdict(), Verdict::Error);
    }

    #[test]
    fn timeline_pages_are_read_strictly() {
        let ev = |o: Value| json!({"__typename": "HeadRefForcePushedEvent", "beforeCommit": o});
        let p = parse_page(&page(
            json!([ev(json!({"oid": sha('c')})), ev(Value::Null)]),
            Some("x"),
        ))
        .unwrap();
        assert_eq!(
            (p.base.as_str(), p.head.as_str(), p.count),
            (sha('a').as_str(), sha('b').as_str(), 2)
        );
        assert_eq!(p.replaced, vec![Sha::new(&sha('c')), None]);
        assert_eq!(p.next.as_deref(), Some("x"));
        // A malformed SHA is a version def0 cannot read, not a silent skip.
        let p = parse_page(&page(json!([ev(json!({"oid": "--upload-pack=x"}))]), None)).unwrap();
        assert_eq!((p.replaced, p.next), (vec![None], None));
        // Wrong shapes are ERROR.
        for bad in [
            json!({"repository": {"pullRequest": null}}),
            json!({"repository": null}),
            page(json!([{"__typename": "IssueComment"}]), None),
            page(json!({}), None),
            json!({"repository": {"pullRequest": {"baseRefOid": "x", "headRefOid": sha('b'), "timelineItems": {"pageInfo": {"hasNextPage": false}, "nodes": []}}}}),
            json!({"repository": {"pullRequest": {"baseRefOid": sha('a'), "headRefOid": sha('b'), "timelineItems": {"filteredCount": 0, "nodes": []}}}}),
            json!({"repository": {"pullRequest": {"baseRefOid": sha('a'), "headRefOid": sha('b'), "timelineItems": {"pageInfo": {"hasNextPage": false}, "nodes": []}}}}),
            json!({"repository": {"pullRequest": {"baseRefOid": sha('a'), "headRefOid": sha('b'), "timelineItems": {"filteredCount": -1, "pageInfo": {"hasNextPage": false}, "nodes": []}}}}),
            page(json!([]), Some("")),
        ] {
            assert!(parse_page(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pages_are_followed_and_capped() {
        let ev =
            json!({"__typename": "HeadRefForcePushedEvent", "beforeCommit": {"oid": sha('c')}});
        let mut seen = Vec::new();
        let tl = read_pages(|c| {
            seen.push(c.map(str::to_owned));
            Ok(page(
                json!([ev.clone()]),
                if c.is_none() { Some("p2") } else { None },
            ))
        })
        .unwrap();
        assert_eq!(seen, vec![None, Some("p2".to_owned())]);
        assert_eq!(tl.replaced.len(), 2);
        // A timeline that never ends is a limit, not a loop.
        let mut calls = 0;
        let r = read_pages(|_| {
            calls += 1;
            Ok(page(json!([]), Some("again")))
        });
        assert!(r.is_err());
        assert_eq!(calls, MAX_PAGES);
    }

    fn pg(count: u64, shas: &[char], head: char) -> Page {
        Page {
            base: Sha::new(&sha('a')).unwrap(),
            head: Sha::new(&sha(head)).unwrap(),
            count,
            replaced: shas.iter().map(|c| Sha::new(&sha(*c))).collect(),
            next: None,
        }
    }

    #[test]
    fn events_github_counts_but_does_not_list_are_unreadable_versions() {
        // Listed in full over two pages.
        let tl = join_pages(vec![pg(3, &['c', 'd'], 'b'), pg(3, &['e'], 'b')]).unwrap();
        assert_eq!(tl.replaced.len(), 3);
        assert!(tl.replaced.iter().all(Option::is_some));
        // Counted 5, listed 0: five versions def0 cannot read, never "none".
        let tl = join_pages(vec![pg(5, &[], 'b')]).unwrap();
        assert_eq!(tl.replaced, vec![None; 5]);
        // Counted 1, listed 2: the answer is wrong.
        assert!(join_pages(vec![pg(1, &['c', 'd'], 'b')]).is_err());
        // The count or the head moving between pages: ERROR.
        assert!(join_pages(vec![pg(2, &['c'], 'b'), pg(3, &['d'], 'b')]).is_err());
        assert!(join_pages(vec![pg(2, &['c'], 'b'), pg(2, &['d'], 'f')]).is_err());
        // An absurd count is a limit, not millions of findings.
        assert!(join_pages(vec![pg(u64::MAX, &[], 'b')]).is_err());
        assert!(join_pages(vec![]).is_err());
    }

    #[test]
    fn a_payload_split_across_two_commits_of_a_replaced_version_blocks() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        g(r, &["init", "-q", "-b", "main", "."]);
        g(r, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(r.join("a.py"), format!("# {MARKER}\nprint(1)\n")).unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "base"]);
        let base = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["checkout", "-qb", "pr"]);
        std::fs::write(r.join("b.py"), "import base64\nx = base64.b64decode(B)\n").unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "v1a"]);
        std::fs::write(
            r.join("b.py"),
            "import base64\nx = base64.b64decode(B)\nexec(x)\n",
        )
        .unwrap();
        g(r, &["commit", "-qam", "v1b"]);
        let v1 = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["reset", "-q", "--hard", "main"]);
        std::fs::write(r.join("b.py"), "print(2)\n").unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "v2"]);
        let v2 = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        let tl = Timeline {
            base,
            head: v2,
            replaced: vec![Some(v1.clone())],
        };
        let rep = run(r, &tl);
        assert_eq!(rep.verdict(), Verdict::Block, "{rep:?}");
        assert!(
            rep.findings()
                .iter()
                .any(|f| f.rule_id().as_str() == "D0-GIT-001"
                    && f.path().shown() == format!("version/{v1}")),
            "{rep:?}"
        );
    }

    #[test]
    fn a_pull_request_that_completes_a_payload_already_in_the_base_blocks() {
        // The base holds the decode, the pull request adds only the exec to
        // the same file: the patch alone has half the payload, the file as
        // the head has it has all of it (D-047).
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        g(r, &["init", "-q", "-b", "main", "."]);
        g(r, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        std::fs::write(
            r.join("b.py"),
            format!("# {MARKER}\nimport base64\nx = base64.b64decode(B)\n"),
        )
        .unwrap();
        std::fs::write(r.join("a.py"), "print(1)\n").unwrap();
        g(r, &["add", "."]);
        g(r, &["commit", "-qm", "base"]);
        let base = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["checkout", "-qb", "pr"]);
        std::fs::write(
            r.join("b.py"),
            format!("# {MARKER}\nimport base64\nx = base64.b64decode(B)\nexec(x)\n"),
        )
        .unwrap();
        g(r, &["commit", "-qam", "v1"]);
        let head = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        let tl = Timeline {
            base,
            head,
            replaced: vec![],
        };
        let rep = run(r, &tl);
        assert_eq!(rep.verdict(), Verdict::Block, "{rep:?}");
        assert!(
            rep.findings()
                .iter()
                .any(|f| f.verdict() == Verdict::Block && f.path().shown() == "file/b.py"),
            "{rep:?}"
        );
        // Only the modified file is read whole: a.py is not in the report.
        for f in rep.findings() {
            assert!(!f.path().shown().contains("a.py"), "{rep:?}");
            assert!(!f.path().shown().contains(MARKER));
        }
    }

    #[test]
    fn a_modified_file_whose_name_is_not_utf8_is_an_error() {
        use std::os::unix::ffi::OsStrExt;
        // The name goes into the index as bytes: APFS refuses it on disk.
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        g(r, &["init", "-q", "-b", "main", "."]);
        g(r, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let name = std::ffi::OsStr::from_bytes(b"b\xff.py");
        let put = |text: &str| {
            std::fs::write(r.join("blob"), text).unwrap();
            let blob = g(r, &["hash-object", "-w", "blob"]);
            // `--cacheinfo mode,sha,path` with the path as bytes.
            let mut info = std::ffi::OsString::from(format!("100644,{blob},"));
            info.push(name);
            let out = std::process::Command::new("git")
                .current_dir(r)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["update-index", "--add", "--cacheinfo"])
                .arg(info)
                .output()
                .unwrap();
            assert!(out.status.success());
        };
        put("print(1)\n");
        g(r, &["commit", "-qm", "base"]);
        let base = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        g(r, &["checkout", "-qb", "pr"]);
        put("print(2)\n");
        g(r, &["commit", "-qm", "v1"]);
        let head = Sha::new(&g(r, &["rev-parse", "HEAD"])).unwrap();
        let tl = Timeline {
            base,
            head,
            replaced: vec![],
        };
        let rep = run(r, &tl);
        assert_eq!(rep.verdict(), Verdict::Error, "{rep:?}");
        // The head patch already refuses the name; the whole-file pass
        // refuses it on its own too, rather than reading a lossy copy.
        assert!(
            rep.errors()
                .iter()
                .any(|e| e.detail() == "a modified path is not UTF-8"),
            "{rep:?}"
        );
    }

    #[test]
    fn only_a_version_github_no_longer_has_is_unreadable() {
        let (d, base, _v1, v2) = server(PAYLOAD);
        let gone = Sha::new(&"e".repeat(40)).unwrap();
        let tl = Timeline {
            base,
            head: v2,
            replaced: vec![Some(gone)],
        };
        let mut git = Git::new().unwrap();
        git.allow_file_remotes();
        let stage = Stage::new(&git).unwrap();
        let url = format!("file://{}", d.path().display());
        let policy = Policy::embedded_default().unwrap();
        // GitHub says it still has the commit: the failed fetch is ERROR.
        let r = scan_versions(
            &git,
            &stage,
            &url,
            &tl,
            &mut |_| Ok(true),
            &policy,
            def0_rules::ALL,
        );
        assert_eq!(r.verdict(), Verdict::Error, "{r:?}");
        // GitHub cannot say: ERROR.
        let r = scan_versions(
            &git,
            &stage,
            &url,
            &tl,
            &mut |_| Err(net_err("x")),
            &policy,
            def0_rules::ALL,
        );
        assert_eq!(r.verdict(), Verdict::Error, "{r:?}");
        // A time or size limit is ERROR without asking GitHub.
        let mut asked = false;
        let lim = ScanError::new(ErrorKind::LimitExceeded, "git ran longer than def0 allows");
        assert!(
            failed_fetch(lim, || {
                asked = true;
                Ok(false)
            })
            .is_err()
        );
        assert!(!asked);
        assert!(failed_fetch(ScanError::new(ErrorKind::Git, "git failed"), || Ok(false)).is_ok());
        assert!(failed_fetch(ScanError::new(ErrorKind::Git, "git failed"), || Ok(true)).is_err());
    }

    #[test]
    fn the_object_answer_is_read_strictly() {
        assert!(!parse_served(&json!({"repository": {"object": null}})).unwrap());
        assert!(
            parse_served(&json!({"repository": {"object": {"__typename": "Commit"}}})).unwrap()
        );
        for bad in [
            json!({"repository": null}),
            json!({}),
            json!({"repository": {"object": {"__typename": "Blob"}}}),
            json!({"repository": {}}),
        ] {
            assert!(parse_served(&bad).is_err(), "{bad}");
        }
    }
}
