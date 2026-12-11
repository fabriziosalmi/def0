//! `audit-fleet` (SPEC §16, D-030): the hardening of every repository of a
//! GitHub owner, read only. What to change is written as a shell script for a
//! human to review; def0 never runs it and never changes a setting.

use def0_core::{ErrorKind, Finding, Level, Report, RuleId, SafePath, ScanError};
use serde_json::{Value, json};

use crate::github::{Client, Rest, split_repo, valid_owner};

pub const UNPROTECTED: RuleId = RuleId::from_static("D0-GIT-003");
pub const ACTIONS: RuleId = RuleId::from_static("D0-GIT-004");

/// More pages of 100 repositories than this is ERROR.
pub const MAX_PAGES: usize = 50;
/// A branch with this many active rules or more is ERROR (one page of 100).
const MAX_RULES: usize = 100;

const REPOS: &str = "query($o:String!,$c:String){repositoryOwner(login:$o){repositories(first:100,after:$c,ownerAffiliations:[OWNER]){totalCount pageInfo{hasNextPage endCursor} nodes{name isArchived isFork isPrivate owner{login} defaultBranchRef{name branchProtectionRule{allowsForcePushes allowsDeletions isAdminEnforced bypassForcePushAllowances{totalCount}}}}}}}";

fn shape() -> ScanError {
    ScanError::new(
        ErrorKind::Network,
        "the GitHub answer is not in the expected shape",
    )
}

/// One weakness of one repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Issue {
    /// The default branch accepts force-pushes or deletion.
    Unprotected,
    /// Workflows get a write `GITHUB_TOKEN` by default.
    WriteToken,
    /// Workflows can approve pull requests.
    ApprovesReviews,
    /// Public repository: fork pull requests of some outside contributors run
    /// workflows without approval.
    ForkRunsUnapproved,
    /// Private repository: fork pull requests run workflows with a write
    /// token, with secrets, or without approval.
    PrivateForkUnsafe,
}

impl Issue {
    #[must_use]
    pub fn rule(self) -> RuleId {
        match self {
            Self::Unprotected => UNPROTECTED,
            _ => ACTIONS,
        }
    }

    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Self::Unprotected => {
                "The default branch is not protected against force-push and deletion: whoever can push can rewrite or remove its history. Protect it with a ruleset or a branch protection rule."
            }
            Self::WriteToken => {
                "GitHub Actions workflows get a write GITHUB_TOKEN by default. Set the default to read and grant write per job."
            }
            Self::ApprovesReviews => {
                "GitHub Actions workflows can approve pull requests, so a workflow can satisfy a required review. Turn it off."
            }
            Self::ForkRunsUnapproved => {
                "Workflows from fork pull requests of some outside contributors run without approval. Require approval for all external contributors."
            }
            Self::PrivateForkUnsafe => {
                "Workflows from fork pull requests run with a write token, with secrets, or without approval. Require approval and send neither."
            }
        }
    }
}

/// A repository to audit (neither archived nor a fork).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    pub name: String,
    pub private: bool,
    /// The default branch; `None` for an empty repository.
    pub branch: Option<String>,
    /// The classic protection rule of the default branch: (blocks
    /// force-pushes, blocks deletion), each for everyone, the owner included.
    pub classic: Option<(bool, bool)>,
}

#[derive(Debug)]
struct Page {
    total: u64,
    listed: u64,
    repos: Vec<Repo>,
    next: Option<String>,
}

fn parse_page(data: &Value, owner: &str) -> Result<Page, ScanError> {
    let conn = data
        .pointer("/repositoryOwner/repositories")
        .filter(|v| v.is_object())
        .ok_or_else(|| ScanError::new(ErrorKind::Network, "GitHub has no such owner"))?;
    let total = conn
        .get("totalCount")
        .and_then(Value::as_u64)
        .ok_or_else(shape)?;
    let nodes = conn
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(shape)?;
    let mut repos = Vec::new();
    for n in nodes {
        let flag = |k: &str| n.get(k).and_then(Value::as_bool).ok_or_else(shape);
        let (archived, fork, private) = (flag("isArchived")?, flag("isFork")?, flag("isPrivate")?);
        let login = n
            .pointer("/owner/login")
            .and_then(Value::as_str)
            .ok_or_else(shape)?;
        let name = n.get("name").and_then(Value::as_str).ok_or_else(shape)?;
        // Every name reaches a URL and the remediation script: only the
        // characters GitHub allows, and only this owner's repositories.
        if !login.eq_ignore_ascii_case(owner) || split_repo(&format!("{owner}/{name}")).is_none() {
            return Err(shape());
        }
        let (branch, classic) = match n.get("defaultBranchRef") {
            Some(Value::Null) => (None, None),
            Some(r) => {
                let b = r
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|b| (1..=255).contains(&b.len()) && !b.chars().any(char::is_control))
                    .ok_or_else(shape)?;
                let classic = match r.get("branchProtectionRule") {
                    Some(Value::Null) => None,
                    Some(p) => {
                        let f = |k: &str| p.get(k).and_then(Value::as_bool).ok_or_else(shape);
                        let bypass = p
                            .pointer("/bypassForcePushAllowances/totalCount")
                            .and_then(Value::as_u64)
                            .ok_or_else(shape)?;
                        // Without admin enforcement the rule does not bind
                        // admins, so not a stolen owner token (D-032).
                        let admins = f("isAdminEnforced")?;
                        Some((
                            admins && !f("allowsForcePushes")? && bypass == 0,
                            admins && !f("allowsDeletions")?,
                        ))
                    }
                    None => return Err(shape()),
                };
                (Some(b.to_owned()), classic)
            }
            None => return Err(shape()),
        };
        if !archived && !fork {
            repos.push(Repo {
                name: name.to_owned(),
                private,
                branch,
                classic,
            });
        }
    }
    let next = match conn
        .pointer("/pageInfo/hasNextPage")
        .and_then(Value::as_bool)
    {
        Some(true) => Some(
            conn.pointer("/pageInfo/endCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty() && c.len() <= 256)
                .ok_or_else(shape)?
                .to_owned(),
        ),
        Some(false) => None,
        None => return Err(shape()),
    };
    Ok(Page {
        total,
        listed: u64::try_from(nodes.len()).unwrap_or(u64::MAX),
        repos,
        next,
    })
}

/// Every repository of the owner to audit. The count GitHub gives must equal
/// the repositories it lists, so none goes unaudited without an ERROR.
fn read_repos(
    owner: &str,
    mut fetch: impl FnMut(Option<&str>) -> Result<Value, ScanError>,
) -> Result<Vec<Repo>, ScanError> {
    let mut cursor: Option<String> = None;
    let mut total: Option<u64> = None;
    let mut listed = 0u64;
    let mut repos = Vec::new();
    for _ in 0..MAX_PAGES {
        let page = parse_page(&fetch(cursor.as_deref())?, owner)?;
        if *total.get_or_insert(page.total) != page.total {
            return Err(ScanError::new(
                ErrorKind::Network,
                "the owner's repositories changed while def0 read them",
            ));
        }
        listed += page.listed;
        repos.extend(page.repos);
        cursor = page.next;
        if cursor.is_none() {
            return if Some(listed) == total {
                Ok(repos)
            } else {
                Err(ScanError::new(
                    ErrorKind::Network,
                    "GitHub listed another number of repositories than it counts",
                ))
            };
        }
    }
    Err(ScanError::new(
        ErrorKind::LimitExceeded,
        "the owner has more repositories than def0 reads",
    ))
}

/// Protected when force-push and deletion are both blocked for everyone, each
/// by the classic rule or by an active ruleset rule whose ruleset `binds`
/// (`rules` is the answer of `rules/branches/<branch>`).
fn branch_protected(
    classic: Option<(bool, bool)>,
    rules: &Value,
    binds: &mut dyn FnMut(&Value) -> Result<bool, ScanError>,
) -> Result<bool, ScanError> {
    let rules = rules.as_array().ok_or_else(shape)?;
    if rules.len() >= MAX_RULES {
        return Err(ScanError::new(
            ErrorKind::LimitExceeded,
            "the default branch has more rules than def0 reads",
        ));
    }
    let (mut no_force, mut no_delete) = classic.unwrap_or((false, false));
    for r in rules {
        match r.get("type").and_then(Value::as_str).ok_or_else(shape)? {
            "non_fast_forward" if !no_force => no_force = binds(r)?,
            "deletion" if !no_delete => no_delete = binds(r)?,
            _ => {}
        }
    }
    Ok(no_force && no_delete)
}

/// Whether the ruleset a rule comes from binds everyone: active, and no
/// bypass actor but ones limited to pull requests (a force-push or a
/// deletion is never a pull request). A ruleset def0 cannot read from here
/// (an enterprise's) does not count.
fn ruleset_binds(
    owner: &str,
    repo: &str,
    rule: &Value,
    rest: &mut dyn FnMut(&str) -> Result<Rest, ScanError>,
) -> Result<bool, ScanError> {
    let id = rule
        .get("ruleset_id")
        .and_then(Value::as_u64)
        .ok_or_else(shape)?;
    let source = rule.get("ruleset_source").and_then(Value::as_str);
    let path = match rule.get("ruleset_source_type").and_then(Value::as_str) {
        Some("Repository") => format!("repos/{owner}/{repo}/rulesets/{id}"),
        Some("Organization") => match source.filter(|o| valid_owner(o)) {
            Some(org) => format!("orgs/{org}/rulesets/{id}"),
            None => return Err(shape()),
        },
        Some(_) => return Ok(false),
        None => return Err(shape()),
    };
    let rs = found(rest(&path)?)?;
    let active = rs
        .get("enforcement")
        .and_then(Value::as_str)
        .ok_or_else(shape)?
        == "active";
    let actors = rs
        .get("bypass_actors")
        .and_then(Value::as_array)
        .ok_or_else(shape)?;
    let mut only_prs = true;
    for a in actors {
        only_prs &= a
            .get("bypass_mode")
            .and_then(Value::as_str)
            .ok_or_else(shape)?
            == "pull_request";
    }
    Ok(active && only_prs)
}

fn found(r: Rest) -> Result<Value, ScanError> {
    match r {
        Rest::Found(v) => Ok(v),
        Rest::NotFound => Err(ScanError::new(
            ErrorKind::Network,
            "GitHub has no such repository setting",
        )),
    }
}

/// Percent-encodes everything but the unreserved characters (a branch name
/// in a URL path).
fn pct(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn audit_repo(
    owner: &str,
    r: &Repo,
    rest: &mut dyn FnMut(&str) -> Result<Rest, ScanError>,
) -> Result<Vec<Issue>, ScanError> {
    let base = format!("repos/{owner}/{}", r.name);
    let mut issues = Vec::new();
    if let Some(b) = &r.branch {
        let rules = found(rest(&format!(
            "{base}/rules/branches/{}?per_page=100",
            pct(b)
        ))?)?;
        let mut binds = |rule: &Value| ruleset_binds(owner, &r.name, rule, &mut *rest);
        if !branch_protected(r.classic, &rules, &mut binds)? {
            issues.push(Issue::Unprotected);
        }
    }
    let perm = found(rest(&format!("{base}/actions/permissions"))?)?;
    if !perm
        .get("enabled")
        .and_then(Value::as_bool)
        .ok_or_else(shape)?
    {
        // Actions off: no workflow runs, so no token or approval to judge.
        return Ok(issues);
    }
    let wf = found(rest(&format!("{base}/actions/permissions/workflow"))?)?;
    match wf
        .get("default_workflow_permissions")
        .and_then(Value::as_str)
    {
        Some("read") => {}
        Some("write") => issues.push(Issue::WriteToken),
        _ => return Err(shape()),
    }
    if wf
        .get("can_approve_pull_request_reviews")
        .and_then(Value::as_bool)
        .ok_or_else(shape)?
    {
        issues.push(Issue::ApprovesReviews);
    }
    if r.private {
        let f = found(rest(&format!(
            "{base}/actions/permissions/fork-pr-workflows-private-repos"
        ))?)?;
        let b = |k: &str| f.get(k).and_then(Value::as_bool).ok_or_else(shape);
        let (run, write, secrets, approval) = (
            b("run_workflows_from_fork_pull_requests")?,
            b("send_write_tokens_to_workflows")?,
            b("send_secrets_and_variables")?,
            b("require_approval_for_fork_pr_workflows")?,
        );
        if run && (write || secrets || !approval) {
            issues.push(Issue::PrivateForkUnsafe);
        }
    } else {
        let f = found(rest(&format!(
            "{base}/actions/permissions/fork-pr-contributor-approval"
        ))?)?;
        match f.get("approval_policy").and_then(Value::as_str) {
            Some("all_external_contributors") => {}
            Some("first_time_contributors" | "first_time_contributors_new_to_github") => {
                issues.push(Issue::ForkRunsUnapproved);
            }
            _ => return Err(shape()),
        }
    }
    Ok(issues)
}

/// What the audit found: the report and, per repository, its issues (for
/// the remediation script).
pub struct Audit {
    pub report: Report,
    pub issues: Vec<(String, Issue)>,
}

/// The audit over any GraphQL page source and REST reader (tests give fakes).
pub fn audit_with(
    owner: &str,
    gql: impl FnMut(Option<&str>) -> Result<Value, ScanError>,
    rest: &mut dyn FnMut(&str) -> Result<Rest, ScanError>,
) -> Audit {
    let mut report = Report::new();
    let mut issues = Vec::new();
    if !valid_owner(owner) {
        report.push_error(ScanError::new(
            ErrorKind::Input,
            "the owner is not a GitHub user or organization name",
        ));
        return Audit { report, issues };
    }
    let repos = match read_repos(owner, gql) {
        Ok(r) => r,
        Err(e) => {
            report.push_error(e);
            return Audit { report, issues };
        }
    };
    for r in &repos {
        let path = format!("github/{owner}/{}", r.name);
        match audit_repo(owner, r, rest) {
            Ok(found) => {
                for i in found {
                    report.push_finding(Finding::new(
                        i.rule(),
                        Level::Flag,
                        SafePath::new(path.clone()),
                        0,
                        0,
                        i.message(),
                    ));
                    issues.push((r.name.clone(), i));
                }
            }
            Err(e) => report.push_error(e.under(&path)),
        }
    }
    report.set_files_scanned(u64::try_from(repos.len()).unwrap_or(u64::MAX));
    report.sort();
    Audit { report, issues }
}

/// `audit-fleet <OWNER>` against GitHub. The owner is checked before the
/// token: a name GitHub cannot have never needs one.
#[must_use]
pub fn audit_fleet(owner: &str) -> Audit {
    match crate::github::Token::from_env().map(Client::new) {
        Ok(client) => audit_with(
            owner,
            |c| client.graphql(REPOS, &json!({ "o": owner, "c": c })),
            &mut |p| client.get(p),
        ),
        Err(e) => audit_with(owner, |_| Err(e.clone()), &mut |_| Err(e.clone())),
    }
}

const RULESET: &str = r#"{"name":"def0: protect the default branch","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}"#;

/// The remediation script: one `gh api` call per setting to change. Owner
/// and repository names passed the GitHub name check, so they hold only
/// `[A-Za-z0-9._-]` and are quoted besides.
#[must_use]
pub fn remediation(owner: &str, issues: &[(String, Issue)]) -> String {
    let mut s = format!(
        "#!/bin/sh\n\
         # def0 audit-fleet: what to change in the repositories of {owner}.\n\
         # def0 never runs this script. Read every call and run only the ones you want.\n\
         # Each call changes one setting of one repository through the GitHub API (gh).\n\
         # Rulesets on private repositories need a paid plan; the call fails otherwise.\n\
         set -eu\n"
    );
    let mut done_workflow: Vec<&str> = Vec::new();
    for (repo, issue) in issues {
        let api = format!("'repos/{owner}/{repo}");
        let call = match issue {
            Issue::Unprotected => {
                format!("gh api --method POST {api}/rulesets' --input - <<'JSON'\n{RULESET}\nJSON")
            }
            Issue::WriteToken | Issue::ApprovesReviews => {
                if done_workflow.contains(&repo.as_str()) {
                    continue;
                }
                done_workflow.push(repo);
                format!(
                    "gh api --method PUT {api}/actions/permissions/workflow' -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false"
                )
            }
            Issue::ForkRunsUnapproved => format!(
                "gh api --method PUT {api}/actions/permissions/fork-pr-contributor-approval' -f approval_policy=all_external_contributors"
            ),
            Issue::PrivateForkUnsafe => format!(
                "gh api --method PUT {api}/actions/permissions/fork-pr-workflows-private-repos' -F run_workflows_from_fork_pull_requests=true -F send_write_tokens_to_workflows=false -F send_secrets_and_variables=false -F require_approval_for_fork_pr_workflows=true"
            ),
        };
        s.push_str(&format!(
            "\n# github/{owner}/{repo}: {}\n{call}\n",
            issue.rule().as_str()
        ));
    }
    s
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use def0_core::Verdict;
    use std::collections::HashMap;

    fn node(name: &str, private: bool, classic: Value) -> Value {
        json!({"name": name, "isArchived": false, "isFork": false, "isPrivate": private,
               "owner": {"login": "Acme"},
               "defaultBranchRef": {"name": "main", "branchProtectionRule": classic}})
    }

    /// A classic rule that binds admins and lets nobody force-push past it.
    fn cl(force: bool, delete: bool) -> Value {
        json!({"allowsForcePushes": force, "allowsDeletions": delete, "isAdminEnforced": true,
               "bypassForcePushAllowances": {"totalCount": 0}})
    }

    fn page(total: u64, nodes: Vec<Value>, next: Option<&str>) -> Value {
        json!({"repositoryOwner": {"repositories": {"totalCount": total,
            "pageInfo": {"hasNextPage": next.is_some(), "endCursor": next}, "nodes": nodes}}})
    }

    /// A fake GitHub: REST answers by path, 404 for any other path.
    fn rest_of(map: HashMap<String, Value>) -> impl FnMut(&str) -> Result<Rest, ScanError> {
        move |p: &str| Ok(map.get(p).cloned().map_or(Rest::NotFound, Rest::Found))
    }

    fn settings(
        repo: &str,
        rules: Value,
        workflow: Value,
        fork: Option<Value>,
        private_fork: Option<Value>,
    ) -> Vec<(String, Value)> {
        let b = format!("repos/acme/{repo}");
        // Ruleset rules come from ruleset 7, which nobody can bypass.
        let rules = match rules {
            Value::Array(a) => Value::Array(
                a.into_iter()
                    .map(|mut r| {
                        if r["type"].is_string() {
                            r["ruleset_source_type"] = json!("Repository");
                            r["ruleset_source"] = json!(format!("acme/{repo}"));
                            r["ruleset_id"] = json!(7);
                        }
                        r
                    })
                    .collect(),
            ),
            other => other,
        };
        let mut v = vec![
            (
                format!("{b}/rulesets/7"),
                json!({"enforcement": "active", "bypass_actors": []}),
            ),
            (format!("{b}/rules/branches/main?per_page=100"), rules),
            (format!("{b}/actions/permissions"), json!({"enabled": true})),
            (format!("{b}/actions/permissions/workflow"), workflow),
        ];
        if let Some(f) = fork {
            v.push((
                format!("{b}/actions/permissions/fork-pr-contributor-approval"),
                f,
            ));
        }
        if let Some(f) = private_fork {
            v.push((
                format!("{b}/actions/permissions/fork-pr-workflows-private-repos"),
                f,
            ));
        }
        v
    }

    fn safe_wf() -> Value {
        json!({"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false})
    }

    const MARKER: &str = "DEF0CANARY7Q";

    #[test]
    fn a_hardened_fleet_is_clean_and_a_weak_one_is_flagged() {
        let fp = cl(false, false);
        let nodes = vec![
            node("good", false, fp.clone()),
            node("ruleset", true, Value::Null),
            node("weak", false, cl(false, true)),
        ];
        let mut map: HashMap<String, Value> = HashMap::new();
        map.extend(settings(
            "good",
            json!([]),
            safe_wf(),
            Some(json!({"approval_policy": "all_external_contributors"})),
            None,
        ));
        map.extend(settings(
            "ruleset",
            json!([{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "pull_request"}]),
            safe_wf(),
            None,
            Some(json!({"run_workflows_from_fork_pull_requests": false, "send_write_tokens_to_workflows": true,
                        "send_secrets_and_variables": true, "require_approval_for_fork_pr_workflows": false})),
        ));
        let clean = audit_with(
            "acme",
            |_| Ok(page(2, nodes[..2].to_vec(), None)),
            &mut rest_of(map.clone()),
        );
        assert_eq!(clean.report.verdict(), Verdict::Clean, "{:?}", clean.report);
        assert_eq!(clean.report.files_scanned(), 2);
        map.extend(settings(
            "weak",
            json!([{"type": "non_fast_forward"}]),
            json!({"default_workflow_permissions": "write", "can_approve_pull_request_reviews": true}),
            Some(json!({"approval_policy": "first_time_contributors"})),
            None,
        ));
        let a = audit_with(
            "acme",
            |_| Ok(page(3, nodes.clone(), None)),
            &mut rest_of(map),
        );
        assert_eq!(a.report.verdict(), Verdict::Flag, "{:?}", a.report);
        assert_eq!(
            a.issues,
            vec![
                ("weak".to_owned(), Issue::Unprotected),
                ("weak".to_owned(), Issue::WriteToken),
                ("weak".to_owned(), Issue::ApprovesReviews),
                ("weak".to_owned(), Issue::ForkRunsUnapproved),
            ]
        );
        for f in a.report.findings() {
            assert_eq!(f.path().shown(), "github/acme/weak");
        }
        let s = remediation("acme", &a.issues);
        assert_eq!(s.matches("gh api").count(), 3, "{s}");
        assert!(s.contains("'repos/acme/weak/rulesets'"));
        assert!(s.contains("~DEFAULT_BRANCH"));
    }

    #[test]
    fn a_private_repository_running_fork_workflows_unsafely_is_flagged() {
        let mut map: HashMap<String, Value> = HashMap::new();
        for (name, w, s, a) in [
            ("w", true, false, true),
            ("s", false, true, true),
            ("a", false, false, false),
        ] {
            map.extend(settings(
                name,
                json!([{"type": "deletion"}, {"type": "non_fast_forward"}]),
                safe_wf(),
                None,
                Some(json!({"run_workflows_from_fork_pull_requests": true, "send_write_tokens_to_workflows": w,
                            "send_secrets_and_variables": s, "require_approval_for_fork_pr_workflows": a})),
            ));
        }
        let nodes = ["w", "s", "a"].map(|n| node(n, true, Value::Null)).to_vec();
        let a = audit_with(
            "acme",
            |_| Ok(page(3, nodes.clone(), None)),
            &mut rest_of(map),
        );
        assert_eq!(a.issues.len(), 3, "{:?}", a.report);
        assert!(a.issues.iter().all(|(_, i)| *i == Issue::PrivateForkUnsafe));
    }

    #[test]
    fn actions_off_skips_the_workflow_settings() {
        let mut map: HashMap<String, Value> = HashMap::new();
        map.insert(
            "repos/acme/off/rules/branches/main?per_page=100".into(),
            json!([]),
        );
        map.insert(
            "repos/acme/off/actions/permissions".into(),
            json!({"enabled": false}),
        );
        let fp = cl(false, false);
        let a = audit_with(
            "acme",
            |_| Ok(page(1, vec![node("off", false, fp.clone())], None)),
            &mut rest_of(map),
        );
        assert_eq!(a.report.verdict(), Verdict::Clean, "{:?}", a.report);
    }

    #[test]
    fn archived_forks_and_empty_repositories_are_handled() {
        let mut arch = node("old", false, Value::Null);
        arch["isArchived"] = json!(true);
        let mut fork = node("fork", false, Value::Null);
        fork["isFork"] = json!(true);
        let mut empty = node("empty", false, Value::Null);
        empty["defaultBranchRef"] = Value::Null;
        let mut map: HashMap<String, Value> = HashMap::new();
        map.insert(
            "repos/acme/empty/actions/permissions".into(),
            json!({"enabled": false}),
        );
        let a = audit_with(
            "acme",
            |_| {
                Ok(page(
                    3,
                    vec![arch.clone(), fork.clone(), empty.clone()],
                    None,
                ))
            },
            &mut rest_of(map),
        );
        // Only the empty repository is audited, and it has no branch to protect.
        assert_eq!(a.report.verdict(), Verdict::Clean, "{:?}", a.report);
        assert_eq!(a.report.files_scanned(), 1);
    }

    #[test]
    fn missing_or_strange_answers_are_errors() {
        let fp = cl(false, false);
        let good = || {
            let mut m: HashMap<String, Value> = HashMap::new();
            m.extend(settings(
                "r",
                json!([]),
                safe_wf(),
                Some(json!({"approval_policy": "all_external_contributors"})),
                None,
            ));
            m
        };
        let run = |m: HashMap<String, Value>, nodes: Vec<Value>, total: u64| {
            audit_with(
                "acme",
                |_| Ok(page(total, nodes.clone(), None)),
                &mut rest_of(m),
            )
            .report
        };
        assert_eq!(
            run(good(), vec![node("r", false, fp.clone())], 1).verdict(),
            Verdict::Clean
        );
        // A setting GitHub does not have, an unknown value, a missing field.
        let mut m = good();
        m.remove("repos/acme/r/actions/permissions/fork-pr-contributor-approval");
        assert_eq!(
            run(m, vec![node("r", false, fp.clone())], 1).verdict(),
            Verdict::Error
        );
        let mut m = good();
        m.insert(
            "repos/acme/r/actions/permissions/fork-pr-contributor-approval".into(),
            json!({"approval_policy": "nobody"}),
        );
        assert_eq!(
            run(m, vec![node("r", false, fp.clone())], 1).verdict(),
            Verdict::Error
        );
        for wf in [
            json!({"default_workflow_permissions": "read"}),
            json!({"default_workflow_permissions": "admin", "can_approve_pull_request_reviews": false}),
        ] {
            let mut m = good();
            m.insert("repos/acme/r/actions/permissions/workflow".into(), wf);
            assert_eq!(
                run(m, vec![node("r", false, fp.clone())], 1).verdict(),
                Verdict::Error
            );
        }
        let mut m = good();
        m.insert(
            "repos/acme/r/rules/branches/main?per_page=100".into(),
            json!([{"type": 1}]),
        );
        assert_eq!(
            run(m, vec![node("r", false, fp.clone())], 1).verdict(),
            Verdict::Error
        );
        let mut m = good();
        m.insert(
            "repos/acme/r/rules/branches/main?per_page=100".into(),
            Value::Array(vec![json!({"type": "creation"}); 100]),
        );
        assert_eq!(
            run(m, vec![node("r", false, fp.clone())], 1).verdict(),
            Verdict::Error
        );
        // GitHub counts more repositories than it lists: some would go unaudited.
        assert_eq!(
            run(good(), vec![node("r", false, fp.clone())], 2).verdict(),
            Verdict::Error
        );
        // A name GitHub does not allow, or another owner's repository.
        // GitHub would even answer for it: only the name check stops it.
        let evil = format!("r'; echo {MARKER}");
        let mut m = good();
        m.extend(settings(
            &evil,
            json!([]),
            safe_wf(),
            Some(json!({"approval_policy": "all_external_contributors"})),
            None,
        ));
        let mut bad = node(&evil, false, fp.clone());
        let r = run(m, vec![bad.clone()], 1);
        assert_eq!(r.verdict(), Verdict::Error);
        bad["name"] = json!("r");
        bad["owner"]["login"] = json!("other");
        assert_eq!(run(good(), vec![bad], 1).verdict(), Verdict::Error);
        // A bad owner never reaches GitHub.
        let mut called = false;
        let r = audit_with(
            "a/b",
            |_| {
                called = true;
                Ok(Value::Null)
            },
            &mut rest_of(HashMap::new()),
        )
        .report;
        assert_eq!(r.verdict(), Verdict::Error);
        assert!(!called);
    }

    #[test]
    fn pages_are_counted_followed_and_capped() {
        let fp = cl(false, false);
        let mut m: HashMap<String, Value> = HashMap::new();
        for n in ["p1", "p2"] {
            m.extend(settings(
                n,
                json!([]),
                safe_wf(),
                Some(json!({"approval_policy": "all_external_contributors"})),
                None,
            ));
        }
        let a = audit_with(
            "acme",
            |c| {
                Ok(match c {
                    None => page(2, vec![node("p1", false, fp.clone())], Some("next")),
                    Some(_) => page(2, vec![node("p2", false, fp.clone())], None),
                })
            },
            &mut rest_of(m.clone()),
        );
        assert_eq!(a.report.files_scanned(), 2, "{:?}", a.report);
        assert_eq!(a.report.verdict(), Verdict::Clean);
        // The count moving between pages.
        let r = audit_with(
            "acme",
            |c| {
                Ok(match c {
                    None => page(2, vec![node("p1", false, fp.clone())], Some("next")),
                    Some(_) => page(3, vec![node("p2", false, fp.clone())], None),
                })
            },
            &mut rest_of(m.clone()),
        );
        assert_eq!(r.report.verdict(), Verdict::Error);
        let mut calls = 0;
        let r = audit_with(
            "acme",
            |_| {
                calls += 1;
                Ok(page(0, vec![], Some("again")))
            },
            &mut rest_of(m),
        );
        assert_eq!(r.report.verdict(), Verdict::Error);
        assert_eq!(calls, MAX_PAGES);
    }

    #[test]
    fn force_push_and_deletion_must_each_be_blocked() {
        // `classic` is (blocks force-push, blocks deletion) for everyone.
        let both = |classic: Option<(bool, bool)>, rules: Value| {
            branch_protected(classic, &rules, &mut |_| Ok(true)).unwrap()
        };
        let r = |t: &[&str]| Value::Array(t.iter().map(|t| json!({"type": t})).collect());
        // Classic rule alone.
        assert!(both(Some((true, true)), r(&[])));
        assert!(!both(Some((false, true)), r(&[])));
        assert!(!both(Some((true, false)), r(&[])));
        // Rulesets alone.
        assert!(both(None, r(&["deletion", "non_fast_forward"])));
        assert!(!both(None, r(&["deletion"])));
        assert!(!both(None, r(&["non_fast_forward"])));
        assert!(!both(None, r(&["pull_request", "required_status_checks"])));
        // One from each.
        assert!(both(Some((false, true)), r(&["non_fast_forward"])));
        assert!(both(Some((true, false)), r(&["deletion"])));
        assert!(!both(Some((false, false)), r(&["update"])));
        // Ruleset rules that someone can bypass do not count.
        let rules = r(&["deletion", "non_fast_forward"]);
        assert!(!branch_protected(None, &rules, &mut |_| Ok(false)).unwrap());
        // Each rule needs a ruleset that binds it.
        for (loose, bound) in [
            ("deletion", "non_fast_forward"),
            ("non_fast_forward", "deletion"),
        ] {
            let rules = r(&["deletion", "non_fast_forward"]);
            assert!(
                !branch_protected(None, &rules, &mut |x: &Value| Ok(x["type"] == bound)).unwrap(),
                "{loose} bypassable"
            );
        }
        // ... unless another ruleset binds the same rule.
        let rules = r(&["deletion", "non_fast_forward", "non_fast_forward"]);
        let mut n = 0;
        let mut second_binds = |rule: &Value| {
            if rule["type"] == "non_fast_forward" {
                n += 1;
            }
            Ok(rule["type"] == "deletion" || n == 2)
        };
        assert!(branch_protected(None, &rules, &mut second_binds).unwrap());
    }

    #[test]
    fn a_rule_the_owner_can_bypass_does_not_protect() {
        // Classic: admin enforcement off, or a force-push allowance.
        let mut lax = cl(false, false);
        lax["isAdminEnforced"] = json!(false);
        let mut allowance = cl(false, false);
        allowance["bypassForcePushAllowances"]["totalCount"] = json!(1);
        let p = parse_page(
            &page(
                4,
                vec![
                    node("a", false, cl(false, false)),
                    node("b", false, lax),
                    node("c", false, allowance),
                    node("d", false, cl(true, false)),
                ],
                None,
            ),
            "acme",
        )
        .unwrap();
        let classic: Vec<_> = p.repos.iter().map(|r| r.classic).collect();
        assert_eq!(
            classic,
            vec![
                Some((true, true)),
                Some((false, false)),
                Some((false, true)),
                Some((false, true))
            ]
        );
        // Rulesets: bypass actors, enforcement, sources.
        let rule = |src: &str, from: &str| json!({"type": "deletion", "ruleset_source_type": src, "ruleset_source": from, "ruleset_id": 9});
        let binds = |rs: Value, rule: Value| {
            let mut m: HashMap<String, Value> = HashMap::new();
            m.insert("repos/acme/r/rulesets/9".into(), rs.clone());
            m.insert("orgs/org/rulesets/9".into(), rs.clone());
            // GitHub would answer the path a bad source builds: only the
            // name check stops it.
            m.insert("orgs/a/b/rulesets/9".into(), rs);
            ruleset_binds("acme", "r", &rule, &mut rest_of(m))
        };
        let actor = |mode: &str| json!({"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": mode});
        let repo_rule = rule("Repository", "acme/r");
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": []}),
                repo_rule.clone()
            )
            .unwrap()
        );
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": [actor("pull_request")]}),
                repo_rule.clone()
            )
            .unwrap()
        );
        for mode in ["always", "exempt", "anything"] {
            assert!(!binds(json!({"enforcement": "active", "bypass_actors": [actor("pull_request"), actor(mode)]}), repo_rule.clone()).unwrap());
        }
        assert!(
            !binds(
                json!({"enforcement": "evaluate", "bypass_actors": []}),
                repo_rule.clone()
            )
            .unwrap()
        );
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": []}),
                rule("Organization", "org")
            )
            .unwrap()
        );
        assert!(
            !binds(
                json!({"enforcement": "active", "bypass_actors": []}),
                rule("Enterprise", "ent")
            )
            .unwrap()
        );
        // Unreadable or strange: ERROR.
        assert!(binds(json!({"enforcement": "active"}), repo_rule.clone()).is_err());
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": [{}]}),
                repo_rule.clone()
            )
            .is_err()
        );
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": []}),
                rule("Organization", "a/b")
            )
            .is_err()
        );
        assert!(
            binds(
                json!({"enforcement": "active", "bypass_actors": []}),
                json!({"type": "deletion", "ruleset_source_type": "Repository"})
            )
            .is_err()
        );
    }

    #[test]
    fn branch_names_are_encoded_for_the_url() {
        assert_eq!(pct("main"), "main");
        assert_eq!(pct("release/1.0 x?#"), "release%2F1.0%20x%3F%23");
    }
}
