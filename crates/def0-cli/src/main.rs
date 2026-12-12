//! `def0`: deterministic, fail-closed supply-chain gate (SPEC §11).
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use def0_core::diff::MAX_DIFF_BYTES;
use def0_core::engine::{scan_patch, scan_text, scan_tree};
use def0_core::policy::Policy;
use def0_core::report::{self, VerdictFile};
use def0_core::{ErrorKind, Report, ScanError, Verdict, journal};
use def0_hooks::claude::{Decision, Outcome, RuleSets, input_cap, judge, render};
use def0_hooks::post::{PostDecision, PostOutcome, judge_post, render_post};
use def0_rules::{ALL as RULES, READ as READ_RULES};

#[derive(Parser)]
#[command(
    name = "def0",
    version,
    about = "Deterministic, fail-closed supply-chain gate"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a directory tree.
    Scan(ScanArgs),
    /// Scan a unified diff (`git diff` output, an agent's patch) without git.
    ScanPatch(ScanPatchArgs),
    /// Scan text from stdin (a tool result, a fetched page) as the file NAME.
    ScanText(ScanTextArgs),
    /// Scan what the commits since the merge base with --base add (SPEC §16).
    ScanDiff(ScanDiffArgs),
    /// Scan every commit of a local repository on its own (SPEC §16).
    ScanHistory(ScanHistoryArgs),
    /// Scan a GitHub pull request, with every version a force-push replaced
    /// (SPEC §16). Needs GH_TOKEN or GITHUB_TOKEN.
    ScanPr(ScanPrArgs),
    /// Audit the hardening of every repository of a GitHub owner, read only
    /// (SPEC §16). Needs GH_TOKEN or GITHUB_TOKEN.
    AuditFleet(AuditFleetArgs),
    /// Incident journal tools.
    Journal {
        #[command(subcommand)]
        cmd: JournalCmd,
    },
    /// Clone over HTTPS into staging, check out under the safe runner, scan;
    /// the clone lands at DIR only when it passes (SPEC §17.3).
    SafeClone(SafeCloneArgs),
    /// scan-pr, then a safe clone at the pull request's head, scanned; lands
    /// at DIR only when both pass (SPEC §17.3). Needs GH_TOKEN or GITHUB_TOKEN.
    SafePr(SafePrArgs),
    /// Scan a folder, then open it in the editor only when it passes
    /// (SPEC §17.4). No network.
    CodeSafe(CodeSafeArgs),
    /// Read-only MCP server over stdio: scan_path, scan_diff, scan_text inside
    /// --root (SPEC §17.2). No network.
    Mcp(McpArgs),
    /// Agent hooks: read one tool call on stdin, print the decision (SPEC §15).
    Hook {
        #[command(subcommand)]
        cmd: HookCmd,
    },
}

#[derive(Subcommand)]
enum HookCmd {
    /// Claude Code PreToolUse hook. Exits 0: the decision is the JSON on
    /// stdout (nothing for CLEAN, `ask` for FLAG, `deny` otherwise). Exits 2
    /// when that decision cannot be written (SPEC §15, D-044).
    ClaudePreTool(HookArgs),
    /// Claude Code PostToolUse hook. Exits 0: nothing for CLEAN, a warning
    /// for FLAG, the output withheld and the turn ended otherwise. Exits 2
    /// when that decision cannot be written (SPEC §17.1, D-044).
    ClaudePostTool(HookArgs),
}

#[derive(Args)]
struct HookArgs {
    /// Policy file. Without it the embedded default policy applies.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Append non-CLEAN decisions to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

/// Options shared by the commands that place a tree only when it passes.
#[derive(Args)]
struct PlaceArgs {
    /// Also go ahead (place the clone, open the folder) when the verdict is
    /// FLAG; the exit code stays 1.
    #[arg(long)]
    accept_flag: bool,
    /// Policy file. Without it the embedded default policy applies; a policy
    /// inside the scanned tree is never loaded.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[derive(Args)]
struct SafeCloneArgs {
    /// https://HOST[:PORT]/PATH
    url: String,
    /// Target directory: must not exist.
    dir: PathBuf,
    #[command(flatten)]
    place: PlaceArgs,
}

#[derive(Args)]
struct SafePrArgs {
    /// The repository, as OWNER/REPO.
    repo: String,
    /// The pull request number.
    number: u64,
    /// Target directory: must not exist.
    dir: PathBuf,
    #[command(flatten)]
    place: PlaceArgs,
}

#[derive(Args)]
struct CodeSafeArgs {
    /// The folder to scan and open.
    dir: PathBuf,
    /// The editor launcher, as an absolute path (default: `code` on PATH). It
    /// must return once the window opens, as `code` does.
    #[arg(long)]
    editor: Option<PathBuf>,
    #[command(flatten)]
    place: PlaceArgs,
}

#[derive(Args)]
struct McpArgs {
    /// Every path a call names must stay inside this directory (default: the
    /// working directory).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Policy file, fixed for the session: a call cannot choose one.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[derive(Subcommand)]
enum JournalCmd {
    /// Verify the hash chain of a journal file. Exit 0 when intact, 3 otherwise.
    Verify {
        file: PathBuf,
        /// A head hash printed by an earlier verify: it must still be in the chain.
        #[arg(long)]
        anchor: Option<String>,
    },
    /// Remove a torn last line left by an interrupted append, after checking
    /// every complete entry, and record the repair as an ERROR entry. Exit 0
    /// when repaired or intact, 3 otherwise (SPEC §10).
    Repair { file: PathBuf },
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Args)]
struct ScanArgs {
    /// Directory to scan.
    path: PathBuf,
    /// Scan only the files the git index tracks, as they are on disk, with
    /// submodules whole and whatever a tracked symlink reaches, and say how
    /// many were left out. For a gate on your own checkout: PATH must
    /// be the top directory of its work tree. Without it every file is
    /// scanned, ignored and untracked ones included (SPEC §16).
    #[arg(long, conflicts_with = "verdict_out")]
    tracked_only: bool,
    /// Policy file. Without it the embedded default policy applies; a policy
    /// inside the scanned tree is never loaded on its own.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the CI verdict file here (requires --pr-number and --head-sha).
    #[arg(long, requires_all = ["pr_number", "head_sha"])]
    verdict_out: Option<PathBuf>,
    #[arg(long, requires = "verdict_out")]
    pr_number: Option<u64>,
    #[arg(long, requires = "verdict_out")]
    head_sha: Option<String>,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

/// Output options shared by the scans that write a CI verdict.
#[derive(Args)]
struct OutArgs {
    /// Policy file. Without it the embedded default policy applies; a policy
    /// inside the scanned repository is never loaded on its own.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Write the CI verdict file here (requires --pr-number and --head-sha).
    #[arg(long, requires_all = ["pr_number", "head_sha"])]
    verdict_out: Option<PathBuf>,
    #[arg(long, requires = "verdict_out")]
    pr_number: Option<u64>,
    #[arg(long, requires = "verdict_out")]
    head_sha: Option<String>,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[derive(Args)]
struct ScanDiffArgs {
    /// Repository (its working tree is never read).
    repo: PathBuf,
    /// Base revision: the diff starts at the merge base of it and HEAD.
    #[arg(long)]
    base: String,
    #[command(flatten)]
    out: OutArgs,
}

#[derive(Args)]
struct ScanHistoryArgs {
    /// Repository (its working tree is never read).
    repo: PathBuf,
    /// Skip the commits reachable from this revision.
    #[arg(long)]
    since: Option<String>,
    /// More commits than this is ERROR, not a partial scan.
    #[arg(long, default_value_t = def0_git::MAX_HISTORY_COMMITS)]
    max_commits: usize,
    #[command(flatten)]
    out: OutArgs,
}

#[derive(Args)]
struct AuditFleetArgs {
    /// The GitHub user or organization.
    owner: String,
    /// Write a shell script of `gh api` calls that would fix what the audit
    /// found. def0 never runs it.
    #[arg(long)]
    remediation_out: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[derive(Args)]
struct ScanPrArgs {
    /// The repository, as OWNER/REPO.
    repo: String,
    /// The pull request number.
    number: u64,
    #[command(flatten)]
    out: OutArgs,
}

#[derive(Args)]
struct ScanTextArgs {
    /// File name the text stands for (a clean relative path): it selects the rules.
    #[arg(long = "as", value_name = "NAME")]
    as_name: String,
    /// Policy file. Without it the embedded default policy applies.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

#[derive(Args)]
struct ScanPatchArgs {
    /// Patch file, or `-` for standard input.
    patch: PathBuf,
    /// Policy file. Without it the embedded default policy applies.
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Append non-CLEAN results to this incident journal.
    #[arg(long)]
    journal: Option<PathBuf>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_verdict_file(args: &ScanArgs, report: &mut Report) {
    if let (Some(out), Some(pr), Some(sha)) = (&args.verdict_out, args.pr_number, &args.head_sha) {
        let written = VerdictFile::new(pr, sha, report).and_then(|v| v.write_atomic(out));
        if let Err(e) = written {
            report.push_error(e);
        }
    }
}

/// Verdict file, journal and report of a scan with [`OutArgs`], in the order
/// `run_scan` uses: the journal records the final verdict.
fn finish(out: &OutArgs, target: &str, mut report: Report) -> Verdict {
    let verdict_file = |report: &mut Report| {
        if let (Some(f), Some(pr), Some(sha)) = (&out.verdict_out, out.pr_number, &out.head_sha)
            && let Err(e) = VerdictFile::new(pr, sha, report).and_then(|v| v.write_atomic(f))
        {
            report.push_error(e);
        }
    };
    verdict_file(&mut report);
    if let Some(j) = &out.journal
        && report.verdict() != Verdict::Clean
        && let Err(e) = journal::append(j, unix_now(), target, report.verdict(), &report.rule_ids())
    {
        report.push_error(e);
        verdict_file(&mut report);
    }
    print_report(&report, out.format)
}

fn run_scan_diff(args: &ScanDiffArgs) -> Verdict {
    let report = match load_policy(args.out.policy.as_deref()) {
        Ok(policy) => def0_git::scan_diff(&args.repo, &args.base, &policy, RULES),
        Err(e) => error_report(e),
    };
    finish(
        &args.out,
        &format!("scan-diff:{}", args.repo.to_string_lossy()),
        report,
    )
}

fn run_scan_history(args: &ScanHistoryArgs) -> Verdict {
    let report = match load_policy(args.out.policy.as_deref()) {
        Ok(policy) => def0_git::scan_history(
            &args.repo,
            args.since.as_deref(),
            args.max_commits,
            &policy,
            RULES,
        ),
        Err(e) => error_report(e),
    };
    finish(
        &args.out,
        &format!("scan-history:{}", args.repo.to_string_lossy()),
        report,
    )
}

/// A verdict for another pull request or another head than the one scanned
/// must not exist: a mismatch is ERROR.
fn pin_identity(mut r: Report, out: &OutArgs, number: u64, head: Option<&str>) -> Report {
    if let (Some(want), Some(got)) = (&out.head_sha, head)
        && want != got
    {
        r.push_error(ScanError::new(
            ErrorKind::Input,
            "--head-sha is not the pull request's current head",
        ));
    }
    if out.pr_number.is_some_and(|n| n != number) {
        r.push_error(ScanError::new(
            ErrorKind::Input,
            "--pr-number is not the scanned pull request",
        ));
    }
    r
}

fn run_scan_pr(args: &ScanPrArgs) -> Verdict {
    let report = match (
        load_policy(args.out.policy.as_deref()),
        def0_git::github::split_repo(&args.repo),
    ) {
        (Err(e), _) => error_report(e),
        (_, None) => error_report(ScanError::new(
            ErrorKind::Input,
            "the repository is not OWNER/REPO",
        )),
        (Ok(_), Some(_)) if args.number == 0 => error_report(ScanError::new(
            ErrorKind::Input,
            "the pull request number is not positive",
        )),
        (Ok(policy), Some((owner, repo))) => {
            let (r, head) = def0_git::pr::scan_pr(owner, repo, args.number, &policy, RULES);
            pin_identity(
                r,
                &args.out,
                args.number,
                head.as_ref().map(def0_git::runner::Sha::as_str),
            )
        }
    };
    finish(
        &args.out,
        &format!("scan-pr:{}#{}", args.repo, args.number),
        report,
    )
}

fn run_audit_fleet(args: &AuditFleetArgs) -> Verdict {
    let def0_git::fleet::Audit { mut report, issues } = def0_git::fleet::audit_fleet(&args.owner);
    if let Some(f) = &args.remediation_out {
        // Only names that passed the GitHub name check reach the script; an
        // owner that failed it was never audited and has no script.
        if def0_git::github::valid_owner(&args.owner) {
            let script = def0_git::fleet::remediation(&args.owner, &issues);
            if let Err(e) = report::write_atomic(f, script.as_bytes()) {
                report.push_error(e);
            }
        }
    }
    let out = OutArgs {
        policy: None,
        format: args.format,
        verdict_out: None,
        pr_number: None,
        head_sha: None,
        journal: args.journal.clone(),
    };
    finish(&out, &format!("audit-fleet:{}", args.owner), report)
}

fn load_policy(path: Option<&Path>) -> Result<Policy, ScanError> {
    match path {
        Some(p) => Policy::load(p),
        None => Policy::embedded_default(),
    }
}

fn error_report(e: ScanError) -> Report {
    let mut r = Report::new();
    r.push_error(e);
    r
}

fn run_scan(args: &ScanArgs) -> Verdict {
    let mut report = match load_policy(args.policy.as_deref()) {
        Ok(policy) if args.tracked_only => def0_git::scan_tracked(&args.path, &policy, RULES),
        Ok(policy) => scan_tree(&args.path, &policy, RULES),
        Err(e) => error_report(e),
    };

    write_verdict_file(args, &mut report);

    // The journal goes last, so it records the final verdict, including errors
    // from the verdict file. If the append itself fails, the verdict file is
    // rewritten so it never shows less than the exit code.
    if let Some(j) = &args.journal
        && report.verdict() != Verdict::Clean
    {
        let mut target = args.path.to_string_lossy().into_owned();
        if args.tracked_only {
            target.insert_str(0, "scan-tracked:");
        }
        if let Err(e) =
            journal::append(j, unix_now(), &target, report.verdict(), &report.rule_ids())
        {
            report.push_error(e);
            write_verdict_file(args, &mut report);
        }
    }

    print_report(&report, args.format)
}

/// Read the patch, capped one byte past the diff limit so the parser reports it.
fn read_patch(path: &Path) -> Result<Vec<u8>, ScanError> {
    let mut buf = Vec::new();
    let cap = u64::try_from(MAX_DIFF_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let read = if path.as_os_str() == "-" {
        std::io::stdin().lock().take(cap).read_to_end(&mut buf)
    } else {
        // Opening a FIFO would block before any check could run.
        if !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
            return Err(ScanError::new(
                ErrorKind::Io,
                "patch path is not a regular file",
            ));
        }
        std::fs::File::open(path).and_then(|f| f.take(cap).read_to_end(&mut buf))
    };
    read.map_err(|_| ScanError::new(ErrorKind::Io, "cannot read patch"))?;
    // D-010: nothing to read is a failed producer, not a clean patch.
    if buf.is_empty() {
        return Err(ScanError::new(
            ErrorKind::Diff,
            "empty patch: nothing was scanned",
        ));
    }
    Ok(buf)
}

fn run_scan_patch(args: &ScanPatchArgs) -> Verdict {
    let mut report = match load_policy(args.policy.as_deref())
        .and_then(|p| read_patch(&args.patch).map(|bytes| (p, bytes)))
    {
        Ok((policy, bytes)) => scan_patch(&bytes, &policy, RULES),
        Err(e) => error_report(e),
    };
    if let Some(j) = &args.journal
        && report.verdict() != Verdict::Clean
    {
        let target = args.patch.to_string_lossy();
        if let Err(e) =
            journal::append(j, unix_now(), &target, report.verdict(), &report.rule_ids())
        {
            report.push_error(e);
        }
    }
    print_report(&report, args.format)
}

fn run_scan_text(args: &ScanTextArgs) -> Verdict {
    let mut report = match load_policy(args.policy.as_deref()) {
        Ok(policy) => {
            // One byte past the cap, so scan_text reports the overrun.
            let cap = policy.limits().max_file_bytes.saturating_add(1);
            let mut buf = Vec::new();
            match std::io::stdin().lock().take(cap).read_to_end(&mut buf) {
                Ok(_) => scan_text(&args.as_name, &buf, &policy, RULES),
                Err(_) => error_report(ScanError::new(ErrorKind::Io, "cannot read standard input")),
            }
        }
        Err(e) => error_report(e),
    };
    if let Some(j) = &args.journal
        && report.verdict() != Verdict::Clean
    {
        let target = format!("stdin:{}", args.as_name);
        if let Err(e) =
            journal::append(j, unix_now(), &target, report.verdict(), &report.rule_ids())
        {
            report.push_error(e);
        }
    }
    print_report(&report, args.format)
}

fn print_report(report: &Report, format: Format) -> Verdict {
    let rendered = match format {
        Format::Text => Ok(report::text(report)),
        Format::Json => report::json(report),
        Format::Sarif => report::sarif(report, env!("CARGO_PKG_VERSION")),
    };
    let printed = rendered.and_then(|s| {
        std::io::stdout()
            .lock()
            .write_all(s.as_bytes())
            .map_err(|_| ScanError::new(ErrorKind::Output, "cannot write report to stdout"))
    });
    match printed {
        Ok(()) => report.verdict(),
        Err(e) => {
            eprintln!("def0: {e}");
            Verdict::Error
        }
    }
}

/// Set while a hook runs: a panic then prints the hook's fail-closed answer
/// instead of exiting 3, because Claude Code lets a call through on any exit
/// code but 2.
static HOOK_MODE: AtomicU8 = AtomicU8::new(NO_HOOK);
const NO_HOOK: u8 = 0;
const PRE_HOOK: u8 = 1;
const POST_HOOK: u8 = 2;

/// Exit code of a hook whose decision could not be written: Claude Code
/// blocks a tool call on exit 2 whatever `onFailure` says (SPEC §15, D-044).
const HOOK_UNWRITTEN_EXIT: i32 = Verdict::Block.exit_code() as i32;
const HOOK_UNWRITTEN_MSG: &str = "def0 ERROR: the hook decision could not be written to stdout";

/// Writes one decision line to stdout and flushes it. `false` when it did
/// not reach the reader: a pipe nobody reads (EPIPE, since Rust ignores
/// SIGPIPE) or a full device. A stdout closed before exec is not seen: the
/// Rust runtime reopens it on /dev/null at startup.
fn write_line(line: &impl std::fmt::Display) -> bool {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").is_ok() && out.flush().is_ok()
}

/// The fail-closed answer when the decision did not reach the agent: the
/// verdict whose exit code is [`HOOK_UNWRITTEN_EXIT`]. stderr may be closed
/// too, so its write result is ignored.
fn hook_unwritten() -> Verdict {
    let _ = writeln!(std::io::stderr(), "{HOOK_UNWRITTEN_MSG}");
    Verdict::Block
}

/// `false` when there was a decision to print and it could not be written.
fn print_decision(decision: &Decision) -> bool {
    render(decision).is_none_or(|v| write_line(&v))
}

fn run_hook_claude(args: &HookArgs) -> Verdict {
    HOOK_MODE.store(PRE_HOOK, Ordering::SeqCst);
    #[cfg(debug_assertions)]
    #[allow(clippy::panic)]
    if std::env::var_os("DEF0_TEST_HOOK_PANIC").is_some() {
        panic!("test panic");
    }
    let outcome = match load_policy(args.policy.as_deref()) {
        Err(_) => Outcome::error(None, "policy cannot be loaded"),
        Ok(policy) => {
            let cap = input_cap(&policy);
            let mut buf = Vec::new();
            match std::io::stdin()
                .lock()
                .take(cap.saturating_add(1))
                .read_to_end(&mut buf)
            {
                Err(_) => Outcome::error(None, "cannot read standard input"),
                Ok(_) if buf.len() as u64 > cap => {
                    Outcome::error(None, "hook input is larger than the input cap")
                }
                Ok(_) => judge(
                    &buf,
                    &policy,
                    &RuleSets {
                        write: RULES,
                        read: READ_RULES,
                    },
                ),
            }
        }
    };
    let mut decision = outcome.decision;
    if let Some(j) = &args.journal
        && outcome.verdict != Verdict::Clean
    {
        let target = match outcome.tool {
            Some(t) => format!("claude-pre-tool/{t}"),
            None => "claude-pre-tool".to_owned(),
        };
        if journal::append(j, unix_now(), &target, outcome.verdict, &outcome.rule_ids).is_err() {
            decision =
                Decision::Deny("def0 ERROR: the incident journal cannot be written".to_owned());
        }
    }
    if print_decision(&decision) {
        Verdict::Clean
    } else {
        hook_unwritten()
    }
}

/// `false` when there was a decision to print and it could not be written.
fn print_post_decision(decision: &PostDecision) -> bool {
    render_post(decision).is_none_or(|v| write_line(&v))
}

/// Reads the hook input from stdin, capped (SPEC §15).
fn read_hook_input(policy: &def0_core::policy::Policy) -> Result<Vec<u8>, &'static str> {
    let cap = input_cap(policy);
    let mut buf = Vec::new();
    match std::io::stdin()
        .lock()
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
    {
        Err(_) => Err("cannot read standard input"),
        Ok(_) if buf.len() as u64 > cap => Err("hook input is larger than the input cap"),
        Ok(_) => Ok(buf),
    }
}

fn run_hook_claude_post(args: &HookArgs) -> Verdict {
    HOOK_MODE.store(POST_HOOK, Ordering::SeqCst);
    #[cfg(debug_assertions)]
    #[allow(clippy::panic)]
    if std::env::var_os("DEF0_TEST_HOOK_PANIC").is_some() {
        panic!("test panic");
    }
    let outcome = match load_policy(args.policy.as_deref()) {
        Err(_) => PostOutcome::stop(None, "policy cannot be loaded"),
        Ok(policy) => match read_hook_input(&policy) {
            Err(detail) => PostOutcome::stop(None, detail),
            Ok(buf) => judge_post(&buf, &policy, READ_RULES),
        },
    };
    let mut decision = outcome.decision;
    if let Some(j) = &args.journal
        && outcome.verdict != Verdict::Clean
    {
        let target = match &outcome.tool {
            Some(t) => format!("claude-post-tool/{t}"),
            None => "claude-post-tool".to_owned(),
        };
        if journal::append(j, unix_now(), &target, outcome.verdict, &outcome.rule_ids).is_err() {
            // The output was judged; it is withheld when it can be replaced.
            let reason = "def0 ERROR: the incident journal cannot be written".to_owned();
            decision = match decision {
                PostDecision::Withhold { replacement, .. } => PostDecision::Withhold {
                    replacement,
                    reason,
                },
                PostDecision::Unreplaceable(_) => PostDecision::Unreplaceable(reason),
                _ => PostDecision::Stop(reason),
            };
        }
    }
    if print_post_decision(&decision) {
        Verdict::Clean
    } else {
        hook_unwritten()
    }
}

/// The journal step of a placing command: it runs before the tree is placed,
/// so a journal that cannot be written keeps the tree out (SPEC §17.3).
fn journal_settle<'a>(journal: Option<&'a Path>, target: &'a str) -> impl FnMut(&mut Report) + 'a {
    move |report: &mut Report| {
        if let Some(j) = journal
            && report.verdict() != Verdict::Clean
            && let Err(e) =
                journal::append(j, unix_now(), target, report.verdict(), &report.rule_ids())
        {
            report.push_error(e);
        }
    }
}

fn run_safe_clone(args: &SafeCloneArgs) -> Verdict {
    let target = format!("safe-clone:{}", args.url);
    let mut settle = journal_settle(args.place.journal.as_deref(), &target);
    let report = match load_policy(args.place.policy.as_deref()) {
        Ok(policy) => def0_git::clone::safe_clone(
            &args.url,
            &args.dir,
            args.place.accept_flag,
            &policy,
            RULES,
            &mut settle,
        ),
        Err(e) => {
            let mut r = error_report(e);
            settle(&mut r);
            r
        }
    };
    print_report(&report, args.place.format)
}

fn run_safe_pr(args: &SafePrArgs) -> Verdict {
    let target = format!("safe-pr:{}#{}", args.repo, args.number);
    let mut settle = journal_settle(args.place.journal.as_deref(), &target);
    let parts = def0_git::github::split_repo(&args.repo).filter(|_| args.number > 0);
    let report = match (load_policy(args.place.policy.as_deref()), parts) {
        (Ok(policy), Some((owner, repo))) => {
            def0_git::clone::safe_pr(
                def0_git::clone::PullRequest {
                    owner,
                    repo,
                    number: args.number,
                },
                &args.dir,
                args.place.accept_flag,
                &policy,
                RULES,
                &mut settle,
            )
            .0
        }
        (Err(e), _) => {
            let mut r = error_report(e);
            settle(&mut r);
            r
        }
        (Ok(_), None) => {
            let mut r = error_report(ScanError::new(
                ErrorKind::Input,
                "the repository is not OWNER/REPO or the number is not positive",
            ));
            settle(&mut r);
            r
        }
    };
    print_report(&report, args.place.format)
}

fn run_code_safe(args: &CodeSafeArgs) -> Verdict {
    let target = format!("code-safe:{}", args.dir.to_string_lossy());
    let mut settle = journal_settle(args.place.journal.as_deref(), &target);
    let start = load_policy(args.place.policy.as_deref()).and_then(|policy| {
        let editor =
            def0_hooks::editor::find_editor(args.editor.as_deref(), std::env::var_os("PATH"))?;
        let dir = std::fs::canonicalize(&args.dir)
            .ok()
            .filter(|d| d.is_dir())
            .ok_or_else(|| ScanError::new(ErrorKind::Input, "the folder is not a directory"))?;
        Ok((policy, editor, dir))
    });
    let mut report = match start {
        Ok((policy, editor, dir)) => {
            let mut r = scan_tree(&dir, &policy, RULES);
            // `scan` does not walk the root `.git`; git runs what it says on
            // the editor's first `git status` (SPEC §17.4, D-038).
            r.merge(def0_core::engine::scan_git_dir(&dir, &policy, RULES));
            r.sort();
            settle(&mut r);
            let pass = match r.verdict() {
                Verdict::Clean => true,
                Verdict::Flag => args.place.accept_flag,
                Verdict::Block | Verdict::Error => false,
            };
            if pass && let Err(e) = def0_hooks::editor::open(&editor, &dir) {
                r.push_error(e);
            }
            r
        }
        Err(e) => {
            let mut r = error_report(e);
            settle(&mut r);
            r
        }
    };
    report.sort();
    print_report(&report, args.place.format)
}

fn run_mcp(args: &McpArgs) -> Verdict {
    let start = load_policy(args.policy.as_deref()).and_then(|policy| {
        let cwd = std::env::current_dir()
            .map_err(|_| ScanError::new(ErrorKind::Io, "the working directory cannot be read"))?;
        let root = args.root.clone().unwrap_or_else(|| cwd.clone());
        Ok((policy, def0_mcp::resolve_root(&root, &cwd)?))
    });
    let served = start.and_then(|(policy, root)| {
        let cfg = def0_mcp::Config {
            root,
            policy,
            rules: RULES,
            journal: args.journal.clone(),
            now: unix_now,
        };
        def0_mcp::serve(
            &cfg,
            &mut std::io::stdin().lock(),
            &mut std::io::stdout().lock(),
        )
    });
    match served {
        Ok(()) => Verdict::Clean,
        Err(e) => {
            // stdout carries only MCP messages; the reason goes to stderr.
            eprintln!("def0: {e}");
            Verdict::Error
        }
    }
}

fn run_journal_verify(file: &Path, anchor: Option<&str>) -> Verdict {
    match journal::verify(file, anchor) {
        Ok(v) => {
            println!(
                "def0: journal intact ({} entries, head {})",
                v.entries, v.head
            );
            Verdict::Clean
        }
        Err(e) => {
            eprintln!("def0: journal verification failed: {e}");
            Verdict::Error
        }
    }
}

fn run_journal_repair(file: &Path) -> Verdict {
    match journal::repair(file, unix_now()) {
        Ok(r) if r.newline_restored => {
            println!(
                "def0: journal repaired: {} complete entries kept, the newline missing after the last one written back, the repair recorded as an ERROR entry",
                r.entries
            );
            Verdict::Clean
        }
        Ok(r) if r.removed_bytes == 0 => {
            println!(
                "def0: journal intact, nothing to repair ({} entries)",
                r.entries
            );
            Verdict::Clean
        }
        Ok(r) => {
            println!(
                "def0: journal repaired: {} complete entries kept, a torn last line of {} bytes removed, the repair recorded as an ERROR entry",
                r.entries, r.removed_bytes
            );
            Verdict::Clean
        }
        Err(e) => {
            eprintln!("def0: journal repair refused: {e}");
            Verdict::Error
        }
    }
}

fn main() -> ExitCode {
    // A panic is a scanner failure: exit 3, never 101 (SPEC §2).
    // The panic payload can quote scanned content (a str slicing message does):
    // print only where in def0's own source it happened (SPEC §6).
    // `eprintln!` would panic again on a closed stderr and abort: write and
    // ignore the result, the exit code carries the outcome.
    std::panic::set_hook(Box::new(|info| {
        let mut err = std::io::stderr();
        let _ = match info.location() {
            Some(l) => writeln!(err, "def0: internal error at {}:{}", l.file(), l.line()),
            None => writeln!(err, "def0: internal error"),
        };
        let written = match HOOK_MODE.load(Ordering::SeqCst) {
            PRE_HOOK => print_decision(&Decision::Deny("def0 ERROR: internal error".to_owned())),
            POST_HOOK => {
                print_post_decision(&PostDecision::Stop("def0 ERROR: internal error".to_owned()))
            }
            _ => std::process::exit(i32::from(Verdict::Error.exit_code())),
        };
        if written {
            std::process::exit(0);
        }
        let _ = writeln!(err, "{HOOK_UNWRITTEN_MSG}");
        std::process::exit(HOOK_UNWRITTEN_EXIT);
    }));

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            // clap uses exit 2 for usage errors, which would read as BLOCK.
            return if e.exit_code() == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(Verdict::Error.exit_code())
            };
        }
    };
    let verdict = match &cli.cmd {
        Cmd::Scan(args) => run_scan(args),
        Cmd::ScanPatch(args) => run_scan_patch(args),
        Cmd::ScanText(args) => run_scan_text(args),
        Cmd::ScanDiff(args) => run_scan_diff(args),
        Cmd::ScanHistory(args) => run_scan_history(args),
        Cmd::ScanPr(args) => run_scan_pr(args),
        Cmd::AuditFleet(args) => run_audit_fleet(args),
        Cmd::Mcp(args) => run_mcp(args),
        Cmd::CodeSafe(args) => run_code_safe(args),
        Cmd::SafeClone(args) => run_safe_clone(args),
        Cmd::SafePr(args) => run_safe_pr(args),
        Cmd::Journal {
            cmd: JournalCmd::Verify { file, anchor },
        } => run_journal_verify(file, anchor.as_deref()),
        Cmd::Journal {
            cmd: JournalCmd::Repair { file },
        } => run_journal_repair(file),
        Cmd::Hook {
            cmd: HookCmd::ClaudePreTool(args),
        } => run_hook_claude(args),
        Cmd::Hook {
            cmd: HookCmd::ClaudePostTool(args),
        } => run_hook_claude_post(args),
    };
    ExitCode::from(verdict.exit_code())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn out(pr: Option<u64>, head: Option<&str>) -> OutArgs {
        OutArgs {
            policy: None,
            format: Format::Text,
            verdict_out: None,
            pr_number: pr,
            head_sha: head.map(str::to_owned),
            journal: None,
        }
    }

    #[test]
    fn a_verdict_is_only_for_the_pull_request_and_head_scanned() {
        let h = "b".repeat(40);
        let v = |o: &OutArgs, n: u64, got: Option<&str>| {
            pin_identity(Report::new(), o, n, got).verdict()
        };
        assert_eq!(v(&out(Some(7), Some(&h)), 7, Some(&h)), Verdict::Clean);
        assert_eq!(v(&out(None, None), 7, Some(&h)), Verdict::Clean);
        assert_eq!(
            v(&out(Some(7), Some(&"c".repeat(40))), 7, Some(&h)),
            Verdict::Error
        );
        assert_eq!(v(&out(Some(8), Some(&h)), 7, Some(&h)), Verdict::Error);
    }
}
