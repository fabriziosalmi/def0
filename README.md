# def0

def0 is a deterministic, fail-closed supply-chain gate. It reads a repository, a patch, a pull request or a tool's output, and answers with one of four verdicts before any of it runs: on a developer's machine, in an AI coding agent's tool calls, or in CI.

It never executes what it scans, makes no model calls, and uses only linear-time regular expressions. The same input and the same policy give the same report. When it cannot judge something, the answer is ERROR, not CLEAN.

## Verdicts

| Exit | Verdict | Meaning |
| :--- | :--- | :--- |
| 0 | CLEAN | No findings |
| 1 | FLAG | Suspicious: a human should look |
| 2 | BLOCK | High-confidence attack or policy violation |
| 3 | ERROR | def0 could not judge the input (parse failure, limit, timeout, symlink escape, panic) |

A scan's verdict is the highest over all its findings and errors. Any other exit code from the process counts as ERROR.

## What it detects

46 rules in eight families. [SPEC.md](SPEC.md) section 14 is the full catalog, with what each rule fires on and its known gaps.

- **D0-BYTE**: Trojan Source bidi controls, Unicode tag smuggling, look-alike identifiers, invisible characters, lines pushed off screen, disguised binaries and archives, encoding cookies.
- **D0-OBF**: decoded data that reaches code execution, within a file and across the files of one scan; code-running names hidden in strings; obfuscator output. Source is read by def0's own lexers for Python, JavaScript/TypeScript, Go, Rust and shell.
- **D0-NET**: data from the network that reaches code execution, downloads piped into a shell, credentials sent over the network, exfiltration service names.
- **D0-SUP**: code that runs on install or build in Python, JavaScript, Go and Rust packages; containers that reach the host; build downloads without verification.
- **D0-CI**: GitHub Actions pwn requests, expression injection, unpinned actions, widened token permissions.
- **D0-IDE**: configuration that runs a program when a folder is opened or built: VS Code tasks and settings, Cargo and rustup runners, `.gitmodules` traps, `.envrc`, git configuration and hooks.
- **D0-AI**: agent configuration that runs a command on its own (Claude Code hooks and others), MCP servers defined in the tree, prompt injection and hidden text in agent instruction files, HTML smuggling aimed at agents.
- **D0-GIT**: pull request versions a force-push replaced (`scan-pr`), and repository hardening (`audit-fleet`).

## Install

Release binaries are static and built by GitHub Actions from a tag, with build provenance attestations:

```sh
gh release download --repo fabriziosalmi/def0 --pattern 'def0-x86_64-unknown-linux-musl*'
sha256sum -c def0-x86_64-unknown-linux-musl.sha256
gh attestation verify def0-x86_64-unknown-linux-musl --repo fabriziosalmi/def0 \
  --signer-workflow fabriziosalmi/def0/.github/workflows/release.yml
install -m 0755 def0-x86_64-unknown-linux-musl ~/.local/bin/def0
```

Targets: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`.

From source (CI builds and tests with Rust 1.100.1):

```sh
cargo install --locked --git https://github.com/fabriziosalmi/def0 def0-cli
```

## Use

```sh
def0 scan ./some-repo                      # a directory tree
def0 scan . --tracked-only                 # your own checkout: only the files its git index tracks
git diff | def0 scan-patch -               # a unified diff, without git
def0 scan-diff ./repo --base origin/main   # what the commits since the merge base add
def0 scan-pr OWNER/REPO 123                # a GitHub pull request, with every head a force-push replaced
def0 safe-clone https://host/org/repo DIR  # clone into staging, scan, place at DIR only if it passes
def0 code-safe DIR                         # scan a folder, open it in the editor only if it passes
```

Every scan takes `--format text|json|sarif`, `--policy FILE` and `--journal FILE`, which appends results that are not CLEAN to a hash-chained incident journal (`def0 journal verify FILE`). An append interrupted before its newline leaves a torn last line that makes the journal fail closed; `def0 journal repair FILE` removes it after checking every complete entry and records the repair in the journal. A journal stops at 256 MiB: verify it, keep its head hash and start a new file. A policy inside the scanned tree is never loaded on its own: in CI it comes from the base commit.

`scan` reads every file, ignored and untracked ones included: a payload next to a `.gitignore` entry must not pass. On your own checkout, where a local build output would fail the gate, `--tracked-only` restricts it to the files the git index tracks. The report then says so and counts the files left out, and PATH must be the top of a git work tree with a readable index, or the result is ERROR. Submodules are scanned whole, and so is whatever a tracked symlink reaches. Do not use it on a tree you received: whoever wrote its `.git` chose what is tracked.

Network is used only by `scan-pr`, `audit-fleet`, and the clone of `safe-clone` and `safe-pr`, and only to `github.com`, `api.github.com`, or the clone's HTTPS host. `scan-pr` and `audit-fleet` read the token from `GH_TOKEN` or `GITHUB_TOKEN`.

## AI coding agents

def0 judges an agent's tool calls before they run and their outputs before the model reads them. It never sends any content of a scanned file back to the agent: only rule ids, verdicts, positions, sanitized paths and fixed remediation text.

For Claude Code, in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{ "matcher": "Write|Edit|MultiEdit|NotebookEdit|Read|Bash", "hooks": [
      { "type": "command", "command": "/path/to/def0", "args": ["hook", "claude-pre-tool", "--journal", "/path/to/claude-hook.jsonl"], "onFailure": "block" }]}],
    "PostToolUse": [{ "matcher": "*", "hooks": [
      { "type": "command", "command": "/path/to/def0", "args": ["hook", "claude-post-tool", "--journal", "/path/to/claude-hook.jsonl"], "onFailure": "block" }]}],
    "PostToolUseFailure": [{ "matcher": "*", "hooks": [
      { "type": "command", "command": "/path/to/def0", "args": ["hook", "claude-post-tool", "--journal", "/path/to/claude-hook.jsonl"], "onFailure": "block" }]}]
  }
}
```

The pre-tool hook asks on FLAG and denies BLOCK and ERROR. The post-tool hook warns on FLAG; on BLOCK or ERROR it withholds the output and ends the turn. For a tool that failed, Claude Code accepts only a warning: the error text is not replaced and the turn goes on. A hook whose decision cannot be written to stdout exits 2, the code Claude Code blocks on.

`def0 mcp --root DIR` is a read-only MCP server over stdio with `scan_path`, `scan_diff` and `scan_text`, confined to `DIR`.

## CI

[`ci/def0-job0.yml`](ci/def0-job0.yml) is a GitHub Actions workflow for a repository's default branch. It runs on `pull_request_target`, so GitHub runs the base branch's copy and a pull request cannot edit or skip it. It checks nothing out: `def0 scan-pr` reads the pull request through the API, with a read-only token. A pull request that is BLOCK or ERROR, or whose scan does not finish, gets the label `security:quarantine`. The label stays across new commits until a maintainer removes it. Make the check `scan` required on the default branch.

## Limits

def0 is a static gate, not a sandbox. It recognizes the techniques its rules describe and fails closed on what it cannot parse. It does not prove that code is safe. Each rule's known gaps are listed in [SPEC.md](SPEC.md) section 14. The behaviour of the CI workflow on GitHub, including the cases it was tested against, is recorded in SPEC decisions D-042 and D-005.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
