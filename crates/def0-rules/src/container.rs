//! D0-SUP-007 (FLAG, SPEC §14, T4.5): containers that reach the host when a
//! developer starts them (compose files and devcontainers), and Dockerfile
//! `ADD` of a remote source without `--checksum`.

use std::sync::LazyLock;

use def0_core::engine::{FileInput, InputMode, Rule};
use def0_core::{Finding, Level, RuleId, ScanError};
use regex::Regex;
use serde_json::Value as Json;

use crate::agent::is_devcontainer;
use crate::ide::{body, regex, unparseable};
use crate::text::{basename_lower, line_of};
use crate::yaml::{self, Node, Value, truthy};
use crate::{hit, jsonc};

const HOST: RuleId = RuleId::from_static("D0-SUP-007");
const MSG: &str = "A container that reaches the host when it starts (privileged, host namespaces, the Docker socket, the home or a credential directory), or a Dockerfile ADD of a remote file without --checksum. Review it before starting it.";

/// Capabilities that give a container the host.
const CAPS: &[&str] = &["all", "sys_admin", "sys_ptrace", "sys_module"];
/// Credential directories under a home directory.
const CRED_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".kube",
    ".docker",
    ".gnupg",
    ".azure",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
];

/// Fragment: a line of a compose file or devcontainer that gives the host.
static FRAGMENT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)["']?privileged["']?\s*:\s*["']?(true|yes|on)\b|--privileged\b"#,
        r"|\b(docker|podman|containerd)\.sock\b",
        r#"|["']?(network_mode|pid|ipc|userns_mode)["']?\s*:\s*["']?host\b"#,
        r"|--(network|net|pid|ipc|userns)[=\s]+host\b",
        r"|\b(cap_)?(sys_admin|sys_ptrace|sys_module)\b|--cap-add[=\s]+all\b",
        r#"|^\s*-\s*["']?(cap_)?all["']?\s*$"#,
        r"|\bunconfined\b|\blabel[=:]disable\b",
        r"|/\.(ssh|aws|kube|docker|gnupg|azure)\b|/\.config/(gcloud|gh)\b",
        r#"|^\s*-\s*["']?(~|\$HOME|\$\{HOME\}|/root|/home/[^/:"']+|/Users/[^/:"']+|/)/?:"#,
    ))
    .ok()
});

/// A YAML document shaped like a compose project under another name (a file
/// pulled in by `include`, `extends` or `-f`): a `services` mapping with a
/// service that has an `image` or a `build`.
fn looks_compose(doc: &Node) -> bool {
    doc.get("services").iter().any(|svcs| {
        svcs.entries()
            .iter()
            .any(|(_, svc)| !svc.get("image").is_empty() || !svc.get("build").is_empty())
    })
}

fn is_yaml(p: &str) -> bool {
    let n = basename_lower(p);
    n.ends_with(".yml") || n.ends_with(".yaml")
}

fn is_compose(p: &str) -> bool {
    let n = basename_lower(p);
    (n.starts_with("compose") || n.starts_with("docker-compose"))
        && (n.ends_with(".yml") || n.ends_with(".yaml"))
}

fn is_dockerfile(p: &str) -> bool {
    let n = basename_lower(p);
    n == "dockerfile"
        || n == "containerfile"
        || n.starts_with("dockerfile.")
        || n.starts_with("containerfile.")
        || n.ends_with(".dockerfile")
        || n.ends_with(".containerfile")
}

/// A home directory as compose, Docker and devcontainers write it.
fn is_home(s: &str) -> bool {
    let s = s.trim_end_matches('/');
    let var = |v: &str| {
        s == format!("${v}")
            || s.strip_prefix(&format!("${{{v}"))
                .is_some_and(|r| r.starts_with(['}', ':', '-', '?']))
    };
    s == "~"
        || var("home")
        || var("userprofile")
        || s.starts_with("${localenv:home")
        || s.starts_with("${localenv:userprofile")
        || s == "/root"
        || ["/home/", "/users/"].iter().any(|h| {
            s.strip_prefix(h)
                .is_some_and(|u| !u.is_empty() && !u.contains('/'))
        })
}

/// `.` and `..` resolved without touching the disk, and how many levels a
/// relative path climbs above where it starts (`/..` stays `/`).
fn normalize(s: &str) -> (String, usize) {
    let absolute = s.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    let mut climbed = 0usize;
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() && !absolute {
                    climbed += 1;
                }
            }
            _ => stack.push(c),
        }
    }
    let joined = stack.join("/");
    (
        if absolute {
            format!("/{joined}")
        } else {
            joined
        },
        climbed,
    )
}

/// A host path that hands the container the host: a container engine socket,
/// the root or a run directory, a home directory, a credential directory in
/// one, or (with `depth`, the directories between the scanned root and the
/// file) a relative path that climbs out of the checkout.
fn host_path_at(src: &str, depth: Option<usize>) -> bool {
    let raw = src.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    if socket(&raw) {
        return true;
    }
    let (s, climbed) = normalize(&raw);
    if raw.starts_with('.') && depth.is_some_and(|d| climbed > d) {
        return true;
    }
    let t = s.trim_end_matches('/');
    if s.starts_with('/') && (t.is_empty() || t == "/var/run" || t == "/run") {
        return true;
    }
    if is_home(&s) {
        return true;
    }
    let comps: Vec<&str> = t.split('/').collect();
    let under_home = (1..comps.len()).any(|i| is_home(&comps[..i].join("/")));
    under_home
        && (comps.iter().any(|c| CRED_DIRS.contains(c))
            || t.contains("/.config/gcloud")
            || t.contains("/.config/gh"))
}

fn host_path(src: &str) -> bool {
    host_path_at(src, None)
}

/// A container engine socket named anywhere in `s`: on the host side, or on
/// the container side when the host side is a variable def0 cannot read.
fn socket(s: &str) -> bool {
    let s = s.to_ascii_lowercase();
    ["docker.sock", "podman.sock", "containerd.sock"]
        .iter()
        .any(|k| s.contains(k))
}

/// The host side of a short-syntax volume `src:dst[:mode]`; the first colon
/// outside `${...}` ends it.
fn volume_source(v: &str) -> &str {
    let b = v.as_bytes();
    let mut depth = 0usize;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'$' if b.get(i + 1) == Some(&b'{') => {
                depth += 1;
                i += 1;
            }
            b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => return &v[..i],
            _ => {}
        }
        i += 1;
    }
    v
}

fn bad_cap(c: &str) -> bool {
    let c = c.trim().to_ascii_lowercase();
    CAPS.contains(&c.strip_prefix("cap_").unwrap_or(&c))
}

fn bad_security_opt(o: &str) -> bool {
    let o = o.to_ascii_lowercase();
    o.contains("unconfined") || o.contains("label=disable") || o.contains("label:disable")
}

fn host_word(v: &str) -> bool {
    v.trim().eq_ignore_ascii_case("host")
}

/// The source of a `--mount`/`mounts` string `type=bind,source=/x,target=/y`.
fn mount_source(m: &str) -> Option<&str> {
    m.split(',').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        matches!(k.trim().to_ascii_lowercase().as_str(), "source" | "src").then_some(v)
    })
}

/// First line of a compose mapping that gives the host. Every mapping in the
/// document is judged, so a service outside `services` (compose v1) or one
/// built from an `x-` anchor is seen.
fn compose(doc: &Node, depth: usize) -> Option<u32> {
    let host = |s: &str| host_path_at(s, Some(depth));
    let mut todo: Vec<&Node> = vec![doc];
    while let Some(n) = todo.pop() {
        match &n.value {
            Value::Str(_) => continue,
            Value::Seq(items) => {
                todo.extend(items.iter());
                continue;
            }
            Value::Map(_) => {}
        }
        for (k, v) in n.entries() {
            todo.push(v);
            let Some(key) = k.as_str() else { continue };
            let bad = match key.to_ascii_lowercase().as_str() {
                "privileged" => truthy(v),
                "network_mode" | "pid" | "ipc" | "userns_mode" => v.as_str().is_some_and(host_word),
                "cap_add" => v.items().iter().any(|c| c.as_str().is_some_and(bad_cap)),
                "security_opt" => v
                    .items()
                    .iter()
                    .any(|o| o.as_str().is_some_and(bad_security_opt)),
                "volumes" => v.items().iter().any(|vol| match &vol.value {
                    Value::Str(s) => host(volume_source(s)) || socket(s),
                    Value::Map(_) => ["source", "target"].iter().any(|k| {
                        vol.get(k).iter().any(|s| {
                            s.as_str()
                                .is_some_and(|t| socket(t) || (*k == "source" && host(t)))
                        })
                    }),
                    Value::Seq(_) => false,
                }),
                _ => false,
            };
            if bad {
                return Some(v.line.max(k.line));
            }
        }
    }
    None
}

/// Docker `run` arguments that give the container the host.
fn bad_run_args(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].trim();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if f.starts_with('-') => (f, Some(v)),
            // `-v/x:/y`: a short flag with its value attached.
            _ if a.starts_with("-v") && !a.starts_with("--") && a.len() > 2 => ("-v", a.get(2..)),
            _ => (a, None),
        };
        let next = || inline.or_else(|| args.get(i + 1).map(String::as_str));
        let bad = match flag {
            "--privileged" => true,
            "--network" | "--net" | "--pid" | "--ipc" | "--userns" => next().is_some_and(host_word),
            "--cap-add" => next().is_some_and(bad_cap),
            "--security-opt" => next().is_some_and(bad_security_opt),
            "-v" | "--volume" => next().is_some_and(|v| host_path(volume_source(v))),
            "--mount" => next().and_then(mount_source).is_some_and(host_path),
            _ => false,
        };
        if bad {
            return true;
        }
        i += 1;
    }
    false
}

/// Line of the first `"key"` in `text` (1 when it is written another way).
fn key_line(text: &str, key: &str) -> u32 {
    text.find(&format!("\"{key}\""))
        .map_or(1, |at| line_of(text.as_bytes(), at))
}

fn devcontainer(text: &str, doc: &Json) -> Option<u32> {
    let get = |k: &str| doc.get(k);
    let strings = |k: &str| -> Vec<String> {
        match get(k) {
            Some(Json::Array(a)) => a
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    };
    if get("privileged").is_some_and(|v| v == &Json::Bool(true)) {
        return Some(key_line(text, "privileged"));
    }
    if bad_run_args(&strings("runArgs")) {
        return Some(key_line(text, "runArgs"));
    }
    if strings("capAdd").iter().any(|c| bad_cap(c)) {
        return Some(key_line(text, "capAdd"));
    }
    if strings("securityOpt").iter().any(|o| bad_security_opt(o)) {
        return Some(key_line(text, "securityOpt"));
    }
    if get("workspaceMount")
        .and_then(Json::as_str)
        .and_then(mount_source)
        .is_some_and(host_path)
    {
        return Some(key_line(text, "workspaceMount"));
    }
    // These features hand the container the host's Docker socket.
    if let Some(Json::Object(features)) = get("features")
        && features.keys().any(|k| {
            let k = k.to_ascii_lowercase();
            k.contains("docker-outside-of-docker") || k.contains("docker-from-docker")
        })
    {
        return Some(key_line(text, "features"));
    }
    if let Some(Json::Array(mounts)) = get("mounts") {
        let bad = mounts.iter().any(|m| match m {
            Json::String(s) => mount_source(s).is_some_and(host_path),
            Json::Object(o) => o
                .get("source")
                .and_then(Json::as_str)
                .is_some_and(host_path),
            _ => false,
        });
        if bad {
            return Some(key_line(text, "mounts"));
        }
    }
    None
}

/// The escape character a Dockerfile declares in its leading parser directives.
fn escape_char(text: &str) -> char {
    for line in text.lines() {
        let l = line.trim();
        let Some(d) = l.strip_prefix('#') else { break };
        let d = d.trim();
        if let Some((k, v)) = d.split_once('=')
            && k.trim().eq_ignore_ascii_case("escape")
        {
            return if v.trim() == "`" { '`' } else { '\\' };
        }
    }
    '\\'
}

/// A remote `ADD` source: HTTP(S) or git.
fn remote(src: &str) -> bool {
    let s = src.trim().to_ascii_lowercase();
    ["http://", "https://", "git@", "git://", "ssh://"]
        .iter()
        .any(|p| s.starts_with(p))
}

/// Line of the first `ADD` (or `ONBUILD ADD`) of a remote source without
/// `--checksum`. Logical lines are joined across escaped line ends; comment
/// lines inside an instruction are dropped, as Docker drops them.
fn dockerfile(text: &str) -> Option<u32> {
    let esc = escape_char(text);
    let vars = remote_vars(text);
    let mut logical = String::new();
    let mut start = 0u32;
    let mut in_instr = false;
    for (i, raw) in text.lines().enumerate() {
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let trimmed = raw.trim();
        if in_instr && trimmed.starts_with('#') {
            continue;
        }
        if !in_instr {
            start = n;
            logical.clear();
        }
        let cont = raw.trim_end().ends_with(esc);
        let piece = if cont {
            &raw.trim_end()[..raw.trim_end().len() - esc.len_utf8()]
        } else {
            raw
        };
        logical.push_str(piece);
        logical.push(' ');
        in_instr = cont;
        if !cont && add_without_checksum(&logical, vars) {
            return Some(start);
        }
    }
    (in_instr && add_without_checksum(&logical, vars)).then_some(start)
}

/// True when an `ARG` or `ENV` of the Dockerfile sets a variable to a remote
/// URL: an `ADD` of a variable may then fetch it.
fn remote_vars(text: &str) -> bool {
    text.lines().any(|l| {
        let mut w = l.split_whitespace();
        let first = w.next().unwrap_or("");
        (first.eq_ignore_ascii_case("arg") || first.eq_ignore_ascii_case("env"))
            && w.any(|x| {
                let v = x.split_once('=').map_or(x, |(_, v)| v);
                remote(v.trim_matches(['"', '\'']))
            })
    })
}

fn add_without_checksum(instr: &str, vars: bool) -> bool {
    let mut words = instr.split_whitespace();
    let mut first = words.next().unwrap_or("");
    if first.eq_ignore_ascii_case("onbuild") {
        first = words.next().unwrap_or("");
    }
    if !first.eq_ignore_ascii_case("add") {
        return false;
    }
    let rest: Vec<&str> = words.collect();
    if rest
        .iter()
        .any(|w| w.to_ascii_lowercase().starts_with("--checksum"))
    {
        return false;
    }
    let args: Vec<&str> = rest.into_iter().filter(|w| !w.starts_with("--")).collect();
    let joined = args.join(" ");
    if joined.trim_start().starts_with('[') {
        if let Ok(Json::Array(a)) = serde_json::from_str::<Json>(joined.trim()) {
            let n = a.len();
            return a.iter().take(n.saturating_sub(1)).any(|v| {
                v.as_str()
                    .is_some_and(|s| remote(s) || (vars && s.contains('$')))
            });
        }
        return joined.contains("http://") || joined.contains("https://");
    }
    let n = args.len();
    args.iter()
        .take(n.saturating_sub(1))
        .any(|s| remote(s) || (vars && s.contains('$')))
}

/// D0-SUP-007.
pub struct ContainerHost;

impl Rule for ContainerHost {
    fn check(&self, file: &FileInput<'_>, out: &mut Vec<Finding>) -> Result<(), ScanError> {
        let p = file.path.as_match();
        let (comp, dev, docker) = (is_compose(p), is_devcontainer(p), is_dockerfile(p));
        let depth = p.split('/').count().saturating_sub(1);
        if !(comp || dev || docker) {
            // Another YAML file is judged when it reads as a compose project;
            // one that does not parse is not a known compose file, so no ERROR.
            if is_yaml(p)
                && file.mode == InputMode::Whole
                && let Some(text) = file.content.and_then(|c| std::str::from_utf8(c).ok())
                && text.contains("services")
                && let Ok(docs) = yaml::parse(text)
                && let Some(l) = docs
                    .iter()
                    .filter(|d| looks_compose(d))
                    .find_map(|d| compose(d, depth))
            {
                hit(out, HOST, Level::Flag, file, (l, 0), MSG);
            }
            return Ok(());
        }
        let Some(text) = body(file)? else {
            return Ok(());
        };
        let line = if docker {
            dockerfile(&text)
        } else if file.mode == InputMode::Fragment {
            regex(&FRAGMENT)?
                .find(&text)
                .map(|m| line_of(text.as_bytes(), m.start()))
        } else if comp {
            let docs = yaml::parse(&text).map_err(|e| unparseable(file, e.line))?;
            docs.iter().find_map(|d| compose(d, depth))
        } else {
            // D0-AI-001 already reports an unparseable devcontainer as ERROR.
            let doc = jsonc::parse(&text).ok_or_else(|| unparseable(file, 0))?;
            devcontainer(&text, &doc)
        };
        if let Some(l) = line {
            hit(out, HOST, Level::Flag, file, (l, 0), MSG);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_paths() {
        for s in [
            "/var/run/docker.sock",
            "${DOCKER_SOCK:-/var/run/docker.sock}",
            "/run/user/1000/podman/podman.sock",
            "/",
            "/var/run",
            "~",
            "~/",
            "$HOME",
            "${HOME}",
            "/root",
            "/home/dev",
            "/Users/dev/",
            "~/.ssh",
            "${HOME}/.aws/credentials",
            "/home/x/.kube",
            "~/.config/gcloud",
            "${localEnv:HOME}/.ssh",
            "${HOME?}/.ssh",
            "${HOME:?unset}",
            "/usr/..",
            "/etc/../root",
        ] {
            assert!(host_path(s), "{s}");
        }
        for s in [
            "./data",
            "data",
            "~/projects/app",
            "/home/x/src",
            "/srv/app",
            "./.docker",
            "/etc/nginx",
            "pgdata",
        ] {
            assert!(!host_path(s), "{s}");
        }
    }

    #[test]
    fn volume_sources() {
        assert_eq!(volume_source("/a:/b:ro"), "/a");
        assert_eq!(
            volume_source("${S:-/var/run/docker.sock}:/s"),
            "${S:-/var/run/docker.sock}"
        );
        assert_eq!(volume_source("data"), "data");
    }

    #[test]
    fn run_args() {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        for a in [
            v(&["--privileged"]),
            v(&["--network=host"]),
            v(&["--pid", "host"]),
            v(&["--cap-add=SYS_ADMIN"]),
            v(&["--security-opt", "seccomp=unconfined"]),
            v(&["-v", "/var/run/docker.sock:/var/run/docker.sock"]),
            v(&[
                "--mount",
                "type=bind,source=${localEnv:HOME}/.ssh,target=/s",
            ]),
        ] {
            assert!(bad_run_args(&a), "{a:?}");
        }
        for a in [
            v(&["--network=bridge"]),
            v(&["--cap-add=NET_ADMIN"]),
            v(&["-v", "./x:/x"]),
            v(&["--init"]),
        ] {
            assert!(!bad_run_args(&a), "{a:?}");
        }
    }

    #[test]
    fn adds() {
        for t in [
            "FROM x\nADD https://x.example/a.tgz /a\n",
            "FROM x\nadd --chown=1:1 http://x.example/a /a\n",
            "FROM x\nADD \\\n  https://x.example/a /a\n",
            "FROM x\nADD [\"https://x.example/a\", \"/a\"]\n",
            "FROM x\nONBUILD ADD https://x.example/a /a\n",
            "# escape=`\nFROM x\nADD `\n  https://x.example/a /a\n",
            "FROM x\nADD git@github.com:a/b.git /b\n",
        ] {
            assert!(dockerfile(t).is_some(), "{t}");
        }
        for t in [
            "FROM x\nADD --checksum=sha256:abc https://x.example/a /a\n",
            "FROM x\nADD ./a /a\n",
            "FROM x\nCOPY https://x.example/a /a\n",
            "FROM x\nRUN echo ADD https://x.example/a /a\n",
            "FROM x\n# ADD https://x.example/a /a\n",
        ] {
            assert!(dockerfile(t).is_none(), "{t}");
        }
    }
}
