#![forbid(unsafe_code)]
//! def0 rule modules (SPEC §13, §14). Every rule is deterministic, does no I/O
//! and emits only static messages: no content of the scanned file leaves a rule.

pub mod agent;
pub mod build;
pub mod ci;
pub(crate) mod code;
pub mod container;
pub mod gitconfig;
pub mod gitdir;
pub mod ide;
pub mod js;
pub mod jsonc;
pub(crate) mod lex;
pub mod magic;
pub mod obf;
pub mod prompt;
pub mod python;
pub mod text;
pub mod unicode;
pub mod yaml;

use def0_core::engine::{FileInput, Rule};
use def0_core::{Finding, Level, RuleId};

pub(crate) fn hit(
    out: &mut Vec<Finding>,
    id: RuleId,
    level: Level,
    file: &FileInput<'_>,
    (line, col): (u32, u32),
    msg: &'static str,
) {
    out.push(Finding::new(id, level, file.path.clone(), line, col, msg));
}

/// Every rule of the catalog, in rule id order.
pub const ALL: &[&dyn Rule] = &[
    &unicode::Bidi,
    &unicode::Tags,
    &unicode::Homoglyph,
    &unicode::Invisible,
    &unicode::LineHiding,
    &magic::Disguised,
    &magic::Blob,
    &magic::Oversize,
    &unicode::EncodingCookie,
    &ide::VsCodeAutorun,
    &ide::CargoExec,
    &ide::GitModules,
    &ide::PolicyTamper,
    &ide::VsCodeSettings,
    &ide::Envrc,
    &ide::WatchedFragment,
    &ide::WatchedSymlink,
    &gitdir::GitDirExec,
    &agent::AgentExec,
    &agent::McpServer,
    &prompt::PromptInjection,
    &prompt::HtmlSmuggling,
    &js::JsSupply,
    &python::PySupply,
    &build::BuildCode,
    &container::ContainerHost,
    &ci::GithubActions,
    &obf::CodeBehaviour,
];

/// The rules on text that reaches a model, for a file an agent is about to
/// read (SPEC §15, D-016): bytes that hide or reorder text, and injection.
pub const READ: &[&dyn Rule] = &[
    &unicode::Bidi,
    &unicode::Tags,
    &unicode::Homoglyph,
    &unicode::Invisible,
    &unicode::LineHiding,
    &prompt::PromptInjection,
    &prompt::HtmlSmuggling,
];
