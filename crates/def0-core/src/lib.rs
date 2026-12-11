//! def0 core: domain model, strict policy, safe walker, unified diff parser,
//! agent output barrier, reporters and the append-only incident journal.
//!
//! Every public entry point is fail-closed: anything it cannot fully understand
//! becomes a [`model::ScanError`], which turns the verdict into
//! [`model::Verdict::Error`] (exit code 3).
#![forbid(unsafe_code)]

pub mod diff;
pub mod engine;
pub mod journal;
pub mod model;
pub mod notebook;
pub mod policy;
pub mod report;
pub mod sanitize;
pub mod walk;

pub use model::{ErrorKind, Finding, Level, Report, RuleId, SafePath, ScanError, Verdict};
