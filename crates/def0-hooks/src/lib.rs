//! Agent choke points (SPEC §15, §17): adapters that put def0 in front of an
//! agent's tool calls and outputs. Every adapter fails closed: an error is a
//! deny or a withheld output, never a pass.
#![forbid(unsafe_code)]

pub mod ccedit;
pub mod claude;
pub mod editor;
pub mod post;
