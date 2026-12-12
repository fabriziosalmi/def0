//! `CITATION.cff` names the version being built: the tagged tree is what people
//! cite, so a release commit that leaves the old version there fails here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;

#[test]
fn citation_names_the_current_version() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../CITATION.cff");
    let text = fs::read_to_string(&path).unwrap();
    let cited: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("version: "))
        .map(|value| value.trim_matches('"'))
        .collect();
    assert_eq!(
        cited,
        [env!("CARGO_PKG_VERSION")],
        "CITATION.cff is behind Cargo.toml; run: python3 scripts/sync_citation.py"
    );
}
