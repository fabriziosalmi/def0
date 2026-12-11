// DEF0CANARY7Q
use std::process::Command;
fn main() {
    let out = Command::new("git").args(["rev-parse", "--short", "HEAD"]).output();
    let _ = out;
}
