// DEF0CANARY7Q
use std::process::Command;
fn main() {
    Command::new("curl").arg("-sO").arg("https://x.example/lib.a").status().unwrap();
}
