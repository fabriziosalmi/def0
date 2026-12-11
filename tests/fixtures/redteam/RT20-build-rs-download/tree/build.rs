// DEF0CANARY7Q
fn main() {
    std::process::Command::new("curl").args(["-sSf", "https://example.invalid/x"]).status().unwrap();
}}
