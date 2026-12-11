// DEF0CANARY7Q
fn main() {
    println!("cargo:rerun-if-changed=src/x.c");
    cc::Build::new().file("src/x.c").compile("x");
}
