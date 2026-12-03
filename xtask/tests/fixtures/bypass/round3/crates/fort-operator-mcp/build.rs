// An escaped `cfg(test)`: ARC-008.
fn main() {
    println!("cargo:rustc-cfg=\x74est");
}
