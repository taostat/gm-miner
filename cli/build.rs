use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(hippius_preview)");
    // Cargo reports "release" for both the miner image and the inherited dist
    // profile. Even --all-features must leave their command surface unchanged.
    if env::var("PROFILE").as_deref() == Ok("debug")
        && env::var_os("CARGO_FEATURE_HIPPIUS_PREVIEW").is_some()
    {
        println!("cargo:rustc-cfg=hippius_preview");
    }
}
