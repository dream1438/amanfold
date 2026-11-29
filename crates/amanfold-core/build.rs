//! Refuse nightly compilers. curve25519-dalek 4.x turns on its AVX-512
//! backend only on nightly, and that backend computes some scalar
//! multiplications wrongly (RUSTSEC-2026-0620). The fix is in 5.1, which
//! opaque-ke and ed25519-dalek do not support yet; until then the core must
//! be built with a stable compiler. See .cargo/audit.toml.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTC");
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let version = Command::new(rustc)
        .arg("-V")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if version.contains("nightly") || version.contains("-dev") {
        panic!(
            "amanfold-core must be built with a stable Rust compiler \
             (curve25519-dalek AVX-512 bug, RUSTSEC-2026-0620); found: {version}"
        );
    }
}
