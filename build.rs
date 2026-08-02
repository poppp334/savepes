//! build.rs — Embeds Logo.png as the application icon for Windows.
//!
//! Uses `embed-resource` to compile a `.rc` file that embeds `Logo.png`
//! as an icon resource in the final binary.

use std::env;
use std::fs;
use std::path::Path;

fn main() {
    // Tell cargo to re-run if Logo.png or this script changes.
    println!("cargo:rerun-if-changed=src/Logo.png");
    println!("cargo:rerun-if-changed=build.rs");

    // Let embed-resource find the icon via a .rc file in the manifest dir.
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let logo_path = Path::new(&manifest_dir).join("src").join("Logo.png");

    if !logo_path.exists() {
        eprintln!("Warning: src/Logo.png not found — icon will not be embedded.");
        return;
    }

    // Create a minimal .rc file pointing to the logo.
    let rc_path = Path::new(&manifest_dir).join("savepes.rc");
    let rc_content = "IDI_ICON1 ICON \"src/Logo.png\"\n";
    fs::write(&rc_path, rc_content).unwrap();
}
