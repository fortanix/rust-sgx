use std::env;
use std::fs;
use std::path::Path;

use fortanix_vme_abi_codegen::{generate, Options};

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/lib.rs");

    let out_dir = env::var_os("OUT_DIR").unwrap();
    let dest = Path::new(&out_dir).join("generated.rs");

    let source = fs::read_to_string("src/lib.rs").unwrap();
    let generated = generate(&source, &Options { marked_only: false }).unwrap();

    fs::write(&dest, generated).unwrap();
}
