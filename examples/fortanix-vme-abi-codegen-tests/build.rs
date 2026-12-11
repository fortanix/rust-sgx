//! Generates the serde impls of the test fixtures into `OUT_DIR` with
//! fortanix-vme-abi-codegen, so the tests always run against the current
//! generator. The tests `include!` them from there.
//!
//! The generator is a build-dependency: when it changes, Cargo rebuilds and
//! reruns this script by itself. A fixture the generator rejects fails the build.

use std::{env, fs, path::Path};

use fortanix_vme_abi_codegen::{generate, Options};

/// (fixture name in `tests/fixtures/`, `--marked-only`)
const FIXTURES: &[(&str, bool)] = &[("shape", false), ("clash", false), ("nested", false), ("marked", true)];

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    let fixtures = Path::new(&manifest_dir).join("tests/fixtures");

    // Also rerun when a fixture changes (a directory is scanned for changes in its files).
    println!("cargo:rerun-if-changed=tests/fixtures");

    for &(name, marked_only) in FIXTURES {
        let input = fixtures.join(format!("{name}.rs"));
        let source = fs::read_to_string(&input)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", input.display()));
        let generated = generate(&source, &Options { marked_only })
            .unwrap_or_else(|e| panic!("{}: {e}", input.display()));
        let output = Path::new(&out_dir).join(format!("{name}_serde.rs"));
        fs::write(&output, generated).unwrap_or_else(|e| panic!("cannot write {}: {e}", output.display()));
    }
}
