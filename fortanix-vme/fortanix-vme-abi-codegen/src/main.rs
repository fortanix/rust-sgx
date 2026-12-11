//! Usage: fortanix-vme-abi-codegen [--check] [--marked-only] <input.rs> <output.rs>
//!
//! Writes the serde impls for the enums and structs in <input.rs> to <output.rs>.
//!   --check        write nothing; fail if <output.rs> is not up to date
//!   --marked-only  only items marked `#[cfg_attr(any(), codegen)]` get impls

use std::{env, fs, process::ExitCode};

use fortanix_vme_abi_codegen::{generate, Options};

const USAGE: &str = "usage: fortanix-vme-abi-codegen [--check] [--marked-only] <input.rs> <output.rs>";

fn main() -> ExitCode {
    let mut check = false;
    let mut options = Options::default();
    let mut paths = Vec::new();
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--check" => check = true,
            "--marked-only" => options.marked_only = true,
            flag if flag.starts_with("--") => {
                eprintln!("unknown option {flag}\n{USAGE}");
                return ExitCode::from(2);
            }
            _ => paths.push(arg),
        }
    }
    let [input, output] = match <[String; 2]>::try_from(paths) {
        Ok(paths) => paths,
        Err(_) => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let source = match fs::read_to_string(&input) {
        Ok(source) => source,
        Err(e) => {
            eprintln!("cannot read {input}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let generated = match generate(&source, &options) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{input}: {e}");
            return ExitCode::FAILURE;
        }
    };

    if check {
        if fs::read_to_string(&output).ok().as_deref() == Some(generated.as_str()) {
            return ExitCode::SUCCESS;
        }
        let flags = if options.marked_only { "--marked-only " } else { "" };
        eprintln!(
            "{output} is out of date. Regenerate with:\n    \
             cargo run -p fortanix-vme-abi-codegen -- {flags}{input} {output}"
        );
        return ExitCode::FAILURE;
    }

    if let Err(e) = fs::write(&output, generated) {
        eprintln!("cannot write {output}: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
