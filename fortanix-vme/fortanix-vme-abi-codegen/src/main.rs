//! Usage: fortanix-vme-abi-codegen [--check] <input.rs> <output.rs>
//!
//! Writes the serde impls for the enums in <input.rs> to <output.rs>.
//! With --check, writes nothing and fails if <output.rs> is not up to date.

use std::{env, fs, process::ExitCode};

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let check = args.first().map(String::as_str) == Some("--check");
    if check {
        args.remove(0);
    }
    let [input, output] = match <[String; 2]>::try_from(args) {
        Ok(paths) => paths,
        Err(_) => {
            eprintln!("usage: fortanix-vme-abi-codegen [--check] <input.rs> <output.rs>");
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
    let generated = match fortanix_vme_abi_codegen::generate(&source) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{input}: {e}");
            return ExitCode::FAILURE;
        }
    };

    if check {
        if fs::read_to_string(&output).ok().as_deref() == Some(generated.as_str()) {
            println!("Generated code matches {output}.");
            return ExitCode::SUCCESS;
        }
        eprintln!(
            "{output} is out of date. Regenerate with:\n    cargo run -p fortanix-vme-abi-codegen -- {input} {output}"
        );
        return ExitCode::FAILURE;
    }

    if let Err(e) = fs::write(&output, generated) {
        eprintln!("cannot write {output}: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
