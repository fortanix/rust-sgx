# fortanix-vme-abi-codegen

Generates the `serde::Serialize` and `serde::Deserialize` impls in
`fortanix-vme-abi/src/serde_impls.rs`.

`fortanix-vme-abi` is built into Rust's std, which can't use serde's derive macros
([rust-lang/rust#64671](https://github.com/rust-lang/rust/issues/64671)).
This tool writes the impls as plain Rust instead, using only serde's public API.
The result builds against both crates.io serde and the `fortanix/serde` fork used by std.

The output has the same wire format as `#[derive(Serialize, Deserialize)]`.
This is a development tool only: it is not published, and std never depends on it.

## Usage

From the `rust-sgx` root:

```sh
# Regenerate after changing an enum in lib.rs
cargo run -p fortanix-vme-abi-codegen -- \
    fortanix-vme/fortanix-vme-abi/src/lib.rs \
    fortanix-vme/fortanix-vme-abi/src/serde_impls.rs

# Check that the file is up to date (exits 1 if not). Writes nothing.
cargo run -p fortanix-vme-abi-codegen -- --check \
    fortanix-vme/fortanix-vme-abi/src/lib.rs \
    fortanix-vme/fortanix-vme-abi/src/serde_impls.rs
```

Never edit `serde_impls.rs` by hand: change `lib.rs` and regenerate.

## What it supports

It generates impls for every enum in the input file. Supported variants:

- unit: `Closed`
- newtype: `Failed(Error)`
- struct: `Connect { addr: String }`

It reports an error for anything else, rather than skipping it:
generic enums, explicit discriminants, `#[cfg]` on a variant,
tuple variants with more than one field, and enums with no variants.

The generated code reads the same inputs as derive does. A missing `Option` field
becomes `None`, and a struct variant can also be read as a sequence of its values
(formats like postcard and bincode use this).
One caveat: a field counts as `Option` only when its type is written `Option<T>`,
`core::option::Option<T>` or `std::option::Option<T>`. Through a type alias,
a missing field is an error.

The generated code can't clash with names in `lib.rs`. Every name it introduces
starts with `__`, and it uses absolute paths (`::serde::…`, `::core::…`).

## Tests

```sh
cargo test -p fortanix-vme-abi-codegen
```

The tests compare the generated code with serde's derive on the enum in
`tests/fixtures/shape.rs`:

- JSON, CBOR, packed CBOR and postcard produce the same bytes as derive.
  The packed and postcard checks catch wrong variant indices.
- Every format round-trips.
- Edge-case inputs give the same result as derive: missing, unknown or duplicate fields,
  a struct variant given as a sequence, an unknown variant.

`tests/fixtures/clash.rs` gives user types the names of the generator's internals,
to check that the generated code still compiles and works next to them.

The tests also check that the checked-in `tests/fixtures/*_serde.rs` files are up to date.
If you change the generator, regenerate them from this crate's folder:

```sh
cargo run -- tests/fixtures/shape.rs tests/fixtures/shape_serde.rs
cargo run -- tests/fixtures/clash.rs tests/fixtures/clash_serde.rs
```
