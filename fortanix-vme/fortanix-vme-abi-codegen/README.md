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
# Regenerate after changing a type in lib.rs
cargo run -p fortanix-vme-abi-codegen -- \
    fortanix-vme/fortanix-vme-abi/src/lib.rs \
    fortanix-vme/fortanix-vme-abi/src/serde_impls.rs

# Check that the file is up to date (exits 1 if not). Writes nothing.
cargo run -p fortanix-vme-abi-codegen -- --check \
    fortanix-vme/fortanix-vme-abi/src/lib.rs \
    fortanix-vme/fortanix-vme-abi/src/serde_impls.rs
```

Add `--marked-only` to generate impls only for marked items (see below).

Never edit `serde_impls.rs` by hand: change `lib.rs` and regenerate.
`lib.rs` must declare it as a direct child module, for example
`#[cfg(feature = "serde")] mod serde_impls;`.

## What it supports

It reads enums and structs at the top level of the input file and inside inline
modules (`mod x { … }`). It doesn't follow `mod x;` into other files, and ignores
aliases, constants, functions and impls.

- Structs: unit `Failure;`, newtype `Meters(u32)`, named fields `Pair { left: String }`
  (also `Empty {}`).
- Enum variants: unit `Closed`, newtype `Failed(Error)`, struct `Connect { addr: String }`.

Aliases such as `type Answer = Result<Pair, Failure>` need nothing:
serde implements `Result` itself.

It reports an error for anything else, rather than skipping it:
generic types, tuples with more than one field, explicit discriminants,
`#[cfg]` on a variant or field, enums with no variants, and private types inside modules.

The generated code:

- Reads the same inputs as derive. A missing `Option` field becomes `None`.
  A struct can also be read as a sequence of its values, as postcard and bincode send it.
  A field counts as `Option` only when its type is written `Option<T>`,
  `core::option::Option<T>` or `std::option::Option<T>`. Through a type alias,
  a missing field is an error.
- Names each type by its path, such as `super::outer::inner::List`,
  and never writes field types: the compiler infers them. Types inside modules
  must be `pub` or `pub(crate)`.
- Copies `#[cfg]` attributes from a type and its enclosing modules onto its impls.
- Can't clash with names in `lib.rs`. Every name it introduces starts with `__`,
  and it uses absolute paths (`::serde::…`, `::core::…`).

## Choosing what to generate

By default, every supported enum and struct gets impls. A marker on a type,
or on a module (it then covers everything inside), changes that:

```rust
#[cfg_attr(any(), codegen(skip))]   // no impls
#[cfg_attr(any(), codegen)]         // impls; with --marked-only, only these get impls
```

The nearest marker wins: a `codegen(skip)` type inside a `codegen` module is skipped.

`any()` is always false, so the compiler drops these attributes: no
unknown-attribute error and no `unexpected_cfgs` warning. Only the generator reads them.
Don't use `#[cfg(codegen)]`. It would remove the item itself, and `rustc` warns
about the unknown cfg name.

## Tests

The tests are in their own crate,
[`examples/fortanix-vme-abi-codegen-tests`](../../examples/fortanix-vme-abi-codegen-tests),
so their build script only runs when they are built. From the `rust-sgx` root:

```sh
cargo test -p fortanix-vme-abi-codegen-tests
```

They compare the generated code with serde's derive. Run them after any change to the
generator. CI runs them through `cargo test --all`.
