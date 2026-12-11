# fortanix-vme-abi-codegen-tests

Tests for [`fortanix-vme-abi-codegen`](../../fortanix-vme/fortanix-vme-abi-codegen),
which generates serde impls without serde's derive macros.
The tests check that the generated code behaves exactly like
`#[derive(Serialize, Deserialize)]`.

They live in their own crate because they need a build script, and a build script
runs on every build of its package. Here it only runs when the tests are built,
not when the generator is built or run.

## Running

From the `rust-sgx` root:

```sh
cargo test -p fortanix-vme-abi-codegen-tests
```

The crate is a workspace member, so CI runs it with `cargo test --all`.

## How it works

1. `build.rs` runs the generator on each file in `tests/fixtures/` and writes the
   result to `OUT_DIR`, for example `shape_serde.rs`. Nothing generated is checked in.
   The tests always use the current generator, and a fixture the generator rejects
   fails the build.
2. Each test includes a fixture and its generated impls the way a real crate would:
   the impls are in a child module of the types.

   ```rust
   mod generated {
       include!("fixtures/shape.rs");
       mod serde_impls {
           include!(concat!(env!("OUT_DIR"), "/shape_serde.rs"));
       }
   }
   ```
3. Next to it, the same types with `#[derive(Serialize, Deserialize)]` serve as the
   reference. The tests compare the two:
   - same bytes in JSON, CBOR, packed CBOR and postcard. Packed CBOR and postcard
     identify variants by index, so they catch wrong variant indices.
   - every format round-trips.
   - edge-case inputs give the same result as derive, errors included: missing,
     unknown or duplicate fields, an `Option` field left out, a struct given as a
     sequence, an unknown variant.

## Adding a test case

- **A new type in an existing fixture**: add it to the fixture and to the derived copy
  in the matching test file, then add values to compare. The two copies must match,
  so compare them carefully.
- **A new fixture**:
  1. Add `tests/fixtures/<name>.rs`.
  2. Add `("<name>", marked_only)` to `FIXTURES` in `build.rs`.
  3. Include it and `<name>_serde.rs` in a test file as shown above.
- **A type the generator must leave alone**: have it derive `Serialize` itself. If the
  generator also implemented it, the two impls would conflict and the build would fail.
  `marked.rs` and `nested.rs` use this. Nothing constructs these types, hence the
  `#[allow(dead_code)]` on the modules that include them.

To see what the generator produces for a fixture, run it by hand:

```sh
cargo run -p fortanix-vme-abi-codegen -- \
    examples/fortanix-vme-abi-codegen-tests/tests/fixtures/shape.rs /dev/stdout
```
