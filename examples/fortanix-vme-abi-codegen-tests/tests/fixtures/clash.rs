// Test input for the generator. `build.rs` generates its impls (`clash_serde.rs`, in `OUT_DIR`).
// The user's types below reuse names the generated code could use internally:
// helper types, generic parameters, local variables and prelude items.
// The generated code must still compile and work next to them.

// Field types named like generator internals. Their serde impls come from derive,
// kept in a module of their own so the shadowing items below don't reach derive's
// output. The marker keeps the generator out of it.
#[cfg_attr(any(), codegen(skip))]
mod types {
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Tag(pub u8);
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Field(pub u8);
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct EnumVisitor(pub u8);
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct A(pub u8);
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct M(pub u8);
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub struct Q(pub u8);
}
pub use types::*;

// Shadow prelude items and a common variable name. `Ok` and `None` are unit
// structs, so they get generated impls too, which must cope with their names.
#[allow(dead_code)]
#[derive(Debug, PartialEq)]
pub struct Ok;
#[allow(dead_code)]
#[derive(Debug, PartialEq)]
pub struct None;
#[allow(dead_code, non_upper_case_globals)]
pub const value: u8 = 0;

// Named like the `Value` associated type of serde's `Visitor`.
#[derive(Debug, PartialEq)]
pub enum Value {
    Tag(Tag),
    Field { field: Field, state: EnumVisitor, map: M, seq: Q, key: A },
}
