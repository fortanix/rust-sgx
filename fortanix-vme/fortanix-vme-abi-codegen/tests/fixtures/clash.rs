// Test input for the generator. `tests/fixtures/clash_serde.rs` is generated from it.
// The user's types below reuse names the generated code could use internally:
// helper types, generic parameters, local variables and prelude items.
// The generated code must still compile and work next to them.

// Field types named like generator internals. Their serde impls come from derive,
// kept in a module of their own so the shadowing items below don't reach derive's output.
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

// Shadow prelude items and a common variable name.
#[allow(dead_code)]
pub struct Ok;
#[allow(dead_code)]
pub struct None;
#[allow(dead_code, non_upper_case_globals)]
pub const value: u8 = 0;

// Named like the `Value` associated type of serde's `Visitor`.
#[derive(Debug, PartialEq)]
pub enum Value {
    Tag(Tag),
    Field { field: Field, state: EnumVisitor, map: M, seq: Q, key: A },
}
