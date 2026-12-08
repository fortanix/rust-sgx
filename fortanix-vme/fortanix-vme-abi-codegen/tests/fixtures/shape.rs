// Test input for the generator. `tests/fixtures/shape_serde.rs` is generated from it.
// If you change this enum, also change the derived copy in `tests/roundtrip.rs`.

#[derive(Debug, PartialEq)]
pub enum Shape {
    Empty,
    Circle(u32),
    Rect { width: u32, height: u32 },
    Label { text: String, color: Option<u32> },
}
