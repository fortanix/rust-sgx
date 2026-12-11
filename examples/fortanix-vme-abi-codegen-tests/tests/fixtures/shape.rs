// Test input for the generator. `build.rs` generates its impls (`shape_serde.rs`, in `OUT_DIR`).
// If you change this enum, also change the derived copy in `tests/roundtrip.rs`.

#[derive(Debug, PartialEq)]
pub enum Shape {
    Empty,
    Circle(u32),
    Rect { width: u32, height: u32 },
    Label { text: String, color: Option<u32> },
}
