//! Checks the generator against serde_derive.

use std::{fs, path::Path};

/// The enum with the generated impls.
mod generated {
    include!("fixtures/shape.rs");

    mod serde_impls {
        include!("fixtures/shape_serde.rs");
    }
}

/// The same enum with serde's derive, as the reference.
mod derived {
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    pub enum Shape {
        Empty,
        Circle(u32),
        Rect { width: u32, height: u32 },
        Label { text: String, color: Option<u32> },
    }
}

/// An enum next to user types named like the generator's internals.
mod clash {
    include!("fixtures/clash.rs");

    mod serde_impls {
        include!("fixtures/clash_serde.rs");
    }
}

use derived::Shape as D;
use generated::Shape as G;

fn cases() -> Vec<(G, D)> {
    vec![
        (G::Empty, D::Empty),
        (G::Circle(7), D::Circle(7)),
        (G::Rect { width: 3, height: 4 }, D::Rect { width: 3, height: 4 }),
        (G::Label { text: "hi".into(), color: Some(2) }, D::Label { text: "hi".into(), color: Some(2) }),
        (G::Label { text: "hi".into(), color: None }, D::Label { text: "hi".into(), color: None }),
    ]
}

/// The checked-in output must match what the generator produces now.
/// The same check, run on fortanix-vme-abi's lib.rs, is what keeps serde_impls.rs in sync.
#[test]
fn fixtures_are_up_to_date() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for name in ["shape", "clash"] {
        let source = fs::read_to_string(dir.join(format!("{name}.rs"))).unwrap();
        let expected = fortanix_vme_abi_codegen::generate(&source).unwrap();
        let current = fs::read_to_string(dir.join(format!("{name}_serde.rs"))).unwrap();
        assert!(
            current == expected,
            "tests/fixtures/{name}_serde.rs is out of date. From the crate folder, run:\n    \
             cargo run -- tests/fixtures/{name}.rs tests/fixtures/{name}_serde.rs"
        );
    }
}

/// Same bytes as derive in formats that identify variants and fields by name
/// (JSON, CBOR), by index (packed CBOR), and by position only (postcard: struct
/// variants as sequences).
#[test]
fn same_encoding_as_derive() {
    for (g, d) in cases() {
        assert_eq!(serde_json::to_string(&g).unwrap(), serde_json::to_string(&d).unwrap());
        assert_eq!(serde_cbor::ser::to_vec(&g).unwrap(), serde_cbor::ser::to_vec(&d).unwrap());
        assert_eq!(
            serde_cbor::ser::to_vec_packed(&g).unwrap(),
            serde_cbor::ser::to_vec_packed(&d).unwrap()
        );
        assert_eq!(postcard::to_allocvec(&g).unwrap(), postcard::to_allocvec(&d).unwrap());
    }
}

#[test]
fn roundtrip() {
    for (g, _) in cases() {
        let json = serde_json::to_string(&g).unwrap();
        assert_eq!(serde_json::from_str::<G>(&json).unwrap(), g);
        let cbor = serde_cbor::ser::to_vec(&g).unwrap();
        assert_eq!(serde_cbor::de::from_slice::<G>(&cbor).unwrap(), g);
        let packed = serde_cbor::ser::to_vec_packed(&g).unwrap();
        assert_eq!(serde_cbor::de::from_slice::<G>(&packed).unwrap(), g);
        let post = postcard::to_allocvec(&g).unwrap();
        assert_eq!(postcard::from_bytes::<G>(&post).unwrap(), g);
    }
}

/// Inputs that only differ between derive and a naive implementation:
/// both must accept or reject them alike, with the same result.
#[test]
fn reads_like_derive() {
    let inputs = [
        // A missing `Option` field is `None`.
        r#"{"Label":{"text":"hi"}}"#,
        // A missing required field is an error.
        r#"{"Rect":{"width":3}}"#,
        // A struct variant given as a sequence, in field order.
        r#"{"Rect":[3,4]}"#,
        // A sequence that is too short is an error.
        r#"{"Rect":[3]}"#,
        // Unknown fields are ignored.
        r#"{"Rect":{"width":3,"height":4,"depth":5}}"#,
        // A field given twice is an error.
        r#"{"Rect":{"width":3,"width":4,"height":5}}"#,
        // An unknown variant is an error.
        r#"{"Hexagon":{}}"#,
    ];
    for input in inputs {
        let g = serde_json::from_str::<G>(input).map_err(|e| e.to_string());
        let d = serde_json::from_str::<D>(input).map_err(|e| e.to_string());
        assert_eq!(format!("{g:?}"), format!("{d:?}"), "input: {input}");
    }
}

#[test]
fn no_name_clashes() {
    use clash::*;
    let values = [
        Value::Tag(Tag(1)),
        Value::Field { field: Field(1), state: EnumVisitor(2), map: M(3), seq: Q(4), key: A(5) },
    ];
    for v in values {
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), v);
        let post = postcard::to_allocvec(&v).unwrap();
        assert_eq!(postcard::from_bytes::<Value>(&post).unwrap(), v);
    }
}

#[test]
fn rejects_unsupported_enums() {
    for source in [
        "enum A<T> { X(T) }",
        "enum A { X = 1 }",
        "enum A { X(u8, u8) }",
        "enum A { #[cfg(unix)] X }",
        "enum A {}",
    ] {
        assert!(fortanix_vme_abi_codegen::generate(source).is_err(), "accepted: {source}");
    }
}
