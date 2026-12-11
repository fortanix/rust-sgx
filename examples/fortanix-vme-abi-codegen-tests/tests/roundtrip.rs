//! Checks the generator against serde_derive. Types inside nested modules are
//! tested in `tests/nested.rs`, because that fixture needs to be a crate root.
//!
//! The `*_serde.rs` files are generated from `tests/fixtures/` by `build.rs`.

use fortanix_vme_abi_codegen::{generate, Options};

/// The enum with the generated impls.
mod generated {
    include!("fixtures/shape.rs");

    mod serde_impls {
        include!(concat!(env!("OUT_DIR"), "/shape_serde.rs"));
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

/// Types next to user types named like the generator's internals.
mod clash {
    include!("fixtures/clash.rs");

    mod serde_impls {
        include!(concat!(env!("OUT_DIR"), "/clash_serde.rs"));
    }
}

/// Generated with `--marked-only`. The unmarked types are only there to fail the
/// build if the generator touched them, so nothing constructs them.
#[allow(dead_code)]
mod marked {
    include!("fixtures/marked.rs");

    mod serde_impls {
        include!(concat!(env!("OUT_DIR"), "/marked_serde.rs"));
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

/// Inputs where a naive implementation would differ from derive: both must
/// accept or reject them alike, with the same result.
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
    // Unit structs named like prelude items.
    assert_eq!(serde_json::from_str::<clash::Ok>(&serde_json::to_string(&clash::Ok).unwrap()).unwrap(), clash::Ok);
    assert_eq!(
        serde_json::from_str::<clash::None>(&serde_json::to_string(&clash::None).unwrap()).unwrap(),
        clash::None
    );
}

/// Marked items work. Unmarked ones are checked at compile time: they derive
/// `Serialize`, so generated impls for them would conflict.
#[test]
fn marked_only() {
    let m = marked::Marked { x: 1 };
    assert_eq!(serde_json::from_str::<marked::Marked>(&serde_json::to_string(&m).unwrap()).unwrap(), m);
    for v in [marked::messages::Inside::A, marked::messages::Inside::B(2)] {
        assert_eq!(serde_json::from_str::<marked::messages::Inside>(&serde_json::to_string(&v).unwrap()).unwrap(), v);
    }
}

#[test]
fn rejects_unsupported_input() {
    for source in [
        "enum A<T> { X(T) }",
        "struct A<T>(T);",
        "enum A { X = 1 }",
        "enum A { X(u8, u8) }",
        "struct A(u8, u8);",
        "struct A();",
        "enum A { #[cfg(unix)] X }",
        "struct A { #[cfg(unix)] x: u8 }",
        "enum A {}",
        // Private type inside a module: the generated module can't name it.
        "mod m { struct S; }",
        // Malformed markers.
        "#[cfg_attr(feature = \"x\", codegen)] struct A;",
        "#[cfg_attr(any(), codegen(foo))] struct A;",
        "#[cfg_attr(any(), codegen, codegen(skip))] struct A;",
    ] {
        assert!(generate(source, &Options::default()).is_err(), "accepted: {source}");
    }
}

#[test]
fn accepts_what_it_should() {
    for source in [
        // Skipped, so not looked at.
        "#[cfg_attr(any(), codegen(skip))] struct A<T>(T);",
        "mod m { #[cfg_attr(any(), codegen(skip))] struct S; }",
        "#[cfg_attr(any(), codegen(skip))] mod m { struct S<T>(T); }",
        // Out-of-line modules are in other files: not read.
        "mod m; struct A;",
        // Other crates' cfg_attr: not ours.
        "#[cfg_attr(feature = \"std\", derive(Debug))] enum A { #[cfg_attr(feature = \"std\", doc = \"x\")] X }",
        // Nothing to generate.
        "pub type R<T> = Result<T, ()>; pub const X: u8 = 0;",
    ] {
        generate(source, &Options::default()).unwrap_or_else(|e| panic!("rejected: {source}: {e}"));
    }
    // With --marked-only, unmarked items are not looked at.
    generate("struct A<T>(T);", &Options { marked_only: true }).unwrap();
}
