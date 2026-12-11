//! The generator on structs and enums inside nested modules, checked against
//! serde's derive.
//!
//! `deny(warnings)` also checks that the `cfg_attr(any(), codegen...)` markers
//! and the generated code compile without warnings.

#![deny(warnings)]
#![allow(dead_code)]

use std::fmt::Debug;

use serde::{de::DeserializeOwned, Serialize};

include!("fixtures/nested.rs");

mod serde_impls {
    include!(concat!(env!("OUT_DIR"), "/nested_serde.rs"));
}

/// The same types with serde's derive, as the reference.
mod derived {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    pub struct Failure;

    pub type Result<T> = core::result::Result<T, Failure>;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    pub struct Meters(pub u32);

    pub mod outer {
        use serde::{Deserialize, Serialize};

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        pub struct Pair {
            pub left: String,
            pub right: String,
        }

        pub type Answer = crate::derived::Result<Pair>;

        pub mod inner {
            use serde::{Deserialize, Serialize};

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub struct List {
                pub items: Vec<String>,
            }

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub struct Signed {
                pub value: i32,
            }

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub enum Choice {
                List(List),
                Signed(Signed),
                Nothing {},
            }

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub struct Labeled {
                pub label: String,
                pub id: u32,
                pub weight: Option<u32>,
            }

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub struct Holder {
                pub list: List,
                pub length: crate::derived::Meters,
            }

            #[derive(Debug, PartialEq, Serialize, Deserialize)]
            pub struct Empty {}

            pub type ListResult = crate::derived::Result<List>;
        }
    }
}

/// Same bytes as derive (JSON, CBOR, packed CBOR, postcard), every format
/// round-trips, and the value reads back equal (compared through `Debug`, since
/// the generated and derived types are different types with the same names).
fn assert_like_derive<G, D>(g: &G, d: &D)
where
    G: Serialize + DeserializeOwned + Debug,
    D: Serialize + Debug,
{
    assert_eq!(format!("{g:?}"), format!("{d:?}"));

    let json = serde_json::to_string(g).unwrap();
    assert_eq!(json, serde_json::to_string(d).unwrap(), "JSON for {g:?}");
    let cbor = serde_cbor::ser::to_vec(g).unwrap();
    assert_eq!(cbor, serde_cbor::ser::to_vec(d).unwrap(), "CBOR for {g:?}");
    let packed = serde_cbor::ser::to_vec_packed(g).unwrap();
    assert_eq!(packed, serde_cbor::ser::to_vec_packed(d).unwrap(), "packed CBOR for {g:?}");
    let post = postcard::to_allocvec(g).unwrap();
    assert_eq!(post, postcard::to_allocvec(d).unwrap(), "postcard for {g:?}");

    let back: [G; 4] = [
        serde_json::from_str(&json).unwrap(),
        serde_cbor::de::from_slice(&cbor).unwrap(),
        serde_cbor::de::from_slice(&packed).unwrap(),
        postcard::from_bytes(&post).unwrap(),
    ];
    for back in back {
        assert_eq!(format!("{back:?}"), format!("{g:?}"));
    }
}

/// Builds the same value from the generated types and from the derived ones,
/// and checks them with `assert_like_derive`.
macro_rules! like_derive {
    ($($value:tt)*) => {{
        let generated = { $($value)* };
        let derived = {
            use derived::*;
            $($value)*
        };
        assert_like_derive(&generated, &derived);
    }};
}

#[test]
fn same_as_derive() {
    like_derive!(Failure);
    like_derive!(Meters(7));
    like_derive!(outer::Pair { left: "a".into(), right: "b".into() });
    like_derive!(outer::inner::List { items: vec![] });
    like_derive!(outer::inner::List { items: vec!["x".into(), "y".into()] });
    like_derive!(outer::inner::Signed { value: -1 });
    like_derive!(outer::inner::Choice::List(outer::inner::List { items: vec![] }));
    like_derive!(outer::inner::Choice::Signed(outer::inner::Signed { value: 3 }));
    like_derive!(outer::inner::Choice::Nothing {});
    like_derive!(outer::inner::Labeled { label: "l".into(), id: 8, weight: Some(16) });
    like_derive!(outer::inner::Labeled { label: "l".into(), id: 8, weight: None });
    like_derive!(outer::inner::Holder {
        list: outer::inner::List { items: vec!["z".into()] },
        length: Meters(3),
    });
    like_derive!(outer::inner::Empty {});
}

/// `Result` aliases use serde's own impls for `Result`; the generated impls
/// of the types inside must work with them.
#[test]
fn result_aliases_same_as_derive() {
    like_derive!({
        let r: outer::Answer = Ok(outer::Pair { left: "a".into(), right: "b".into() });
        r
    });
    like_derive!({
        let r: outer::Answer = Err(Failure);
        r
    });
    like_derive!({
        let r: outer::inner::ListResult = Ok(outer::inner::List { items: vec!["x".into()] });
        r
    });
}

/// Inputs where a naive implementation would differ from derive: both must give
/// the same result, errors included.
#[test]
fn reads_like_derive() {
    use derived::outer::inner::Labeled as D;
    use outer::inner::Labeled as G;
    let inputs = [
        // A missing `Option` field is `None`.
        r#"{"label":"a","id":1}"#,
        // A missing required field is an error.
        r#"{"label":"a"}"#,
        // A struct given as a sequence, in field order.
        r#"["a",1,null]"#,
        // A sequence that is too short is an error.
        r#"["a"]"#,
        // Unknown fields are ignored.
        r#"{"label":"a","id":1,"weight":2,"extra":true}"#,
        // A field given twice is an error.
        r#"{"label":"a","label":"b","id":1}"#,
    ];
    for input in inputs {
        let g = serde_json::from_str::<G>(input).map_err(|e| e.to_string());
        let d = serde_json::from_str::<D>(input).map_err(|e| e.to_string());
        assert_eq!(format!("{g:?}"), format!("{d:?}"), "input: {input}");
    }

    // Unit and newtype structs.
    for input in ["null", "{}", "7"] {
        let g = serde_json::from_str::<Failure>(input).map_err(|e| e.to_string());
        let d = serde_json::from_str::<derived::Failure>(input).map_err(|e| e.to_string());
        assert_eq!(format!("{g:?}"), format!("{d:?}"), "Failure from {input}");
        let g = serde_json::from_str::<Meters>(input).map_err(|e| e.to_string());
        let d = serde_json::from_str::<derived::Meters>(input).map_err(|e| e.to_string());
        assert_eq!(format!("{g:?}"), format!("{d:?}"), "Meters from {input}");
    }
}
