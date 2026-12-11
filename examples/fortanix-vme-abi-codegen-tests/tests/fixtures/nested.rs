// Test input for the generator: every struct shape, types inside nested modules,
// `crate::` paths and `Result` aliases. `build.rs` generates its impls (`nested_serde.rs`, in `OUT_DIR`).
// It is included at the root of `tests/nested.rs`, so `crate::` paths work as in a real crate.
// If you change a type here, also change the derived copy in `tests/nested.rs`.

pub type Id = u32;

/// A unit struct.
#[derive(Debug, PartialEq)]
pub struct Failure;

/// Shadows the prelude's `Result`: the generated code must not use it.
pub type Result<T> = core::result::Result<T, Failure>;

/// A newtype struct.
#[derive(Debug, PartialEq)]
pub struct Meters(pub u32);

/// Generic: without the marker it would be an error.
/// It derives `Serialize` itself, so generating impls for it would fail to compile.
#[cfg_attr(any(), codegen(skip))]
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct Wrapper<T>(pub T);

/// Never compiled: the generated impls must carry the same `#[cfg]`.
#[cfg(any())]
pub struct Gone;

pub mod outer {
    //! Inner doc comments inside modules are fine.

    #[derive(Debug, PartialEq)]
    pub struct Pair {
        pub left: String,
        pub right: String,
    }

    pub type Answer = crate::Result<Pair>;

    pub mod inner {
        #[derive(Debug, PartialEq)]
        pub struct List {
            pub items: Vec<String>,
        }

        #[derive(Debug, PartialEq)]
        pub struct Signed {
            pub value: i32,
        }

        /// An enum inside a module, with newtype and struct variants.
        #[derive(Debug, PartialEq)]
        pub enum Choice {
            List(List),
            Signed(Signed),
            Nothing {},
        }

        #[derive(Debug, PartialEq)]
        pub struct Labeled {
            pub label: String,
            pub id: crate::Id,
            pub weight: Option<u32>,
        }

        /// `List` is only in scope here: the generated code must not name it.
        #[derive(Debug, PartialEq)]
        pub struct Holder {
            pub list: List,
            pub length: crate::Meters,
        }

        /// No fields: an empty map on the wire.
        #[derive(Debug, PartialEq)]
        pub struct Empty {}

        pub type ListResult = crate::Result<List>;

        /// Private: can't be named from the generated module, so it must be skipped.
        #[cfg_attr(any(), codegen(skip))]
        #[allow(dead_code)]
        struct Private;
    }

    /// Never compiled, with everything inside it.
    #[cfg(any())]
    pub mod disabled {
        pub struct AlsoGone {
            pub x: u8,
        }
    }
}
