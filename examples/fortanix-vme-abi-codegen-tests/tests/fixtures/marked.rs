// Test input for `--marked-only`. `build.rs` generates its impls (`marked_serde.rs`, in `OUT_DIR`).
// Only marked items, directly or through a module, get impls. Unmarked ones derive
// `Serialize` themselves: if the generator also implemented it, the build would fail.

#[cfg_attr(any(), codegen)]
#[derive(Debug, PartialEq)]
pub struct Marked {
    pub x: u8,
}

/// Unmarked, and generic: the generator must not even look at it.
#[derive(Debug, PartialEq, serde::Serialize)]
pub struct Unmarked<T>(pub T);

#[cfg_attr(any(), codegen)]
pub mod messages {
    /// Marked through its module.
    #[derive(Debug, PartialEq)]
    pub enum Inside {
        A,
        B(u8),
    }

    /// The nearest marker wins.
    #[cfg_attr(any(), codegen(skip))]
    #[derive(Debug, PartialEq, serde::Serialize)]
    pub struct SkippedInside {
        pub z: u8,
    }
}

pub mod unmarked {
    #[derive(Debug, PartialEq, serde::Serialize)]
    pub struct AlsoUnmarked;
}
