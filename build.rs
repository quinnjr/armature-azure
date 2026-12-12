//! Intentionally empty build script.
//!
//! It exists only so the `syn` build-dependency in Cargo.toml is used: that
//! dependency enables syn 2's `extra-traits` feature on the host side, which
//! azure_core_macros 1.0.0 needs but does not request itself.

use syn as _;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
}
