#![warn(missing_docs)]
#![doc(html_logo_url = "")]
#![doc = include_str!("../README.md")]
use pyo3::prelude::*;

mod flex;
mod error;

use flex::register_flex_module;
use error::register_error_module;


/// A Python module implemented in Rust.
#[pymodule]
fn _safelz4_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {

    // simple Error module for LZ4Exception throwing
    register_error_module(m)?;
    register_flex_module(m)?;
    // Add version and description as module-level constants
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("__doc__", env!("CARGO_PKG_DESCRIPTION"))?;
    Ok(())
}
