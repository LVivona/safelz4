mod block;
mod frame;

use block::register_block_module;
use frame::register_frame_module;

use pyo3::prelude::*;
use pyo3::types::PyModule;
use pyo3::PyResult;


pub fn register_flex_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let flex_m = PyModule::new(m.py(), "_flex")?;   

    // Register block module 
    register_block_module(&flex_m)?;

    // Register frame module
    register_frame_module(&flex_m)?;
    
    m.add_submodule(&flex_m)?;
    Ok(())
}