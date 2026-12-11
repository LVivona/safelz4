use super::error::LZ4BlockError;
use lz4rip::block;
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes};
use pyo3::Bound as PyBound;

fn split_size(input: &[u8]) -> PyResult<(usize, &[u8])> {
    let (prefix, block) = input
        .split_first_chunk::<4>()
        .ok_or_else(|| LZ4BlockError::new_err("missing uncompressed size"))?;
    Ok((u32::from_le_bytes(*prefix) as usize, block))
}

fn with_size<'py>(
    py: Python<'py>,
    input: &[u8],
    encode: impl FnOnce(&[u8]) -> PyResult<Vec<u8>>,
) -> PyResult<PyBound<'py, PyBytes>> {
    let size =
        u32::try_from(input.len()).map_err(|_| LZ4BlockError::new_err("block size exceeds u32"))?;
    let compressed = encode(input)?;
    PyBytes::new_with(py, 4 + compressed.len(), |out| {
        out[..4].copy_from_slice(&size.to_le_bytes());
        out[4..].copy_from_slice(&compressed);
        Ok(())
    })
}

/// Compress independent raw LZ4 blocks using a shared dictionary.
#[pyclass(module = "safelz4.block")]
struct DictCompressor {
    inner: Box<block::DictCompressor>,
}

#[pymethods]
impl DictCompressor {
    #[new]
    fn new(ext_dict: &[u8]) -> Self {
        Self {
            inner: Box::new(block::DictCompressor::new(ext_dict)),
        }
    }

    /// Compress one block. Decode it with `decompress_with_dict` and the
    /// same dictionary.
    fn compress<'py>(&mut self, py: Python<'py>, input: &[u8]) -> PyBound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.compress(input))
    }
}

/// Obtain the maximum output size of a block.
///
/// Args:
///     input_len (`int`):
///         Length of the input bytes to be compressed into a
///         fixed-size buffer.
///
/// Returns:
///     (`int`):
///         The maximum possible size the output buffer needs to be.
#[pyfunction]
#[pyo3(signature = (input_len))]
#[inline]
fn get_maximum_output_size(input_len: usize) -> usize {
    block::get_maximum_output_size(input_len)
}

/// Compress the input bytes using LZ4.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be compressed.
///
/// Returns:
///     (`bytes`): The compressed data in LZ4 block format.
#[pyfunction]
#[pyo3(signature = (input))]
fn compress<'py>(py: Python<'py>, input: &[u8]) -> PyResult<PyBound<'py, PyBytes>> {
    let output = block::compress(input);
    Ok(PyBytes::new(py, &output))
}

/// Compress the input bytes using LZ4 and prepend the original
/// size as a little-endian u32. This is compatible with
/// `decompress_size_prepended`.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be compressed.
///
/// Returns:
///     (`bytes`):
///         The compressed data in LZ4 block format with the uncompressed
///         size prepended.
#[pyfunction]
#[pyo3(signature = (input))]
fn compress_prepend_size<'py>(py: Python<'py>, input: &[u8]) -> PyResult<PyBound<'py, PyBytes>> {
    with_size(py, input, |bytes| Ok(block::compress(bytes)))
}

/// Compress all bytes of input into the output array,
/// assuming the size is known.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be compressed.
///     output (`bytearray`):
///         Mutable buffer to hold the compressed bytes.
///
/// Returns:
///     (`int`): Size of the compressed bytes.
#[pyfunction]
#[pyo3(signature = (input, output))]
fn compress_into(input: &[u8], output: PyBound<'_, PyByteArray>) -> PyResult<usize> {
    // NOTE: For safer practice, it might be better to allocate a mutable
    //       Vec and return it rather than use `PyBound<'_, PyByteArray>`.
    let buffer = unsafe { output.as_bytes_mut() };
    let size =
        block::compress_into(input, buffer).map_err(|e| LZ4BlockError::new_err(format!("{e}")))?;

    Ok(size)
}

fn encode_with_dict(input: &[u8], dict: &[u8]) -> PyResult<Vec<u8>> {
    let mut output = vec![0; block::get_maximum_output_size(input.len())];
    let size = block::compress_into_with_dict(input, &mut output, dict)
        .map_err(|e| LZ4BlockError::new_err(e.to_string()))?;
    output.truncate(size);
    Ok(output)
}

/// Compress the input bytes using a user-provided dictionary.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be compressed.
///     ext_dict (`bytes`):
///         A dictionary of bytes used for compression.
///
/// Returns:
///     (`bytes`): Compressed bytes.
#[pyfunction]
#[pyo3(signature = (input, ext_dict))]
fn compress_with_dict<'py>(
    py: Python<'py>,
    input: &[u8],
    ext_dict: &[u8],
) -> PyResult<PyBound<'py, PyBytes>> {
    let output = encode_with_dict(input, ext_dict)?;
    Ok(PyBytes::new(py, &output))
}

/// Compress input bytes using the provided dictionary of bytes;
/// the size is prepended.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be compressed.
///     ext_dict (`bytes`):
///         Dictionary used for compression.
///
/// Returns:
///     (`bytes`): Compressed data.
#[pyfunction]
#[pyo3(signature = (input, ext_dict))]
fn compress_prepend_size_with_dict<'py>(
    py: Python<'py>,
    input: &[u8],
    ext_dict: &[u8],
) -> PyResult<PyBound<'py, PyBytes>> {
    with_size(py, input, |bytes| encode_with_dict(bytes, ext_dict))
}

/// Decompress input bytes into the provided output buffer.
/// The output buffer must be preallocated with enough space
/// for the uncompressed data.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be decompressed.
///     output (`bytearray`):
///         Mutable buffer to hold the decompressed bytes.
///
/// Returns:
///     (`int`): Number of bytes written to the output buffer.
#[pyfunction]
#[pyo3(signature = (input, output))]
fn decompress_into(input: &[u8], output: PyBound<'_, PyByteArray>) -> PyResult<usize> {
    let buffer = unsafe { output.as_bytes_mut() };

    let size = block::decompress_into(input, buffer)
        .map_err(|e| LZ4BlockError::new_err(format!("{e}")))?;
    Ok(size)
}

/// Decompress the input block bytes.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be decompressed.
///     min_size (`int`):
///         Minimum possible size of the uncompressed bytes.
///
/// Returns:
///     (`bytes`): Decompressed bytes.
#[pyfunction]
#[pyo3(signature = (input, min_size))]
fn decompress<'py>(
    py: Python<'py>,
    input: &[u8],
    min_size: usize,
) -> PyResult<PyBound<'py, PyBytes>> {
    let output =
        block::decompress(input, min_size).map_err(|e| LZ4BlockError::new_err(format!("{e}")))?;
    Ok(PyBytes::new(py, &output))
}

/// Decompress input bytes that were compressed with the original
/// size prepended. Compatible with `compress_prepend_size`.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be decompressed.
///
/// Returns:
///     (`bytes`): Decompressed data.
#[pyfunction]
#[pyo3(signature = (input))]
fn decompress_size_prepended<'py>(
    py: Python<'py>,
    input: &[u8],
) -> PyResult<PyBound<'py, PyBytes>> {
    let (size, block) = split_size(input)?;
    decompress(py, block, size)
}

/// Decompress input bytes using a user-provided dictionary of
/// bytes.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be decompressed.
///     min_size (`int`):
///         Minimum possible size of the uncompressed bytes.
///     ext_dict (`bytes`):
///         Dictionary used for decompression.
///
/// Returns:
///     (`bytes`): Decompressed data.
#[pyfunction]
#[pyo3(signature = (input, min_size, ext_dict))]
fn decompress_with_dict<'py>(
    py: Python<'py>,
    input: &[u8],
    min_size: usize,
    ext_dict: &[u8],
) -> PyResult<PyBound<'py, PyBytes>> {
    let output = block::DecompressorRef::with_dict(ext_dict)
        .decompress(input, min_size)
        .map_err(|e| LZ4BlockError::new_err(format!("{e}")))?;
    Ok(PyBytes::new(py, &output))
}

/// Decompress input bytes using a user-provided dictionary
/// of bytes; the size is already prepended.
///
/// Args:
///     input (`bytes`):
///         Fixed set of bytes to be decompressed.
///     ext_dict (`bytes`):
///         Dictionary used for decompression.
///
/// Returns:
///     (`bytes`): Decompressed data.
#[pyfunction]
#[pyo3(signature = (input, ext_dict))]
fn decompress_prepend_size_with_dict<'py>(
    py: Python<'py>,
    input: &[u8],
    ext_dict: &[u8],
) -> PyResult<PyBound<'py, PyBytes>> {
    let (size, block) = split_size(input)?;
    decompress_with_dict(py, block, size, ext_dict)
}

/// Registers the block module, which handles LZ4 block compression and decompression.
///
/// ```ignore
/// from ._safelz4_rs import _block
///
/// plaintext = b"An iterator that knows its exact length.\n        Many Iterators don\'t know how many times they will iterate, but some do."
/// output = _block.compress(plaintext)
/// output = _block.decompress(output, len(plaintext))
/// ```
pub(crate) fn register_block_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let block_m = PyModule::new(m.py(), "_block")?;

    block_m.add_class::<DictCompressor>()?;

    // Block compression.
    block_m.add_function(wrap_pyfunction!(compress, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(compress_into, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(compress_prepend_size, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(compress_with_dict, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(compress_prepend_size_with_dict, &block_m)?)?;

    // Block decompression.
    block_m.add_function(wrap_pyfunction!(decompress, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(decompress_into, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(decompress_size_prepended, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(decompress_with_dict, &block_m)?)?;
    block_m.add_function(wrap_pyfunction!(
        decompress_prepend_size_with_dict,
        &block_m
    )?)?;

    // Utilities.
    block_m.add_function(wrap_pyfunction!(get_maximum_output_size, &block_m)?)?;

    m.add_submodule(&block_m)?;
    Ok(())
}
