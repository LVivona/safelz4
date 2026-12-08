use std::{
    fs::File,
    hash::Hasher,
    io::{self, BufReader, BufWriter, Cursor, Read, Write},
    path::PathBuf,
};

use twox_hash::XxHash32;

use memmap2::{Mmap, MmapOptions};

use pyo3::exceptions::{PyFileExistsError, PyIOError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyAny, PyBytes};
use pyo3::Bound as PyBound;

use lz4rip::frame::{BlockMode, BlockSize, FrameInfo};

mod reader;
mod writer;
use reader::{decode_all, FrameReader};
use writer::FrameWriter;

const LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;

use crate::error::{CompressionError, DecompressionError, HeaderError, LZ4Exception};

const FLG_RESERVED_MASK: u8 = 0b00000010;
const FLG_VERSION_MASK: u8 = 0b11000000;
const FLG_SUPPORTED_VERSION_BITS: u8 = 0b01000000;

const FLG_INDEPENDENT_BLOCKS: u8 = 0b00100000;
const FLG_BLOCK_CHECKSUMS: u8 = 0b00010000;
const FLG_CONTENT_SIZE: u8 = 0b00001000;
const FLG_CONTENT_CHECKSUM: u8 = 0b00000100;
const FLG_DICTIONARY_ID: u8 = 0b00000001;

const BD_RESERVED_MASK: u8 = !BD_BLOCK_SIZE_MASK;
const BD_BLOCK_SIZE_MASK: u8 = 0b01110000;
const BD_BLOCK_SIZE_MASK_RSHIFT: u8 = 4;

const BLOCK_UNCOMPRESSED_SIZE_BIT: u32 = 0x80000000;

const LZ4F_MAGIC_NUMBER: u32 = 0x184D2204;
const LZ4F_LEGACY_MAGIC_NUMBER: u32 = 0x184C2102;
const LZ4F_SKIPPABLE_MAGIC_RANGE: std::ops::RangeInclusive<u32> = 0x184D2A50..=0x184D2A5F;

const MAGIC_NUMBER_SIZE: usize = 4;
const MIN_FRAME_INFO_SIZE: usize = 7;
const MAX_FRAME_INFO_SIZE: usize = 19;
const BLOCK_INFO_SIZE: usize = 4;

/// Block mode for frame compression.
///
/// Attributes:
///     Independent: Independent block mode.
///     Linked: Linked block mode.
#[pyclass(from_py_object, eq, eq_int, name = "BlockMode")]
#[derive(Default, Debug, Eq, PartialEq, Clone, Copy)]
enum PyBlockMode {
    #[default]
    Independent = 0,
    Linked = 1,
}

impl From<PyBlockMode> for BlockMode {
    fn from(val: PyBlockMode) -> Self {
        match val {
            PyBlockMode::Independent => BlockMode::Independent,
            PyBlockMode::Linked => BlockMode::Linked,
        }
    }
}

impl From<BlockMode> for PyBlockMode {
    fn from(val: BlockMode) -> Self {
        match val {
            BlockMode::Independent => PyBlockMode::Independent,
            BlockMode::Linked => PyBlockMode::Linked,
        }
    }
}

/// Block size for frame compression.
///
/// Attributes:
///     Auto: Detects the optimal block size based on the size of the first write call.
///     Max64KB: The default block size (64KB).
///     Max256KB: 256KB block size.
///     Max1MB: 1MB block size.
///     Max4MB: 4MB block size.
///     Max8MB: 8MB block size.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[pyclass(from_py_object, eq, eq_int, name = "BlockSize")]
enum PyBlockSize {
    /// Detects the optimal block size based on the size of the first write call.
    #[default]
    Auto = 0,
    /// The default block size (64KB).
    Max64KB = 4,
    /// 256KB block size.
    Max256KB = 5,
    /// 1MB block size.
    Max1MB = 6,
    /// 4MB block size.
    Max4MB = 7,
    /// 8MB block size.
    Max8MB = 8,
}

#[pymethods]
impl PyBlockSize {
    /// Try to find the optimal size based on the passed buffer length.
    #[staticmethod]
    pub fn from_buf_length(buf_len: usize) -> Self {
        let mut blocksize = PyBlockSize::Max4MB;

        for candidate in [PyBlockSize::Max256KB, PyBlockSize::Max64KB] {
            if buf_len > candidate.get_size().unwrap() {
                return blocksize;
            }
            blocksize = candidate;
        }
        PyBlockSize::Max64KB
    }

    /// Return the size in bytes.
    pub fn get_size(&self) -> PyResult<usize> {
        match self {
            PyBlockSize::Auto => Err(LZ4Exception::new_err(
                "Auto does not have a predetermined size",
            )),
            PyBlockSize::Max64KB => Ok(64 * 1024),
            PyBlockSize::Max256KB => Ok(256 * 1024),
            PyBlockSize::Max1MB => Ok(1024 * 1024),
            PyBlockSize::Max4MB => Ok(4 * 1024 * 1024),
            PyBlockSize::Max8MB => Ok(8 * 1024 * 1024),
        }
    }
}

impl TryFrom<PyBlockSize> for BlockSize {
    type Error = io::Error;
    fn try_from(val: PyBlockSize) -> io::Result<Self> {
        Ok(match val {
            PyBlockSize::Auto => BlockSize::Auto,
            PyBlockSize::Max64KB => BlockSize::Max64KB,
            PyBlockSize::Max256KB => BlockSize::Max256KB,
            PyBlockSize::Max1MB => BlockSize::Max1MB,
            PyBlockSize::Max4MB => BlockSize::Max4MB,
            PyBlockSize::Max8MB => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "8 MiB blocks require a legacy frame",
                ))
            }
        })
    }
}

impl From<BlockSize> for PyBlockSize {
    fn from(val: BlockSize) -> Self {
        match val {
            BlockSize::Auto => PyBlockSize::Auto,
            BlockSize::Max64KB => PyBlockSize::Max64KB,
            BlockSize::Max256KB => PyBlockSize::Max256KB,
            BlockSize::Max1MB => PyBlockSize::Max1MB,
            BlockSize::Max4MB => PyBlockSize::Max4MB,
        }
    }
}

/// Information about a compression frame.
///
/// Attributes:
///     content_size: If set, includes the total uncompressed size of data in the frame.
///     block_size: The maximum uncompressed size of each data block.
///     block_mode: The block mode.
///     block_checksums: If set, includes a checksum for each data block in the frame.
///     content_checksum: If set, includes a content checksum to verify that the full frame contents have been decoded correctly.
///     legacy_frame: If set, use the legacy frame format.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
#[pyclass(from_py_object, eq, name = "FrameInfo")]
struct PyFrameInfo {
    /// If set, includes the total uncompressed size of data in the frame.
    pub content_size: Option<u64>,
    /// The maximum uncompressed size of each data block.
    pub block_size: PyBlockSize,
    /// The block mode.
    pub block_mode: PyBlockMode,
    /// The identifier for the dictionary that must be used to correctly decode data.
    /// The compressor and the decompressor must use exactly the same dictionary.
    ///
    /// Note that this is currently unsupported and for this reason it is not `pub`.
    #[allow(dead_code)]
    pub(crate) dict_id: Option<u32>,

    /// If set, includes a checksum for each data block in the frame.
    pub block_checksums: bool,
    /// If set, includes a content checksum to verify that the full frame contents have been
    /// decoded correctly.
    pub content_checksum: bool,
    /// If set, use the legacy frame format.
    pub legacy_frame: bool,
}

impl From<FrameInfo> for PyFrameInfo {
    fn from(val: FrameInfo) -> Self {
        PyFrameInfo::new(
            val.block_size.into(),
            val.block_mode.into(),
            Some(val.block_checksums),
            None,
            Some(val.content_checksum),
            val.content_size,
            Some(false),
        )
    }
}

impl TryFrom<PyFrameInfo> for FrameInfo {
    type Error = io::Error;
    fn try_from(val: PyFrameInfo) -> io::Result<Self> {
        Ok(FrameInfo::new()
            .block_checksums(val.block_checksums)
            .block_mode(val.block_mode.into())
            .block_size(val.block_size.try_into()?)
            .content_checksum(val.content_checksum)
            .content_size(val.content_size))
    }
}

impl PyFrameInfo {
    fn legacy() -> Self {
        PyFrameInfo {
            block_size: PyBlockSize::Max8MB,
            legacy_frame: true,
            ..Default::default()
        }
    }
}

#[pymethods]
impl PyFrameInfo {
    #[new]
    #[pyo3(signature = (block_size, block_mode, block_checksums = None, dict_id = None, content_checksum = None, content_size = None, legacy_frame = None))]
    fn new(
        block_size: PyBlockSize,
        block_mode: PyBlockMode,
        block_checksums: Option<bool>,
        dict_id: Option<u32>,
        content_checksum: Option<bool>,
        content_size: Option<u64>,
        legacy_frame: Option<bool>,
    ) -> Self {
        Self {
            block_mode,
            block_size,
            content_size,
            dict_id,
            block_checksums: block_checksums.unwrap_or_default(),
            content_checksum: content_checksum.unwrap_or_default(),
            legacy_frame: legacy_frame.unwrap_or_default(),
        }
    }

    /// Build a default `FrameInfo` object.
    ///
    /// Returns:
    ///     (`FrameInfo`): Default object.
    #[staticmethod]
    fn default() -> Self {
        Self {
            ..Default::default()
        }
    }

    /// Read the size of the frame header info.
    ///
    /// Since the header size is dynamic, we can read the size of the header before
    /// we build our frame class.
    ///
    /// Expected output sizes:
    ///     4 - legacy frame.
    ///     7 - the input is shorter than MIN_FRAME_INFO_SIZE, or the header has no optional fields.
    ///     8 - the magic number is in the skippable range.
    ///     11 - only dict_id (7 + 4).
    ///     15 - only content size (7 + 8).
    ///     19 - both content size and dict_id (7 + 8 + 4).
    #[staticmethod]
    fn read_header_size(input: &[u8]) -> PyResult<usize> {
        let length = input.len();
        if length < 4 {
            return Err(HeaderError::new_err("Too small to read magic number."));
        }

        let array = [input[0], input[1], input[2], input[3]];

        let mut required = MIN_FRAME_INFO_SIZE;
        let magic_num = u32::from_le_bytes(array);
        if magic_num == LZ4F_LEGACY_MAGIC_NUMBER {
            return Ok(MAGIC_NUMBER_SIZE);
        }

        if length < required {
            return Ok(required);
        }

        if LZ4F_SKIPPABLE_MAGIC_RANGE.contains(&magic_num) {
            return Ok(8);
        }
        if magic_num != LZ4F_MAGIC_NUMBER {
            return Err(HeaderError::new_err("Unexpected magic number."));
        }

        if input[4] & FLG_CONTENT_SIZE != 0 {
            required += 8;
        }
        if input[4] & FLG_DICTIONARY_ID != 0 {
            required += 4
        }
        Ok(required)
    }

    /// Read bytes to construct the frame header info.
    #[staticmethod]
    fn read_header_info(mut input: &[u8]) -> PyResult<PyFrameInfo> {
        let original_input = input;
        let length = input.len();
        // The header must be big enough to index the buffer (4 bytes).
        if length < MAGIC_NUMBER_SIZE {
            return Err(HeaderError::new_err("Header is too small."));
        }

        let magic_num = {
            let mut buffer = [0u8; 4];
            input.read_exact(&mut buffer)?;
            u32::from_le_bytes(buffer)
        };

        // Check if this is the legacy magic number.
        if magic_num == LZ4F_LEGACY_MAGIC_NUMBER {
            return Ok(Self::legacy());
        }

        // If within the skippable range, the next four bytes hold the user data length.
        if LZ4F_SKIPPABLE_MAGIC_RANGE.contains(&magic_num) {
            let mut buffer = [0u8; 4];
            input.read_exact(&mut buffer)?;
            let user_data_len = u32::from_le_bytes(buffer);
            return Err(HeaderError::new_err(format!(
                "Within skippable frames range {user_data_len:?}."
            )));
        }

        // Compare the magic number.
        if magic_num != LZ4F_MAGIC_NUMBER {
            return Err(HeaderError::new_err(format!(
                "Wrong magic number, expected 0x{LZ4F_MAGIC_NUMBER:x}."
            )));
        }

        // Fixed-size section.
        let [flg_byte, bd_byte] = {
            let mut buffer = [0u8, 0];
            input.read_exact(&mut buffer)?;
            buffer
        };

        if flg_byte & FLG_VERSION_MASK != FLG_SUPPORTED_VERSION_BITS {
            // The version is always 01.
            return Err(HeaderError::new_err("unsupported version"));
        }

        if flg_byte & FLG_RESERVED_MASK != 0 || bd_byte & BD_RESERVED_MASK != 0 {
            return Err(HeaderError::new_err(
                "reserved bits in the flag bytes are not supported",
            ));
        }

        let block_mode = if flg_byte & FLG_INDEPENDENT_BLOCKS != 0 {
            PyBlockMode::Independent
        } else {
            PyBlockMode::Linked
        };
        let content_checksum = flg_byte & FLG_CONTENT_CHECKSUM != 0;
        let block_checksums = flg_byte & FLG_BLOCK_CHECKSUMS != 0;

        let block_size = match (bd_byte & BD_BLOCK_SIZE_MASK) >> BD_BLOCK_SIZE_MASK_RSHIFT {
            i @ 0..=3 => {
                return Err(HeaderError::new_err(format!(
                    "unsupported block size number {i:?}"
                )))
            }
            4 => PyBlockSize::Max64KB,
            5 => PyBlockSize::Max256KB,
            6 => PyBlockSize::Max1MB,
            7 => PyBlockSize::Max4MB,
            8 => PyBlockSize::Max8MB,
            _ => unreachable!(),
        };

        // Variable-length section.
        let mut content_size = None;
        if flg_byte & FLG_CONTENT_SIZE != 0 {
            let mut buffer = [0u8; 8];
            input.read_exact(&mut buffer)?;
            content_size = Some(u64::from_le_bytes(buffer));
        }

        let mut dict_id = None;
        if flg_byte & FLG_DICTIONARY_ID != 0 {
            let mut buffer = [0u8; 4];
            input.read_exact(&mut buffer)?;
            dict_id = Some(u32::from_le_bytes(buffer));
        }

        // 1-byte header checksum.
        let expected_checksum = {
            let mut buffer = [0u8; 1];
            input.read_exact(&mut buffer)?;
            buffer[0]
        };
        let mut hasher = XxHash32::with_seed(0);
        hasher.write(&original_input[MAGIC_NUMBER_SIZE..length - input.len() - 1]);
        let header_hash = (hasher.finish() >> 8) as u8;
        if header_hash != expected_checksum {
            return Err(HeaderError::new_err(format!(
                "Expected checksum {expected_checksum:?}, got {header_hash:?}"
            )));
        }

        Ok(PyFrameInfo {
            content_size,
            block_size,
            block_mode,
            dict_id,
            block_checksums,
            content_checksum,
            legacy_frame: false,
        })
    }

    #[getter]
    fn get_block_checksums(&self) -> PyResult<bool> {
        Ok(self.block_checksums)
    }

    #[getter]
    fn get_block_mode(&self) -> PyResult<PyBlockMode> {
        Ok(self.block_mode)
    }

    #[getter]
    fn get_block_size(&self) -> PyResult<PyBlockSize> {
        Ok(self.block_size)
    }

    #[getter]
    fn get_content_size(&self) -> PyResult<Option<u64>> {
        Ok(self.content_size)
    }

    #[getter]
    fn get_content_checksum(&self) -> PyResult<bool> {
        Ok(self.content_checksum)
    }

    #[setter(block_mode)]
    fn set_block_mode(&mut self, value: PyBlockMode) -> PyResult<()> {
        self.block_mode = value;
        Ok(())
    }

    #[setter(block_size)]
    fn set_block_size(&mut self, value: PyBlockSize) -> PyResult<()> {
        self.block_size = value;
        Ok(())
    }

    #[setter(block_checksums)]
    fn set_block_checksums(&mut self, value: bool) -> PyResult<()> {
        self.block_checksums = value;
        Ok(())
    }

    #[setter(content_size)]
    fn set_content_size(&mut self, value: u64) -> PyResult<()> {
        self.content_size = Some(value);
        Ok(())
    }

    #[setter(content_checksum)]
    fn set_content_checksum(&mut self, value: bool) -> PyResult<()> {
        self.content_checksum = value;
        Ok(())
    }

    #[getter]
    fn get_legacy_frame(&self) -> bool {
        self.legacy_frame
    }

    #[setter(legacy_frame)]
    fn set_legacy_frame(&mut self, value: bool) -> PyResult<()> {
        self.legacy_frame = value;
        Ok(())
    }

    fn __repr__(&self) -> String {
        format!(
            "FrameInfo(content_size={:?}, block_checksum={:?}, block_size={:?}, block_mode={:?}, content_checksum={:?}, legacy_frame={:?})",
            self.content_size, self.block_checksums, self.block_size, self.block_mode, self.content_checksum, self.legacy_frame
        )
    }

    fn __str__(&self) -> String {
        format!(
            "FrameInfo(content_size={:?}, block_checksum={:?}, block_size={:?}, block_mode={:?}, content_checksum={:?}, legacy_frame={:?})",
            self.content_size, self.block_checksums, self.block_size, self.block_mode, self.content_checksum, self.legacy_frame
        )
    }
}

/// Compresses a buffer of bytes using the LZ4 frame format.
///
/// Args:
///     input (`bytes`):
///         An arbitrary byte buffer to be compressed.
///
/// Returns:
///     (`bytes`):
///         The LZ4 frame-compressed representation of the input bytes.
#[pyfunction]
#[pyo3(signature = (input))]
fn compress<'py>(py: Python<'py>, input: &[u8]) -> PyResult<PyBound<'py, PyBytes>> {
    compress_with_info(py, input, None)
}

/// Compresses a buffer of bytes into a file using the LZ4 frame format.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         The filename we are saving into.
///     input (`bytes`):
///         The uncompressed representation of the input bytes.
///
/// Returns:
///     (`None`)
#[pyfunction]
#[pyo3(signature = (filename, input))]
fn compress_into_file(filename: PathBuf, input: &[u8]) -> PyResult<()> {
    compress_into_file_with_info(filename, input, None)
}

/// Compresses a buffer of bytes into a file using the LZ4 frame format,
/// with more control over block linkage.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         The filename we are saving into.
///     input (`bytes`):
///         The bytes to compress.
///     info (`FrameInfo`, *optional*, defaults to `None`):
///         The frame parameters (block size, block mode, checksums, etc.)
///         used for compressing with the LZ4 frame format. Uses defaults
///         if `None`.
///
/// Returns:
///     (`None`)
#[pyfunction]
#[pyo3(signature = (filename, input, info = None))]
fn compress_into_file_with_info(
    filename: PathBuf,
    input: &[u8],
    info: Option<PyFrameInfo>,
) -> PyResult<()> {
    let mut encoder = FrameWriter::new(info.unwrap_or_default(), || {
        File::create(&filename).map(BufWriter::new)
    })?;
    encoder.write_all(input)?;
    encoder.finish()?.flush()?;
    Ok(())
}

/// Compresses a buffer of bytes into a byte buffer using the LZ4 frame format,
/// with more control over the frame.
///
/// Args:
///     input (`bytes`):
///         The bytes to compress.
///     info (`FrameInfo`, *optional*, defaults to `None`):
///         The frame parameters (block size, block mode, checksums, etc.)
///         used for compressing with the LZ4 frame format. Uses defaults
///         if `None`.
///
/// Returns:
///     (`bytes`):
///         The LZ4 frame-compressed representation of the input bytes.
#[pyfunction]
#[pyo3(signature = (input, info = None))]
fn compress_with_info<'py>(
    py: Python<'py>,
    input: &[u8],
    info: Option<PyFrameInfo>,
) -> PyResult<PyBound<'py, PyBytes>> {
    let mut encoder = FrameWriter::new(info.unwrap_or_default(), || {
        Ok(Vec::with_capacity(input.len()))
    })?;
    encoder.write_all(input).map_err(|e| {
        CompressionError::new_err(format!("Failed to LZ4 compression into buffer: {}.", e))
    })?;

    let output = encoder.finish().map_err(|e| {
        CompressionError::new_err(format!("Failed to finish LZ4 compression: {}.", e))
    })?;

    Ok(PyBytes::new(py, &output))
}

/// Decompresses a buffer of bytes using the LZ4 frame format.
///
/// Args:
///     input (`bytes`):
///         A bytes object containing LZ4-compressed data (in frame format).
///         Typically obtained from a prior call to `compress` or read from
///         a compressed file created by `compress_into_file`.
///
/// Returns:
///     (`bytes`):
///         The decompressed (original) representation of the input bytes.
#[pyfunction]
#[pyo3(signature = (input))]
fn decompress<'py>(py: Python<'py>, input: &[u8]) -> PyResult<PyBound<'py, PyBytes>> {
    let buffer = decode_all(Cursor::new(input)).map_err(|e| {
        DecompressionError::new_err(format!("Decompression failed while reading: {} ", e))
    })?;
    Ok(PyBytes::new(py, &buffer))
}

/// Decompresses an LZ4 frame file and returns its contents as bytes.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         The filename we are loading from.
///
/// Returns:
///     (`bytes`):
///         The decompressed (original) contents of the file.
///
/// Example:
///
/// ```python
/// from safelz4 import decompress_file
///
/// output = decompress_file("datafile.lz4")
/// ```
#[pyfunction]
#[pyo3(signature = (filename))]
fn decompress_file(py: Python<'_>, filename: PathBuf) -> PyResult<PyBound<'_, PyBytes>> {
    let file = std::fs::File::open(&filename)
        .map_err(|_| PyFileExistsError::new_err(format!("{filename:?} already exist.")))?;
    let buffer = decode_all(BufReader::new(file)).map_err(|e| {
        DecompressionError::new_err(format!(
            "Decompression failed while reading {:?}: {}",
            filename, e
        ))
    })?;
    Ok(PyBytes::new(py, &buffer))
}

/// I/O file mode.
#[allow(non_camel_case_types)]
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
pub enum LZ4FileMode {
    READ_BYTES(String),
    WRITE_BYTES(String),
}

impl TryFrom<&str> for LZ4FileMode {
    type Error = PyErr;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            mode @ "rb" => Ok(LZ4FileMode::READ_BYTES(mode.into())),
            mode @ "rb|lz4" => Ok(LZ4FileMode::READ_BYTES(mode.into())),
            mode @ "wb" => Ok(LZ4FileMode::WRITE_BYTES(mode.into())),
            mode @ "wb|lz4" => Ok(LZ4FileMode::WRITE_BYTES(mode.into())),
            m => Err(PyValueError::new_err(format!(
                "{:?} is not a valid file mode",
                m
            ))),
        }
    }
}

impl From<LZ4FileMode> for String {
    fn from(value: LZ4FileMode) -> Self {
        match value {
            LZ4FileMode::READ_BYTES(mode) => mode,
            LZ4FileMode::WRITE_BYTES(mode) => mode,
        }
    }
}

/// Read and parse an LZ4 frame file in memory using memory mapping.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         Path to the LZ4 frame file.
///     mode (`Literal["rb", "rb|lz4"]`, **optional**, default: None):
///         File mode used for reading. Must be either "rb" or "rb|lz4".
///
/// Raises:
///     (`IOError`): If the file cannot be opened or memory-mapped.
///     (`ReadError`): If reading invalid memory in the mmap.
///     (`HeaderError`): If reading the file header fails.
///     (`DecompressionError`): If decompression fails.
#[pyclass]
#[pyo3(name = "FrameDecoderReader")]
struct PyFrameDecoderReader {
    /// The name of the file.
    name: PathBuf,
    /// The mode in which the file is read (compressed or uncompressed bytes).
    mode: LZ4FileMode,
    /// The parsed frame header.
    frame_info: PyFrameInfo,
    offset: usize,
    current_block: usize,
    inner: Option<FrameReader<Cursor<Mmap>>>,
}

#[pymethods]
impl PyFrameDecoderReader {
    #[new]
    #[pyo3(signature = (filename, mode = None))]
    pub fn new(filename: PathBuf, mode: Option<&str>) -> PyResult<Self> {
        let mode = mode.unwrap_or("rb").try_into()?;
        let file = File::open(&filename)?;
        let data = unsafe { MmapOptions::new().map_copy_read_only(&file)? };
        let offset = PyFrameInfo::read_header_size(&data)?;
        let header = data
            .get(..offset)
            .ok_or_else(|| HeaderError::new_err("truncated frame header"))?;
        let frame_info = PyFrameInfo::read_header_info(header)?;
        if frame_info.dict_id.is_some() {
            return Err(LZ4Exception::new_err(
                "dict_id is currently not supported at this time.",
            ));
        }
        Ok(Self {
            name: filename,
            mode,
            frame_info,
            offset,
            current_block: 0,
            inner: Some(FrameReader::new(Cursor::new(data))?),
        })
    }

    /// Returns the name of the file.
    #[getter]
    pub fn name(&self) -> PyResult<PathBuf> {
        Ok(self.name.clone())
    }

    /// Returns the mode of the reader.
    #[getter]
    pub fn mode(&self) -> PyResult<String> {
        Ok(self.mode.clone().into())
    }

    /// Checks if the file is closed.
    #[getter]
    fn closed(&self) -> PyResult<bool> {
        match self.inner {
            None => Ok(true),
            _ => Ok(false),
        }
    }

    /// Returns the offset after the LZ4 frame header.
    ///
    /// Returns:
    ///     (`int`): Offset in bytes to the start of the first data block.
    #[getter]
    pub fn offset(&self) -> PyResult<usize> {
        Ok(self.offset)
    }

    /// Returns the number of blocks that have been read.
    ///
    /// Returns:
    ///     (`int`): Current block number.
    #[getter]
    pub fn current_block(&self) -> PyResult<usize> {
        Ok(self.current_block)
    }

    /// Returns the content size specified in the LZ4 frame header.
    ///
    /// Returns:
    ///     (`Optional[int]`): Content size if present, or None.
    #[getter]
    pub fn content_size(&self) -> PyResult<Option<u64>> {
        self.frame_info.get_content_size()
    }

    /// Returns the block size used in the LZ4 frame.
    ///
    /// Returns:
    ///     (`BlockSize`): Enum representing the block size.
    #[getter]
    pub fn block_size(&self) -> PyResult<PyBlockSize> {
        self.frame_info.get_block_size()
    }

    /// Checks if block checksums are enabled for this frame.
    ///
    /// Returns:
    ///     (`bool`): True if block checksums are enabled, False otherwise.
    #[getter]
    pub fn block_checksum(&self) -> PyResult<bool> {
        self.frame_info.get_block_checksums()
    }

    /// Returns a copy of the parsed frame header.
    ///
    /// Returns:
    ///     (`FrameInfo`): Frame header metadata object.
    #[getter]
    pub fn frame_info(&self) -> PyResult<PyFrameInfo> {
        Ok(self.frame_info)
    }

    /// Reads and returns a decompressed block of the specified size.
    /// This method attempts to read a block of compressed data
    /// and decompress it into the desired size. It is typically used
    /// when working with framed compression formats such as LZ4.
    ///
    /// Args:
    ///     size (`int`, **optional**, default: -1):
    ///         The number of bytes to return after decompression.
    ///         If -1, read all remaining data.
    ///
    /// Returns:
    ///     (`Optional[bytes]`): A decompressed byte string of the requested size,
    ///         or None if `size` is positive and no data remain.
    ///
    /// Raises:
    ///     (`ValueError`):
    ///         Raised if the file is closed, or if `size` is less than -1.
    ///     (`ReadError`):
    ///         Raised if the input stream cannot be read or is incomplete.
    ///     (`DecompressionError`):
    ///         Raised if the source buffer cannot be decompressed
    ///         into the destination buffer, typically due to corrupt or
    ///         malformed input.
    ///     (`LZ4Exception`):
    ///         Raised if a block checksum does not match the expected value,
    ///         indicating potential data corruption.
    #[pyo3(signature = (size = -1))]
    pub fn read<'py>(
        &mut self,
        py: Python<'py>,
        size: Option<isize>,
    ) -> PyResult<Option<PyBound<'py, PyBytes>>> {
        let reader = self
            .inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("I/O operation on closed file"))?;
        let size = size.unwrap_or(-1);
        if size < -1 {
            return Err(PyValueError::new_err(
                "read length must be non-negative or -1",
            ));
        }
        let mut buf = Vec::new();
        if size != 0 {
            let limit = if size == -1 {
                usize::MAX
            } else {
                size as usize
            };
            loop {
                let n = reader
                    .copy_chunk(&mut buf, limit)
                    .map_err(|e| DecompressionError::new_err(e.to_string()))?;
                if size != -1 || n == 0 {
                    break;
                }
            }
            self.offset = reader.position()? as usize;
            self.current_block = reader.blocks_read;
            if size > 0 && buf.is_empty() {
                return Ok(None);
            }
        }
        Ok(Some(PyBytes::new(py, &buf)))
    }

    /// Release the memory map.
    fn close(&mut self) {
        self.inner = None
    }

    /// Context manager entry; returns self.
    ///
    /// Returns:
    ///     (`FrameDecoderReader`): The reader instance itself.
    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    /// Context manager exit.
    pub fn __exit__(&mut self, _exc_type: Py<PyAny>, _exc_value: Py<PyAny>, _traceback: Py<PyAny>) {
        // INFO: By setting the inner storage to `None`, we drop all the memory
        //       the mmap has allocated.
        self.close();
    }

    fn __repr__(&self) -> String {
        format!("<_frame.FrameDecoderReader name={:?}>", self.name,)
    }

    fn __str__(&self) -> String {
        format!("<_frame.FrameDecoderReader name={:?}>", self.name,)
    }
}

/// Write LZ4 frame-compressed data to a file.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         Output file path.
///     mode (`Literal["wb", "wb|lz4"]`, **optional**):
///         File mode used for writing. Defaults to "wb" if None.
///     block_size (`BlockSize`):
///         Size of individual data blocks within the frame.
///     block_mode (`BlockMode`):
///         Block mode (independent or linked).
///     block_checksums (`bool`, *optional*):
///         Whether to enable block checksums.
///     dict_id (`int`, *optional*):
///         Dictionary ID to store in the frame header.
///     content_checksum (`bool`, *optional*):
///         Whether to enable the content checksum.
///     content_size (`int`, *optional*):
///         Content size to store in the frame header.
///     legacy_frame (`bool`, *optional*):
///         Whether to use the legacy frame format.
#[pyclass]
#[pyo3(name = "FrameEncoderWriter")]
struct PyFrameEncoderWriter {
    /// The name of the file.
    name: PathBuf,
    /// The cached file mode.
    mode: LZ4FileMode,
    /// The writer offset counter (total bytes written).
    offset: usize,
    /// The underlying frame encoder over a buffered file writer.
    inner: Option<FrameWriter<BufWriter<File>>>,
}

impl PyFrameEncoderWriter {
    pub(crate) fn inner(&mut self) -> PyResult<&mut FrameWriter<BufWriter<File>>> {
        let inner = self
            .inner
            .as_mut()
            .ok_or_else(|| LZ4Exception::new_err("File is closed".to_string()))?;
        Ok(inner)
    }
}

#[pymethods]
impl PyFrameEncoderWriter {
    #[new]
    #[pyo3(signature = (filename, mode, block_size, block_mode, block_checksums = None, dict_id = None, content_checksum = None, content_size = None, legacy_frame = None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        filename: PathBuf,
        mode: Option<&str>,
        block_size: PyBlockSize,
        block_mode: PyBlockMode,
        block_checksums: Option<bool>,
        dict_id: Option<u32>,
        content_checksum: Option<bool>,
        content_size: Option<u64>,
        legacy_frame: Option<bool>,
    ) -> PyResult<Self> {
        let frame_info = PyFrameInfo::new(
            block_size,
            block_mode,
            block_checksums,
            dict_id,
            content_checksum,
            content_size,
            legacy_frame,
        );

        let mode = match mode {
            Some(value) => value.try_into()?,
            None => LZ4FileMode::WRITE_BYTES(String::from("wb")),
        };

        let inner = Some(FrameWriter::new(frame_info, || {
            File::create(&filename).map(BufWriter::new)
        })?);
        Ok(Self {
            name: filename,
            mode,
            offset: 0,
            inner,
        })
    }

    /// Returns the name of the file.
    #[getter]
    pub fn name(&self) -> PyResult<PathBuf> {
        Ok(self.name.clone())
    }

    /// Returns the mode of the writer.
    #[getter]
    pub fn mode(&self) -> PyResult<String> {
        Ok(self.mode.clone().into())
    }

    /// Returns the current total number of bytes written to the writer.
    #[getter]
    fn offset(&self) -> PyResult<usize> {
        Ok(self.offset)
    }

    /// Returns the current frame info.
    #[getter]
    fn frame_info(&mut self) -> PyResult<PyFrameInfo> {
        Ok(self.inner()?.info())
    }

    /// Write bytes into the writer.
    pub fn write(&mut self, input: &[u8]) -> PyResult<usize> {
        self.inner()?
            .write_all(input)
            .map_err(|e| CompressionError::new_err(format!("{}", e)))?;
        self.offset += input.len();
        Ok(input.len())
    }

    /// Flushes this output stream, ensuring that all intermediately buffered contents reach their destination.
    pub fn flush(&mut self) -> PyResult<()> {
        self.inner()?
            .flush()
            .map_err(|e| PyIOError::new_err(format!("{}", e)))
    }

    /// Checks if the file is closed.
    #[getter]
    fn closed(&self) -> PyResult<bool> {
        match self.inner {
            None => Ok(true),
            _ => Ok(false),
        }
    }

    /// Closes the writer and flushes any remaining data.
    pub fn close(&mut self) -> PyResult<()> {
        if let Some(encoder) = self.inner.take() {
            encoder.finish()?.flush()?;
        }
        Ok(())
    }

    /// Context manager entry; returns self.
    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    /// Context manager exit; flushes and closes the writer.
    pub fn __exit__(
        &mut self,
        _exc_type: Py<PyAny>,
        _exc_value: Py<PyAny>,
        _traceback: Py<PyAny>,
    ) -> PyResult<()> {
        self.close()
    }

    fn __repr__(&self) -> String {
        format!("<_frame.FrameEncoderWriter name={:?}>", self.name,)
    }

    fn __str__(&self) -> String {
        format!("<_frame.FrameEncoderWriter name={:?}>", self.name,)
    }
}

/// Check if a file is a valid LZ4 frame file by reading its header.
///
/// Args:
///     filename (`str` or `os.PathLike`):
///         The path of the file to check.
///
/// Returns:
///     (`bool`): True if the file appears to be a valid LZ4 file.
#[pyfunction]
pub fn is_framefile(filename: PathBuf) -> PyResult<bool> {
    match File::open(&filename) {
        Ok(file) => match unsafe { MmapOptions::new().map_copy_read_only(&file) } {
            Ok(mmap) => match PyFrameInfo::read_header_info(&mmap) {
                Ok(_) => Ok(true),
                Err(_) => Ok(false),
            },
            Err(_) => Ok(false),
        },
        Err(_) => Ok(false),
    }
}

/// Registers the frame module, which handles LZ4 frame compression and decompression.
///
/// ```ignore
/// from ._safelz4_rs import _frame
///
/// plaintext = b"eeeeeeee Hello world this is an example of plaintext being compressed eeeeeeeeeeeeeee"
/// output = _frame.compress(plaintext)
/// output = _frame.decompress(output)
/// ```
pub(crate) fn register_frame_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let frame_m = PyModule::new(m.py(), "_frame")?;

    // Functions.
    frame_m.add_function(wrap_pyfunction!(compress, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(compress_into_file, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(compress_into_file_with_info, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(compress_with_info, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(decompress_file, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(decompress, &frame_m)?)?;
    frame_m.add_function(wrap_pyfunction!(is_framefile, &frame_m)?)?;

    // Class objects.
    frame_m.add_class::<PyFrameInfo>()?;
    frame_m.add_class::<PyBlockMode>()?;
    frame_m.add_class::<PyBlockSize>()?;

    // I/O reader and writer classes.
    frame_m.add_class::<PyFrameDecoderReader>()?;
    frame_m.add_class::<PyFrameEncoderWriter>()?;

    // Constants for reading frame blocks.
    frame_m.add("FLG_RESERVED_MASK", FLG_RESERVED_MASK)?;
    frame_m.add("FLG_VERSION_MASK", FLG_VERSION_MASK)?;
    frame_m.add("FLG_SUPPORTED_VERSION_BITS", FLG_SUPPORTED_VERSION_BITS)?;

    frame_m.add("FLG_INDEPENDENT_BLOCKS", FLG_INDEPENDENT_BLOCKS)?;
    frame_m.add("FLG_BLOCK_CHECKSUMS", FLG_BLOCK_CHECKSUMS)?;
    frame_m.add("FLG_CONTENT_SIZE", FLG_CONTENT_SIZE)?;
    frame_m.add("FLG_CONTENT_CHECKSUM", FLG_CONTENT_CHECKSUM)?;
    frame_m.add("FLG_DICTIONARY_ID", FLG_DICTIONARY_ID)?;

    frame_m.add("BD_RESERVED_MASK", BD_RESERVED_MASK)?;
    frame_m.add("BD_BLOCK_SIZE_MASK", BD_BLOCK_SIZE_MASK)?;
    frame_m.add("BD_BLOCK_SIZE_MASK_RSHIFT", BD_BLOCK_SIZE_MASK_RSHIFT)?;

    frame_m.add("BLOCK_UNCOMPRESSED_SIZE_BIT", BLOCK_UNCOMPRESSED_SIZE_BIT)?;

    frame_m.add("LZ4F_MAGIC_NUMBER", LZ4F_MAGIC_NUMBER)?;
    frame_m.add("LZ4F_LEGACY_MAGIC_NUMBER", LZ4F_LEGACY_MAGIC_NUMBER)?;

    frame_m.add("MAGIC_NUMBER_SIZE", MAGIC_NUMBER_SIZE)?;
    frame_m.add("MIN_FRAME_INFO_SIZE", MIN_FRAME_INFO_SIZE)?;
    frame_m.add("MAX_FRAME_INFO_SIZE", MAX_FRAME_INFO_SIZE)?;
    frame_m.add("BLOCK_INFO_SIZE", BLOCK_INFO_SIZE)?;

    m.add_submodule(&frame_m)?;
    Ok(())
}
