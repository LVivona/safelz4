//! Modern frames use the library writer. Legacy frames store independently
//! compressed 8 MiB blocks and terminate at EOF.
use std::io::{self, Write};

use super::{PyBlockSize, PyFrameInfo, LEGACY_BLOCK_SIZE, LZ4F_LEGACY_MAGIC_NUMBER};
use lz4rip::{block, block::Profile, frame::FrameEncoder};

pub(super) enum FrameWriter<W: Write> {
    Modern(Box<FrameEncoder<W>>),
    Legacy { output: W, pending: Vec<u8> },
}

impl<W: Write> FrameWriter<W> {
    pub(super) fn new(info: PyFrameInfo, open: impl FnOnce() -> io::Result<W>) -> io::Result<Self> {
        let legacy = info.legacy_frame || info.block_size == PyBlockSize::Max8MB;
        if legacy
            && (info.block_checksums
                || info.content_checksum
                || info.content_size.is_some()
                || info.dict_id.is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "legacy LZ4 frames have no checksum, content size or dictionary ID fields",
            ));
        }
        let mut output = open()?;
        if legacy {
            output.write_all(&LZ4F_LEGACY_MAGIC_NUMBER.to_le_bytes())?;
            Ok(Self::Legacy {
                output,
                pending: Vec::new(),
            })
        } else {
            Ok(Self::Modern(Box::new(
                FrameEncoder::with_frame_info(info.try_into()?, output).profile(Profile::Standard),
            )))
        }
    }

    pub(super) fn info(&self) -> PyFrameInfo {
        match self {
            Self::Modern(writer) => (*writer.frame_info()).into(),
            Self::Legacy { .. } => PyFrameInfo::legacy(),
        }
    }

    pub(super) fn finish(self) -> io::Result<W> {
        match self {
            Self::Modern(writer) => Ok(writer.finish()?),
            Self::Legacy {
                mut output,
                pending,
            } => {
                if !pending.is_empty() {
                    write_block(&mut output, &pending)?;
                }
                Ok(output)
            }
        }
    }
}

fn write_block(output: &mut impl Write, raw: &[u8]) -> io::Result<()> {
    let encoded = block::compress(raw);
    // raw is at most one legacy block, so its compressed size fits in u32.
    output.write_all(&(encoded.len() as u32).to_le_bytes())?;
    output.write_all(&encoded)
}

impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        match self {
            Self::Modern(writer) => writer.write(input),
            Self::Legacy { output, pending } => {
                if pending.is_empty() && input.len() >= LEGACY_BLOCK_SIZE {
                    write_block(output, &input[..LEGACY_BLOCK_SIZE])?;
                    return Ok(LEGACY_BLOCK_SIZE);
                }
                let n = input.len().min(LEGACY_BLOCK_SIZE - pending.len());
                pending.extend_from_slice(&input[..n]);
                if pending.len() == LEGACY_BLOCK_SIZE {
                    write_block(output, pending)?;
                    pending.clear();
                }
                Ok(n)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Modern(writer) => writer.flush(),
            // A short block is only legal at the end of a legacy frame.
            Self::Legacy { output, .. } => output.flush(),
        }
    }
}
