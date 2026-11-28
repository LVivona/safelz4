//! Decode the first LZ4 frame, as the Python API has always done.
use std::io::{self, BufRead, Read, Seek};

use lz4rip::{block, frame::FrameDecoder};

use super::{
    LEGACY_BLOCK_SIZE, LZ4F_LEGACY_MAGIC_NUMBER, LZ4F_MAGIC_NUMBER, LZ4F_SKIPPABLE_MAGIC_RANGE,
};

enum Decoder<R: BufRead> {
    Modern(FrameDecoder<R>),
    Legacy {
        input: R,
        encoded: Vec<u8>,
        decoded: Vec<u8>,
    },
}

pub(super) struct FrameReader<R: BufRead> {
    decoder: Decoder<R>,
    remaining: usize,
    content_left: Option<u64>,
    pub(super) blocks_read: usize,
    finished: bool,
}

impl<R: BufRead> FrameReader<R> {
    pub(super) fn new(mut input: R) -> io::Result<Self> {
        let header = input.fill_buf()?;
        // The stock writer sometimes omits the end mark. Its declared content
        // size, when present, still has to match at a block boundary.
        let content_left = if header.starts_with(&LZ4F_MAGIC_NUMBER.to_le_bytes())
            && header
                .get(4)
                .is_some_and(|flg| flg & super::FLG_CONTENT_SIZE != 0)
        {
            header
                .get(6..14)
                .and_then(|n| n.try_into().ok())
                .map(u64::from_le_bytes)
        } else {
            None
        };
        let decoder = if header.starts_with(&LZ4F_LEGACY_MAGIC_NUMBER.to_le_bytes()) {
            input.consume(4);
            Decoder::Legacy {
                input,
                encoded: Vec::new(),
                decoded: Vec::new(),
            }
        } else {
            Decoder::Modern(FrameDecoder::new(input).stop_at_frame_end())
        };
        Ok(Self {
            decoder,
            remaining: 0,
            content_left,
            blocks_read: 0,
            finished: false,
        })
    }

    fn input(&mut self) -> &mut R {
        match &mut self.decoder {
            Decoder::Modern(decoder) => decoder.get_mut(),
            Decoder::Legacy { input, .. } => input,
        }
    }

    pub(super) fn position(&mut self) -> io::Result<u64>
    where
        R: Seek,
    {
        self.input().stream_position()
    }

    /// Copy at most one block, retaining any unread bytes for the next Python read.
    pub(super) fn copy_chunk(&mut self, output: &mut Vec<u8>, limit: usize) -> io::Result<usize> {
        if self.finished || limit == 0 {
            return Ok(0);
        }
        let new_block = self.remaining == 0;
        // Legacy frames and files produced by safelz4 0.2.1's streaming writer
        // may end immediately after their last complete block.
        if new_block && self.input().fill_buf()?.is_empty() {
            if self.content_left.is_some_and(|left| left != 0) {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "frame ended before its declared content size",
                ));
            }
            self.finished = true;
            return Ok(0);
        }
        let available = match &mut self.decoder {
            Decoder::Modern(decoder) => decoder.fill_buf()?,
            Decoder::Legacy {
                input,
                encoded,
                decoded,
            } => {
                if new_block {
                    let mut word = [0; 4];
                    input.read_exact(&mut word)?;
                    let size = u32::from_le_bytes(word);
                    if size == 0
                        || size == LZ4F_MAGIC_NUMBER
                        || size == LZ4F_LEGACY_MAGIC_NUMBER
                        || LZ4F_SKIPPABLE_MAGIC_RANGE.contains(&size)
                    {
                        self.finished = true;
                        return Ok(0);
                    }
                    let len = size as usize;
                    if len > block::get_maximum_output_size(LEGACY_BLOCK_SIZE) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid legacy LZ4 block size",
                        ));
                    }
                    encoded.resize(len, 0);
                    input.read_exact(encoded)?;
                    decoded.clear();
                    block::decompress_append(encoded, decoded, LEGACY_BLOCK_SIZE)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    decoded.as_slice()
                } else {
                    &decoded[decoded.len() - self.remaining..]
                }
            }
        };
        let n = available.len().min(limit);
        if let Some(left) = &mut self.content_left {
            *left = left.checked_sub(n as u64).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "frame exceeds its declared content size",
                )
            })?;
        }
        self.remaining = available.len() - n;
        output.extend_from_slice(&available[..n]);
        if let Decoder::Modern(decoder) = &mut self.decoder {
            decoder.consume(n);
        }
        self.finished = n == 0;
        if new_block && n > 0 {
            self.blocks_read += 1;
        }
        Ok(n)
    }
}

pub(super) fn decode_all<R: BufRead + Seek>(mut input: R) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    if !input
        .fill_buf()?
        .starts_with(&LZ4F_LEGACY_MAGIC_NUMBER.to_le_bytes())
    {
        match FrameDecoder::new(&mut input)
            .stop_at_frame_end()
            .read_to_end(&mut output)
        {
            Ok(_) => return Ok(output),
            // Retry at block boundaries for the footerless files described above.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                input.rewind()?;
                output.clear();
            }
            Err(e) => return Err(e),
        }
    }
    let mut reader = FrameReader::new(input)?;
    while reader.copy_chunk(&mut output, usize::MAX)? != 0 {}
    Ok(output)
}
