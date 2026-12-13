# Block format

<p align="center">
  <picture>
    <img alt="safelz4 block" src="https://raw.githubusercontent.com/LVivona/safelz4/refs/heads/main/.github/assets/block.png" style="max-width: 95%;">
  </picture>
</p>

The block format compresses a single buffer. There is no header and no
framing: the compressed bytes alone do not record how large the original data
was, so you must either store that size yourself, let `safelz4` prepend it, or
pass a size when decompressing.

Because a block is compressed and decompressed entirely in memory, it suits
small chunks of data. For larger inputs use the {doc}`frame format <frame>`.

## Basic round trip

```python
from safelz4.block import compress, decompress

data = b"hello world " * 50
packed = compress(data)

# decompress() needs a size for the output: pass the original length
assert decompress(packed, len(data)) == data
```

## Letting safelz4 store the size

{func}`~safelz4.block.compress_prepend_size` writes the original size in front
of the compressed data as a little-endian `u32`, and
{func}`~safelz4.block.decompress_size_prepended` reads it back. This is the
most convenient pairing when you control both ends.

```python
from safelz4.block import compress_prepend_size, decompress_size_prepended

packed = compress_prepend_size(data)
assert decompress_size_prepended(packed) == data
```

## Compressing a file in chunks

Each chunk becomes an independent block. Chunk size bounds memory use.

```python
import os
from typing import Generator, Union
from safelz4.block import compress_prepend_size, decompress_size_prepended


def chunk_blocks(
    filename: Union[os.PathLike, str], chunk_size: int = 1024 * 1024
) -> Generator[bytes, None, None]:
    """Yield one compressed block per ``chunk_size`` bytes of the file."""
    with open(filename, "rb") as f:
        while content := f.read(chunk_size):
            yield compress_prepend_size(content)


for block in chunk_blocks("dickens.txt"):
    text = decompress_size_prepended(block)
```

```{tip}
If you need to *stream* a large file rather than chunk it manually, use the
{doc}`frame format <frame>` instead; it records block boundaries for you.
```

## Pre-allocated buffers

To avoid allocating a new `bytes` object per call, compress or decompress into
a `bytearray` you manage. {func}`~safelz4.block.get_maximum_output_size` tells
you how big the output buffer must be for a given input length.

```python
from safelz4.block import compress_into, decompress_into, get_maximum_output_size

data = b"hello world " * 50

out = bytearray(get_maximum_output_size(len(data)))
n = compress_into(data, out)          # n = compressed size

restored = bytearray(len(data))
m = decompress_into(bytes(out[:n]), restored)   # m = bytes written
assert bytes(restored[:m]) == data
```

## Dictionaries

For a batch of *similar* small records (JSON events, log lines, …), compress
each one independently against a shared dictionary. Every record can then be
decoded on its own, as long as you have the same dictionary.

```python
from safelz4.block import DictCompressor, decompress_with_dict

dictionary = b'{"event":"connection","status":"accepted","peer":'
encoder = DictCompressor(dictionary)

record = b'{"event":"connection","status":"accepted","peer":42}'
compressed = encoder.compress(record)

assert decompress_with_dict(compressed, len(record), dictionary) == record
```

{class}`~safelz4.block.DictCompressor` is the right choice when compressing
many records, since the dictionary is prepared once. For one-off use there are
also {func}`~safelz4.block.compress_with_dict` and
{func}`~safelz4.block.compress_prepend_size_with_dict` (decoded with
{func}`~safelz4.block.decompress_prepend_size_with_dict`).

## Errors

Invalid block data raises {class}`~safelz4.error.LZ4BlockError`, a subclass of
{class}`~safelz4.error.LZ4Exception`.
