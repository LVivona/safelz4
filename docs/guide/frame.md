# Frame format

<p align="center">
  <picture>
    <img alt="safelz4 frame" src="https://raw.githubusercontent.com/LVivona/safelz4/refs/heads/main/.github/assets/frame.png" style="max-width: 95%;">
  </picture>
</p>

A frame is a container: a header, a sequence of compressed blocks, and
optional checksums. The header records how the data was compressed, so a frame
is self-describing and can be streamed. It is the right choice for files and
anything larger than a few kilobytes.

## One-shot

```python
import safelz4

compressed = safelz4.compress(b"some bytes")
original = safelz4.decompress(compressed)
```

## Files

```python
import safelz4

with open("datafile.txt", "rb") as f:
    safelz4.compress_into_file("datafile.lz4", f.read())

data = safelz4.decompress_file("datafile.lz4")
```

These read or hold the whole payload in memory. For large files, stream.

## Streaming with `open`

{func}`safelz4.frame.open` returns a file-like object. Use `"wb"` to write a frame
and `"rb"` to read one.

```python
import safelz4

# Write in chunks
with safelz4.open("datafile.lz4", "wb") as out:
    with open("datafile.txt", "rb") as src:
        while chunk := src.read(1024 * 1024):
            out.write(chunk)

# Read in chunks
with safelz4.open("datafile.lz4", "rb") as f:
    while chunk := f.read(8192):
        process(chunk)
```

The reader also supports `readline()` and `readlines()`, and exposes header
information:

```python
with safelz4.open("datafile.lz4", "rb") as f:
    print(f.block_size, f.content_size, f.block_checksum)
    print(f.frame_info)
```

```{note}
Readers are not seekable. Reading is forward-only.
```

## Tuning the frame

Pass keyword arguments to {func}`safelz4.frame.open` (write modes), or build a
{class}`~safelz4.frame.FrameInfo` and use
{func}`~safelz4.frame.compress_with_info` /
{func}`~safelz4.frame.compress_into_file_with_info`.

```python
import safelz4
from safelz4 import BlockSize, BlockMode, FrameInfo

info = FrameInfo(
    block_size=BlockSize.Max1MB,
    block_mode=BlockMode.Linked,
    content_checksum=True,
    block_checksums=True,
)
compressed = safelz4.frame.compress_with_info(b"data" * 10_000, info)
```

| Option | Meaning |
|---|---|
| `block_size` | {class}`~safelz4.frame.BlockSize`: `Auto`, `Max64KB`, `Max256KB`, `Max1MB`, `Max4MB`, `Max8MB`. `Auto` picks a size from the first write. |
| `block_mode` | {class}`~safelz4.frame.BlockMode`: `Independent` (blocks decode separately) or `Linked` (later blocks may reference earlier ones, usually compressing better). |
| `block_checksums` | Add a checksum to every block to detect corruption early. |
| `content_checksum` | Add a checksum over the entire content. |
| `content_size` | Record the uncompressed size in the header. |
| `dict_id` | Store a dictionary ID in the header. |
| `legacy_frame` | Write a legacy LZ4 frame (see below). |

You can get a default {class}`~safelz4.frame.FrameInfo` with
`FrameInfo.default()`.

## Legacy frames

Use `legacy_frame=True` or `BlockSize.Max8MB` to write a legacy LZ4 frame with
independent 8 MiB blocks. The legacy format has no checksum, content size, or
dictionary ID fields, and a partial final block is written when the writer
closes. The `slz4` CLI exposes this as `--legacy-frame`.

## Checking whether data is a frame

{func}`~safelz4.frame.is_framefile` accepts a path, a `bytes` buffer, or an
open binary file.

```python
import safelz4

if safelz4.is_framefile("datafile.lz4"):
    data = safelz4.decompress_file("datafile.lz4")
```

```{warning}
When passed a `bytes` buffer, ``is_framefile`` currently returns the parsed
{class}`~safelz4.frame.FrameInfo` for a valid header rather than the literal
``True``. The result is still truthy, so ``if is_framefile(buf):`` works, but
avoid ``is True`` comparisons.
```

## Errors

| Exception | Typical cause |
|---|---|
| {class}`~safelz4.error.HeaderError` | Frame header invalid or unreadable |
| {class}`~safelz4.error.ReadError` | Stream cannot be read or is incomplete |
| {class}`~safelz4.error.DecompressionError` | Corrupt or malformed data, wrong magic number |
| {class}`~safelz4.error.CompressionError` | Data could not be encoded |
| {class}`~safelz4.error.LZ4Exception` | Base class; also raised for checksum mismatches |
