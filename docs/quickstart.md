# Quickstart

## Pick a format

| | Block ({mod}`safelz4.block`) | Frame ({mod}`safelz4.frame`) |
|---|---|---|
| Best for | Small payloads (messages, records) | Files, large data, streams |
| Memory | Whole buffer in memory | Streaming supported |
| Metadata | None (optionally the original size) | Header with block size, checksums, … |
| Spec | [LZ4 block format][block-spec] | [LZ4 frame format][frame-spec] |

[block-spec]: https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md
[frame-spec]: https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md

If you are not sure, use the frame format.

## Frame: compress and decompress bytes

```python
import safelz4

data = b"hello " * 10_000
compressed = safelz4.compress(data)
assert safelz4.decompress(compressed) == data
```

## Frame: files

```python
import safelz4

with open("dickens.txt", "rb") as f:
    safelz4.compress_into_file("dickens.lz4", f.read())

# read it all back…
text = safelz4.decompress_file("dickens.lz4")

# …or stream it
with safelz4.open("dickens.lz4", "rb") as f:
    while chunk := f.read(8192):
        process(chunk)
```

## Block: small payloads

```python
from safelz4.block import compress_prepend_size, decompress_size_prepended

packed = compress_prepend_size(b"a small message")
assert decompress_size_prepended(packed) == b"a small message"
```

## Handling errors

Every library exception derives from {class}`safelz4.error.LZ4Exception`.

```python
import safelz4

try:
    safelz4.decompress(b"this is not an lz4 frame")
except safelz4.LZ4Exception as exc:
    print("could not decompress:", exc)
```

See {doc}`api/error` for the specific exception types.
