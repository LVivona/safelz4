
<p align="center">
  <picture>
    <img alt="safelz4" src="https://raw.githubusercontent.com/LVivona/safelz4/refs/heads/main/.github/assets/banner.png" style="max-width: 100%;">
  </picture>
</p>

<p align="center">
    <a href="https://github.com/LVivona/safelz4/blob/main/LICENCE.md"><img alt="GitHub" src="https://img.shields.io/badge/licence-MIT Licence-blue"></a>
    <!-- Uncomment when release to pypi -->
    <a href="https://pypi.org/project/safelz4/"><img alt="PyPI" src="https://img.shields.io/pypi/v/safelz4"></a>
    <a href="https://pypi.org/project/safelz4/"><img alt="Python Version" src="https://img.shields.io/pypi/pyversions/safelz4?logo=python"></a>
    <a href="https://pepy.tech/projects/safelz4"><img src="https://static.pepy.tech/personalized-badge/safelz4?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads" alt="PyPI Downloads"></a>
</p>

Python bindings for LZ4 block and frame compression with [lz4rip](https://github.com/paddor/lz4rip).

## Installation

**NOTE**: Windows free-threaded (no-GIL) CPython builds require installation from source (no prebuilt wheels available).

### Pip

You can install `safelz4` via the pip manager:

```python
pip install safelz4
```

### From source

For the sources, you need Rust

```bash
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
# Make sure it's up to date and using stable channel
rustup update
git clone https://github.com/LVivona/safelz4.git
cd safelz4
pip install setuptools_rust
pip install maturin
# install
pip install -e .
```

## Getting Started

### Block Format


<p align="center">
  <picture>
    <img alt="safelz4 block" src="https://raw.githubusercontent.com/LVivona/safelz4/refs/heads/main/.github/assets/block.png" style="max-width: 95%;">
  </picture>
</p>

The block format is suitable only for smaller chunks of data, as each block must be fully compressed or decompressed in memory. For larger data sequences, the frame format should be used instead, as it supports streaming and includes metadata for better handling of large-byte sequences. [specs](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md)

```python
import os
import sys
from typing import Union, Generator
from safelz4.block import compress_prepend_size, decompress_size_prepended

def chunk_blocks(filename : Union[os.PathLike, str], chunk_size : int = 1048576) -> Generator[bytes, None, None]:
    """compress read bytes into chunks blocks"""
    with open(filename, "rb") as f:
        while content := f.read(chunk_size):
            buffer = compress_prepend_size(content)
            yield buffer

# 1 Mb chunck
blocks = chunk_blocks("dickens.txt")

for block in blocks:
    output = decompress_size_prepended(buffer)
    sys.stdout.write(output.decode("utf-8"))
```

For a batch of similar records, prepare a shared dictionary once. Every
compressed record can be decoded independently with the same dictionary.

```python
from safelz4.block import DictCompressor, decompress_with_dict

dictionary = b'{"event":"connection","status":"accepted","peer":'
encoder = DictCompressor(dictionary)
record = b'{"event":"connection","status":"accepted","peer":42}'
compressed = encoder.compress(record)
assert decompress_with_dict(compressed, len(record), dictionary) == record
```

### Frame Format

<p align="center">
  <picture>
    <img alt="safelz4 frame" src="https://raw.githubusercontent.com/LVivona/safelz4/refs/heads/main/.github/assets/frame.png" style="max-width: 95%;">
  </picture>
</p>


Frames are containers that encapsulate a set of compressed blocks. Information about the blocks is stored both in the frame header and within the blocks themselves. Read more within the [specs](https://github.com/lz4/lz4/blob/dev/doc/lz4_Frame_format.md)


```python
import safelz4

buffer = None
with open("dickens.txt", "rb") as file:
    buffer = file.read(-1)
    safelz4.compress_into_file("dickens.lz4", buffer)


with safelz4.open("dickens.lz4", "rb") as f:
   while content := f.read(100):
      print(content.decode("utf-8"))

```

## Bechmarks

Benchmark results are available in the `benches` folder. We evaluated performance in two key scenarios:

   **Full byte availability**, where the entire buffer is accessible during compression and decompression.

  **Streamed access**, using reader and writer interfaces with chunked input.

  ###  Summary

  In full buffer scenarios, `lz4` generally performs well and occasionally outpaces `safelz4`, especially on larger files. However, `safelz4` still remained competitive, with close times.

  In reader/writer scenarios (chunked input, 1024 bytes), `safelz4` significantly outperforms `lz4`, consistently achieving more than 2x speed improvement in both compression and decompression.

### Streamed access ``(chunk 1024 bytes)``

| `open` Write Benchmark                          | lz4       | safelz4               |
|-------------------------------------------------|-----------|-----------------------|
| ctx_compression_writer_compression_1k.txt       | 36.7 us   | 26.2 us: 1.40x faster |
| ctx_compression_writer_compression_34k.txt      | 37.5 us   | 26.5 us: 1.41x faster |
| ctx_compression_writer_compression_65k.txt      | 36.5 us   | 28.0 us: 1.30x faster |
| ctx_compression_writer_compression_66k_JSON.txt | 36.8 us   | 28.6 us: 1.29x faster |
| ctx_compression_writer_dickens.txt              | 37.8 us   | 26.8 us: 1.41x faster |
| ctx_compression_writer_hdfs.json                | 37.3 us   | 26.7 us: 1.40x faster |
| ctx_compression_writer_reymont.pdf              | 37.7 us   | 26.3 us: 1.44x faster |
| ctx_compression_writer_xml_collection.xml       | 39.3 us   | 26.3 us: 1.50x faster |
| **Geometric mean**                              | **(ref)** | **1.39x faster**      |

| `open` Read Benchmark                             | lz4       | safelz4               |
|---------------------------------------------------|-----------|-----------------------|
| ctx_decompression_writer_compression_1k.txt       | 28.9 us   | 20.3 us: 1.42x faster |
| ctx_decompression_writer_compression_34k.txt      | 68.6 us   | 42.9 us: 1.60x faster |
| ctx_decompression_writer_compression_65k.txt      | 100 us    | 63.3 us: 1.59x faster |
| ctx_decompression_writer_compression_66k_JSON.txt | 90.1 us   | 53.2 us: 1.69x faster |
| ctx_decompression_writer_dickens.txt              | 12.2 ms   | 6.26 ms: 1.95x faster |
| ctx_decompression_writer_hdfs.json                | 6.22 ms   | 2.95 ms: 2.11x faster |
| ctx_decompression_writer_reymont.pdf              | 8.02 ms   | 4.39 ms: 1.83x faster |
| ctx_decompression_writer_xml_collection.xml       | 5.51 ms   | 2.80 ms: 1.97x faster |
| **Geometric mean**                                | **(ref)** | **1.76x faster**      |


### Full byte availability Run(s)

| `frame.compress` Benchmark        | lz4       | safelz4               |
|-----------------------------------|-----------|-----------------------|
| compress_compression_1k.txt       | 1.21 us   | 1.04 us: 1.16x faster |
| compress_compression_34k.txt      | 50.5 us   | 36.4 us: 1.39x faster |
| compress_compression_65k.txt      | 91.9 us   | 68.6 us: 1.34x faster |
| compress_compression_66k_JSON.txt | 37.9 us   | 39.4 us: 1.04x slower |
| compress_dickens.txt              | 22.9 ms   | 22.0 ms: 1.04x faster |
| compress_hdfs.json                | 3.97 ms   | 3.02 ms: 1.32x faster |
| compress_reymont.pdf              | 16.8 ms   | 15.9 ms: 1.06x faster |
| compress_xml_collection.xml       | 6.06 ms   | 5.70 ms: 1.06x faster |
| **Geometric mean**                | **(ref)** | **1.16x faster**      |

| `frame.decompress` Benchmark        | lz4       | safelz4               |
|-------------------------------------|-----------|-----------------------|
| decompress_compression_1k.txt       | 649 ns    | 390 ns: 1.66x faster  |
| decompress_compression_34k.txt      | 14.3 us   | 10.7 us: 1.33x faster |
| decompress_compression_65k.txt      | 26.7 us   | 19.9 us: 1.34x faster |
| decompress_compression_66k_JSON.txt | 10.7 us   | 11.3 us: 1.06x slower |
| decompress_dickens.txt              | 3.12 ms   | 4.79 ms: 1.53x slower |
| decompress_hdfs.json                | 917 us    | 1.63 ms: 1.77x slower |
| decompress_reymont.pdf              | 2.33 ms   | 3.28 ms: 1.41x slower |
| decompress_xml_collection.xml       | 1.28 ms   | 1.95 ms: 1.53x slower |
| **Geometric mean**                  | **(ref)** | **1.10x slower**      |


**NOTE**: All benchmarks were performed using python package `pypref`, on a system equipped with an Apple M4 Max processor and 36GB of unified memory.

### Legacy frames

Use `legacy_frame=True` or `BlockSize.Max8MB` to write a legacy LZ4 frame with independent 8 MiB blocks. The CLI accepts `--legacy-frame`. The format has no checksum, content size or dictionary ID fields. A partial final block is written when the writer closes.

## Acknowledgement

This project acknowledges the outstanding work of Yann Collet.

Special thanks also to the maintainers of the [lz4_flex](https://github.com/PSeitz/lz4_flex) Rust crate for providing safelz4’s original Rust backend.

## Other Implementation

`LZ4` implementations, including:

| Python Library    | Build Status | Version | Licence |
| -------- | ------- | ------- | ------- |
| [python-lz4](https://github.com/python-lz4/python-lz4) | [![Build Status](https://github.com/python-lz4/python-lz4/actions/workflows/build_dist.yml/badge.svg)](https://github.com/python-lz4/python-lz4/actions/workflows/build_dist.yml)| ![](https://img.shields.io/pypi/v/lz4) | ![PyPI - License](https://img.shields.io/pypi/l/lz4)



## Licence

[MIT License](https://github.com/LVivona/safelz4/blob/main/LICENCE.md)
