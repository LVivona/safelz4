# safelz4

**Python bindings for LZ4 block and frame compression, backed by Rust.**

`safelz4` gives you fast, memory-safe LZ4 compression from Python, with a
small API covering both the low-level *block* format and the streaming
*frame* format.

```python
import safelz4

data = b"Sample data for compression" * 1000
compressed = safelz4.compress(data)
assert safelz4.decompress(compressed) == data
```

## Highlights

- **Two formats** – {mod}`safelz4.block` for small in-memory payloads,
  {mod}`safelz4.frame` for files and streams.
- **File-like streaming** – {func}`safelz4.frame.open` returns a context manager that
  follows the standard binary I/O interface.
- **Shared dictionaries** – compress many similar records independently with a
  common dictionary ({class}`safelz4.block.DictCompressor`).
- **Legacy frames** – read and write legacy LZ4 frames.
- **Command-line tool** – the `slz4` command compresses and decompresses files
  and pipes.
- **Typed** – ships with type stubs (`py.typed`).

## Where to go next

```{toctree}
:maxdepth: 2
:caption: User guide

installation
quickstart
guide/block
guide/frame
guide/cli
```

```{toctree}
:maxdepth: 2
:caption: Reference

api/index
```

```{toctree}
:maxdepth: 1
:caption: Project

contributing
```

## Acknowledgements

This project acknowledges the work of Yann Collet, the author of LZ4, and the
maintainers of the [lz4_flex](https://github.com/PSeitz/lz4_flex) Rust crate,
which provided safelz4's original backend.

`safelz4` is released under the MIT licence.
