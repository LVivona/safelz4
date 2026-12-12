# Command-line tool

Installing `safelz4` also installs the `slz4` command (also available as
`python -m safelz4`). It reads from a file or stdin and writes to a file or
stdout.

```console
slz4 (-c | -d) (-f | -b) [options] [infile] [-o OUTPUT]
```

You must choose exactly one **mode** and one **format**:

| Flag | Meaning |
|---|---|
| `-c`, `--compress` | Compress input |
| `-d`, `--decompress` | Decompress input |
| `-f`, `--frame` | Use the frame format |
| `-b`, `--block` | Use the block format |

## Frame examples

```console
slz4 -cf dickens.txt -o dickens.lz4
slz4 -df dickens.lz4 -o dickens.txt
cat input.txt | slz4 -cf -o input.txt.lz4
```

## Block examples

```console
slz4 -cbi input.txt -o output          # compress, prepending the size
slz4 -dbi output -o input-copy.txt     # decompress a size-prepended block
echo 'hello world' | slz4 -cb | slz4 -db --size $(echo 'hello world' | wc -c)
```

## Options

### Frame options

| Option | Description |
|---|---|
| `--block-size SIZE` | `auto`, `64kb`, `256kb`, `1mb`, `4mb`, `8mb` (default `auto`) |
| `--block-independence` | Compress blocks independently |
| `--content-checksum` | Add a content checksum |
| `--block-checksums` | Add per-block checksums |
| `--legacy-frame` | Write a legacy frame |
| `--buffer-size BYTES` | Stream with an I/O buffer of this size (default: one-shot) |

### Block options

| Option | Description |
|---|---|
| `-i`, `--include-size` | Prepend (compress) or read (decompress) the original size |
| `-s`, `--size N` | Uncompressed size; **required** when decompressing a block that has no prepended size |

### File handling

| Option | Description |
|---|---|
| `-p`, `--dispose` | Remove the input file after compressing or decompressing |
| `--suffix SUFFIX` | Suffix for compressed files (default `.lz4`) |
| `-o`, `--output` | Output path (default: stdout) |

Run `slz4 --help` for the complete, current list.
