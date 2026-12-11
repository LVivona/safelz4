"""Compare one-shot and prepared dictionaries on individual HDFS log records."""
from pathlib import Path

import pyperf

from safelz4.block import DictCompressor, compress_with_dict


def main():
    data = (Path(__file__).parent / "samples" / "hdfs.json").read_bytes()
    dictionary = data[:32768]
    records = data[32768:].splitlines(keepends=True)[1:2049]
    encoder = DictCompressor(dictionary)

    def compress_batch(compress):
        for record in records:
            compress(record)

    runner = pyperf.Runner()
    runner.bench_func(
        "hdfs_dictionary_oneshot",
        compress_batch,
        lambda data: compress_with_dict(data, dictionary),
    )
    runner.bench_func(
        "hdfs_dictionary_prepared", compress_batch, encoder.compress
    )


if __name__ == "__main__":
    main()
