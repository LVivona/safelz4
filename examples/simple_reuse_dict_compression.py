import os

from safelz4.block import DictCompressor, decompress_with_dict

from pathlib import Path

cd = Path(os.path.dirname(os.path.abspath(__file__)))
data = (cd / ".." / "benches" / "samples" / "hdfs.json").read_bytes()


dictionary = data[:32768]
records = data[32768:].splitlines(keepends=True)[1:2049]
encoder = DictCompressor(dictionary)

batch = [bytes()] * len(records)
for i, r in enumerate(records):
    batch[i] = encoder.compress(r)

output = decompress_with_dict(batch[1], 455 , dictionary)
print(output)