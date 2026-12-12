"""LZ4 block and frame compression for Python."""
from safelz4 import block, frame, error
from safelz4.frame import (
    BlockMode, BlockSize, FrameInfo, compress, decompress,
    decompress_file, compress_into_file, is_framefile, open,
)
from safelz4.error import LZ4Exception
__version__ = '0.3.0'
