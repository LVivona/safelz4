``safelz4.block``
=================

.. automodule:: safelz4.block
   :no-members:

Block-level LZ4 compression. A block must be compressed and decompressed
fully in memory, so it is best suited to small payloads. For large data or
streaming use :mod:`safelz4.frame`. See :doc:`/guide/block` for a walkthrough.

Compression
-----------

.. autofunction:: safelz4.block.compress
.. autofunction:: safelz4.block.compress_prepend_size
.. autofunction:: safelz4.block.compress_into
.. autofunction:: safelz4.block.get_maximum_output_size

Decompression
-------------

.. autofunction:: safelz4.block.decompress
.. autofunction:: safelz4.block.decompress_size_prepended
.. autofunction:: safelz4.block.decompress_into

Dictionaries
------------

.. autoclass:: safelz4.block.DictCompressor
   :members:

.. autofunction:: safelz4.block.compress_with_dict
.. autofunction:: safelz4.block.compress_prepend_size_with_dict
.. autofunction:: safelz4.block.decompress_with_dict
.. autofunction:: safelz4.block.decompress_prepend_size_with_dict
