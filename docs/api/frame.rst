``safelz4.frame``
=================

.. automodule:: safelz4.frame
   :no-members:

The LZ4 frame format wraps compressed blocks in a container with a header,
optional checksums, and support for streaming. See :doc:`/guide/frame` for a
walkthrough.

One-shot functions
------------------

.. autofunction:: safelz4.frame.compress
.. autofunction:: safelz4.frame.compress_with_info
.. autofunction:: safelz4.frame.decompress

File helpers
------------

.. autofunction:: safelz4.frame.compress_into_file
.. autofunction:: safelz4.frame.compress_into_file_with_info
.. autofunction:: safelz4.frame.decompress_file

.. currentmodule:: safelz4.frame

.. py:function:: is_framefile(name)

   Return ``True`` if *name* is a valid LZ4 frame, ``False`` otherwise.

   :param name: A path to a file, a ``bytes`` buffer, or a binary file-like
      object (such as :class:`io.BufferedReader`) whose first bytes are
      checked for a valid frame header.
   :type name: str | os.PathLike | bytes | io.BufferedReader
   :rtype: bool

   .. note::
      For a ``bytes`` input the current implementation returns the parsed
      :class:`FrameInfo` (truthy) for a valid header rather than the literal
      ``True``.

.. py:function:: open(filename, mode=None, *, block_size=BlockSize.Auto, block_mode=BlockMode.Independent, block_checksums=None, dict_id=None, content_checksum=None, content_size=None, legacy_frame=None)

   Open an LZ4 frame file for streaming reads or writes. The returned object
   is a context manager and follows the standard binary I/O interface.

   :param filename: Path of the file to open.
   :type filename: str | os.PathLike
   :param mode: One of ``"rb"``, ``"rb|lz4"``, ``"wb"`` or ``"wb|lz4"``.
      Defaults to ``"rb"``.
   :param block_size: *(write only)* Block size for the frame.
   :type block_size: BlockSize
   :param block_mode: *(write only)* Independent or linked blocks.
   :type block_mode: BlockMode
   :param block_checksums: *(write only)* Enable per-block checksums.
   :type block_checksums: bool | None
   :param dict_id: *(write only)* Dictionary ID to store in the header.
   :type dict_id: int | None
   :param content_checksum: *(write only)* Enable the content checksum.
   :type content_checksum: bool | None
   :param content_size: *(write only)* Content size to store in the header.
   :type content_size: int | None
   :param legacy_frame: *(write only)* Write a legacy LZ4 frame.
   :type legacy_frame: bool | None
   :returns: A :class:`WrappedDecoderReader` for read modes, or a
      :class:`WrappedEncoderWriter` for write modes.
   :raises ValueError: If *mode* is not one of the supported modes.

   .. code-block:: python

      import safelz4

      # write
      with safelz4.open("datafile.lz4", "wb") as f:
          f.write(b"hello world")

      # read
      with safelz4.open("datafile.lz4", "rb") as f:
          while chunk := f.read(1024):
              print(chunk)

Frame parameters
----------------

.. autoclass:: safelz4.frame.BlockSize
   :members: from_buf_length, get_size
   :undoc-members:

.. autoclass:: safelz4.frame.BlockMode
   :members:
   :undoc-members:

.. autoclass:: safelz4.frame.FrameInfo
   :members:
   :undoc-members:
   :special-members: __new__

Streaming I/O objects
---------------------

These are what :func:`open` returns. You normally do not construct them
directly.

.. autoclass:: safelz4.frame.WrappedDecoderReader
   :members:

.. autoclass:: safelz4.frame.WrappedEncoderWriter
   :members:

Low-level reader and writer
---------------------------

The Rust-backed classes that the wrappers above delegate to.

.. autoclass:: safelz4.frame.FrameDecoderReader
   :members:

.. autoclass:: safelz4.frame.FrameEncoderWriter
   :members:

Header constants
----------------

Integer constants describing the frame header layout, exposed for tooling that
needs to inspect raw frames.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Group
     - Names
   * - ``FLG`` byte masks
     - ``FLG_RESERVED_MASK``, ``FLG_VERSION_MASK``,
       ``FLG_SUPPORTED_VERSION_BITS``
   * - ``FLG`` feature flags
     - ``FLG_INDEPENDENT_BLOCKS``, ``FLG_BLOCK_CHECKSUMS``,
       ``FLG_CONTENT_SIZE``, ``FLG_CONTENT_CHECKSUM``, ``FLG_DICTIONARY_ID``
   * - ``BD`` byte
     - ``BD_RESERVED_MASK``, ``BD_BLOCK_SIZE_MASK``,
       ``BD_BLOCK_SIZE_MASK_RSHIFT``
   * - Magic numbers
     - ``LZ4F_MAGIC_NUMBER``, ``LZ4F_LEGACY_MAGIC_NUMBER``
   * - Sizes
     - ``MAGIC_NUMBER_SIZE``, ``MIN_FRAME_INFO_SIZE``,
       ``MAX_FRAME_INFO_SIZE``, ``BLOCK_INFO_SIZE``
