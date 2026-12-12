``safelz4.error``
=================

.. automodule:: safelz4.error
   :no-members:

All exceptions derive from :class:`~safelz4.error.LZ4Exception`, so a single
``except safelz4.LZ4Exception`` catches every library-specific failure.

.. code-block:: text

   Exception
   └── LZ4Exception
       ├── ReadError
       ├── HeaderError
       ├── CompressionError
       ├── DecompressionError
       └── LZ4BlockError

.. autoexception:: safelz4.error.LZ4Exception
.. autoexception:: safelz4.error.ReadError
.. autoexception:: safelz4.error.HeaderError
.. autoexception:: safelz4.error.CompressionError
.. currentmodule:: safelz4.error

.. py:exception:: DecompressionError

   Raised when decompression fails, typically because the input is corrupt,
   truncated, or uses an unsupported method. Subclass of
   :class:`LZ4Exception`.

.. autoexception:: safelz4.error.LZ4BlockError
