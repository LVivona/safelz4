Top-level package
=================

.. module:: safelz4

.. code-block:: python

   import safelz4

   data = b"Sample data for compression" * 1000
   assert safelz4.decompress(safelz4.compress(data)) == data

The following names are re-exported from :mod:`safelz4.frame` and
:mod:`safelz4.error`:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Name
     - Defined in
   * - :class:`~safelz4.frame.BlockMode`, :class:`~safelz4.frame.BlockSize`,
       :class:`~safelz4.frame.FrameInfo`
     - :mod:`safelz4.frame`
   * - :func:`~safelz4.frame.compress`, :func:`~safelz4.frame.decompress`
     - :mod:`safelz4.frame`
   * - :func:`~safelz4.frame.compress_into_file`,
       :func:`~safelz4.frame.decompress_file`
     - :mod:`safelz4.frame`
   * - :func:`~safelz4.frame.is_framefile`, :func:`~safelz4.frame.open`
     - :mod:`safelz4.frame`
   * - :class:`~safelz4.error.LZ4Exception`
     - :mod:`safelz4.error`

.. data:: __version__
   :type: str

   The installed version of the package.
