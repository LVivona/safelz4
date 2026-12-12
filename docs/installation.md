# Installation

```{note}
Windows free-threaded (no-GIL) CPython builds have no prebuilt wheels and
require installing from source.
```

## From PyPI

```console
pip install safelz4
```

`safelz4` supports Python 3.8 and newer.

## From source

Building from source requires a Rust toolchain.

```console
# Install Rust
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup update

git clone https://github.com/LVivona/safelz4.git
cd safelz4
pip install setuptools_rust maturin
pip install -e .
```

## Verify the install

```console
python -c "import safelz4; print(safelz4.__version__)"
slz4 --help
```

## Building these docs

The docs build does **not** need Rust or the compiled extension: `conf.py`
generates an importable mirror of the package from the `.pyi` type stubs,
which is also where the API docstrings live.

```console
pip install -r docs/requirements.txt
cd docs
make html
```

Open `docs/_build/html/index.html` in your browser. For live reloading while
editing, `pip install sphinx-autobuild` and run `make livehtml`.
