# Contributing

Contributions are welcome. See
[CONTRIBUTING.md](https://github.com/LVivona/safelz4/blob/main/CONTRIBUTING.md)
in the repository for the full guidelines, and
[SECURITY.md](https://github.com/LVivona/safelz4/blob/main/SECURITY.md) to
report vulnerabilities.

## Improving the docs

- API docstrings live in the `.pyi` stub files under `py/safelz4/`
  (for example `py/safelz4/frame/__init__.pyi`). Edit them there; the docs
  build mirrors them automatically.
- Guides are Markdown files under `docs/` and `docs/guide/`.
- API reference pages are reStructuredText under `docs/api/`.

Build locally with:

```console
pip install ".[docs]"
make -C docs html
```

