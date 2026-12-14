"""Sphinx configuration for safelz4.

The package's public API lives in a compiled Rust extension
(``safelz4._safelz4_rs``), and its docstrings live in the ``.pyi`` stub files.
To keep the docs build fast and independent of a Rust toolchain, we generate
an importable pure-Python "mirror" of the package from those stubs into
``docs/_stubs`` and point autodoc at it.
"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parent
ROOT = DOCS.parent
PKG_SRC = ROOT / "py" / "safelz4"
STUBS = DOCS / "_stubs"


# --------------------------------------------------------------------------
# Stub mirror generation
# --------------------------------------------------------------------------
def _build_stub_package() -> None:
    """Copy ``py/safelz4/**/__init__.pyi`` -> ``_stubs/safelz4/**/__init__.py``."""
    target = STUBS / "safelz4"
    if STUBS.exists():
        shutil.rmtree(STUBS)
    for sub in ("block", "frame", "error"):
        (target / sub).mkdir(parents=True)
        shutil.copy(PKG_SRC / sub / "__init__.pyi", target / sub / "__init__.py")

    # Root package: mirrors the re-exports in py/safelz4/__init__.py
    (target / "__init__.py").write_text(
        '"""LZ4 block and frame compression for Python."""\n'
        "from safelz4 import block, frame, error\n"
        "from safelz4.frame import (\n"
        "    BlockMode, BlockSize, FrameInfo, compress, decompress,\n"
        "    decompress_file, compress_into_file, is_framefile, open,\n"
        ")\n"
        "from safelz4.error import LZ4Exception\n"
        "__version__ = %r\n" % _read_version()
    )


def _read_version() -> str:
    cargo = (ROOT / "Cargo.toml").read_text()
    match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    return match.group(1) if match else "0.0.0"


_build_stub_package()
sys.path.insert(0, str(STUBS))

# --------------------------------------------------------------------------
# Project information
# --------------------------------------------------------------------------
project = "safelz4"
author = "Luca Vivona"
copyright = "2025, Luca Vivona"
release = _read_version()
version = ".".join(release.split(".")[:2])

# --------------------------------------------------------------------------
# General configuration
# --------------------------------------------------------------------------
extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.intersphinx",
    "sphinx.ext.viewcode",
    "myst_parser",
    "sphinx_copybutton",
]

source_suffix = {".rst": "restructuredtext", ".md": "markdown"}
master_doc = "index"
exclude_patterns = ["_build", "_stubs", "Thumbs.db", ".DS_Store"]
default_role = "code"
nitpicky = False

myst_enable_extensions = ["colon_fence", "deflist"]
myst_heading_anchors = 3

intersphinx_mapping = {"python": ("https://docs.python.org/3", None)}

# autodoc
autodoc_member_order = "bysource"
autodoc_typehints = "description"
autodoc_default_options = {"show-inheritance": True}

# napoleon (the stubs use Google-style docstrings)
napoleon_google_docstring = True
napoleon_numpy_docstring = False
napoleon_use_param = True
napoleon_use_rtype = False
napoleon_use_ivar = True

# --------------------------------------------------------------------------
# HTML output
# --------------------------------------------------------------------------
html_theme = "furo"
html_title = f"safelz4 {release}"
html_static_path = ["_static"]
html_theme_options = {
    "source_repository": "https://github.com/LVivona/safelz4/",
    "source_branch": "main",
    "source_directory": "docs/",
}

# --------------------------------------------------------------------------
# Docstring clean-up
#
# The stub docstrings use Markdown-style fenced code blocks and a
# "(`type`):" convention that isn't valid reST. Normalise both so autodoc +
# napoleon render them correctly.
# --------------------------------------------------------------------------
_FENCE = re.compile(r"^(?P<indent>[ \t]*)```(?P<lang>\w*)[ \t]*$")


def _convert_fences(lines: list[str]) -> list[str]:
    out: list[str] = []
    in_block = False
    indent = ""
    for line in lines:
        m = _FENCE.match(line)
        if m and not in_block:
            in_block, indent = True, m.group("indent")
            if out and out[-1].strip():
                out.append("")  # directives need a preceding blank line
            out += [f"{indent}.. code-block:: {m.group('lang') or 'python'}", ""]
        elif m and in_block:
            in_block = False
            out.append("")
        elif in_block:
            out.append(f"{indent}    {line[len(indent):]}" if line.strip() else "")
        else:
            out.append(line)
    return out


# "name (`int`, **optional**, default: -1):"  ->  "name (int, optional):"
_PARAM = re.compile(
    r"^(?P<i>\s*)(?P<n>\*{0,2}\w+) \(`(?P<t>[^`]+)`"
    r"(?P<rest>(?:,[^)]*)?)\):"
)
# "(`bytes`): text"  ->  "bytes: text"   (Returns / Raises entries)
_BARE = re.compile(r"^(?P<i>\s*)\(`(?P<t>[^`]+)`\):")


def _fix_line(line: str) -> str:
    m = _PARAM.match(line)
    if m:
        opt = ", optional" if "optional" in m.group("rest") or "default" in m.group("rest") else ""
        return f"{m.group('i')}{m.group('n')} ({m.group('t')}{opt}):{line[m.end():]}"
    m = _BARE.match(line)
    if m:
        return f"{m.group('i')}{m.group('t')}:{line[m.end():]}"
    return line


def _process_docstring(app, what, name, obj, options, lines):
    lines[:] = _convert_fences(lines)
    lines[:] = [_fix_line(l) for l in lines]


def setup(app):
    # priority < 500 so this runs before napoleon
    app.connect("autodoc-process-docstring", _process_docstring, priority=100)


# Names that appear inside napoleon-parsed type strings but aren't importable
# objects; silence them under ``sphinx-build -n``.
nitpick_ignore = [("py:class", "optional")]
nitpick_ignore_regex = [
    (r"py:class", r"(List|Literal|Optional)\[.*"),
    (r"py:class", r".*Literal\[.*"),
    (r"py:class", r"^\]$"),
]
