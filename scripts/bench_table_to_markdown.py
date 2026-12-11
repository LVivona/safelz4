import html
from pathlib import Path
import subprocess
import sys

TABLE_TRANSLATION = str.maketrans({
    "+": "|",
    "=": "-",
})

GITHUB_DARK = {
    "bg_primary": "#0d1117",
    "bg_subtle": "#161b22",
    "border": "#30363d",
    "text_primary": "#e6edf3",
    "text_header": "#f0f6fc",
}


def run_pyperf_comparison(baseline: str, target: str) -> list[str]:
    result = subprocess.run(
        [sys.executable, "-m", "pyperf", "compare_to", baseline, target, "--table"],
        capture_output=True,
        text=True,
        check=True,
    )
    raw_lines = result.stdout.splitlines()
    selected = raw_lines[1:3] + raw_lines[3:-1:2]
    return [line.translate(TABLE_TRANSLATION) for line in selected]


def _parse_markdown_rows(md_lines: list[str]) -> list[list[str]]:
    rows = []
    for line in md_lines:
        stripped = line.strip().strip("|")
        if not stripped or set(stripped) <= {"-", "|", ":", " "}:
            continue
        rows.append([cell.strip() for cell in stripped.split("|")])
    return rows


def render_svg_table(md_lines: list[str], theme: dict[str, str] = GITHUB_DARK) -> str:
    rows = _parse_markdown_rows(md_lines)
    if not rows:
        return ""

    font_size = 13
    char_width = 7.8
    pad_x = 16
    row_height = 36

    col_widths = [
        max(len(row[i]) for row in rows) * char_width + pad_x * 2
        for i in range(len(rows[0]))
    ]
    total_width = round(sum(col_widths), 2)
    total_height = round(len(rows) * row_height, 2)

    svg = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="{total_height}" viewBox="0 0 {total_width} {total_height}">',
    "  <defs>",
    f'    <clipPath id="rounded-corners"><rect width="{total_width}" height="{total_height}" rx="6"/></clipPath>',
    "  </defs>",
    "  <style>",
    f"    text {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: {font_size}px; fill: {theme['text_primary']}; }}",
    f"    .header {{ font-weight: 600; fill: {theme['text_header']}; }}",
    "    .summary { font-weight: 600; }",
    "  </style>",
    '  <g clip-path="url(#rounded-corners)">',
    ]

    for r_idx, row in enumerate(rows):
        y = round(r_idx * row_height, 2)
        bg = theme["bg_subtle"] if r_idx % 2 == 0 else theme["bg_primary"]
        row_class = "header" if r_idx == 0 else ("summary" if r_idx == len(rows) - 1 else "")

        svg.append(f'    <rect x="0" y="{y}" width="{total_width}" height="{row_height}" fill="{bg}"/>')
        if r_idx > 0:
            svg.append(f'    <line x1="0" y1="{y}" x2="{total_width}" y2="{y}" stroke="{theme["border"]}"/>')

        x = 0
        for c_idx, cell in enumerate(row):
            if c_idx > 0:
                svg.append(f'    <line x1="{x}" y1="{y}" x2="{x}" y2="{y + row_height}" stroke="{theme["border"]}"/>')
            text_y = y + (row_height / 2) + (font_size / 3)
            svg.append(f'    <text x="{x + pad_x}" y="{text_y}" class="{row_class}">{html.escape(cell)}</text>')
            x += col_widths[c_idx]

    svg.extend([
        "  </g>",
        f'  <rect x="0.5" y="0.5" width="{total_width - 1}" height="{total_height - 1}" rx="6" fill="none" stroke="{theme["border"]}"/>',
        "</svg>",
    ])
    return "\n".join(svg)


def main():
    if len(sys.argv) != 4:
        sys.exit(f"Usage: {sys.argv[0]} <baseline.json> <target.json> <output.(svg|md)>")

    baseline, target = sys.argv[1], sys.argv[2]
    output_path = Path(sys.argv[3])

    md_lines = run_pyperf_comparison(baseline, target)

    if output_path.suffix.lower() == ".svg":
        content = render_svg_table(md_lines)
    else:
        content = "\n".join(md_lines) + "\n"

    output_path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
