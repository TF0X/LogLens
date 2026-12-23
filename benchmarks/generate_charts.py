"""Generate publication-quality SVG benchmark charts for LogLens docs/assets/.

Charts use clean vector geometry, adaptive light/dark styling via
`prefers-color-scheme`, and zero external dependencies.
"""
# ruff: noqa: RUF001

from __future__ import annotations

from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "docs" / "assets"

_FONT = '-apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif'
_STYLE = f"""
  <style>
    .bg {{ fill: #ffffff; stroke: #d0d7de; stroke-width: 1; }}
    .title {{ font: 700 18px {_FONT}; fill: #1f2328; }}
    .subtitle {{ font: 400 12.5px {_FONT}; fill: #59636e; }}
    .grid {{ stroke: #eaeef2; stroke-width: 1; }}
    .axis {{ stroke: #8c959f; stroke-width: 1; }}
    .tick {{ font: 500 11.5px {_FONT}; fill: #59636e; }}
    .cat {{ font: 600 12px {_FONT}; fill: #1f2328; }}
    .subcat {{ font: 400 10.5px {_FONT}; fill: #59636e; }}
    .val {{ font: 600 11.5px {_FONT}; fill: #1f2328; }}
    .badge {{ font: 600 10.5px {_FONT}; fill: #0969da; }}
    .legend {{ font: 500 12px {_FONT}; fill: #1f2328; }}
    .note {{ font: 400 10.5px {_FONT}; fill: #6e7781; }}
    .bar-orig {{ fill: #94a3b8; }}
    .bar-opt {{ fill: #2563eb; }}
    .bar-card {{ fill: #0d9488; }}
    .bar-comp {{ fill: #4f46e5; }}
    @media (prefers-color-scheme: dark) {{
      .bg {{ fill: #0d1117; stroke: #30363d; }}
      .title {{ fill: #e6edf3; }}
      .subtitle {{ fill: #9198a1; }}
      .grid {{ stroke: #21262d; }}
      .axis {{ stroke: #484f58; }}
      .tick {{ fill: #9198a1; }}
      .cat {{ fill: #e6edf3; }}
      .subcat {{ fill: #9198a1; }}
      .val {{ fill: #e6edf3; }}
      .badge {{ fill: #58a6ff; }}
      .legend {{ fill: #e6edf3; }}
      .note {{ fill: #848d97; }}
      .bar-orig {{ fill: #64748b; }}
      .bar-opt {{ fill: #3b82f6; }}
      .bar-card {{ fill: #14b8a6; }}
      .bar-comp {{ fill: #818cf8; }}
    }}
  </style>
"""


def _svg_wrap(width: int, height: int, title: str, desc: str, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
        f'width="{width}" height="{height}" role="img" aria-labelledby="title desc">\n'
        f'  <title id="title">{escape(title)}</title>\n'
        f'  <desc id="desc">{escape(desc)}</desc>\n'
        f"{_STYLE}"
        f'  <rect class="bg" x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="12" />\n'
        f"{body}\n"
        f"</svg>\n"
    )


def generate_throughput_svg() -> str:
    w, h = 760, 410
    left, right, top, bottom = 78, 36, 98, 72
    plot_w = w - left - right
    plot_h = h - top - bottom
    y_max = 6000.0
    ticks = [
        (0, "0"),
        (1500, "1.5K"),
        (3000, "3K"),
        (4500, "4.5K"),
        (6000, "6K"),
    ]
    data = [
        ("10K", 729, 897, "1.23×"),
        ("100K", 1497, 5584, "3.73×"),
        ("1M", 1193, 5233, "4.39×"),
    ]

    parts: list[str] = [
        '  <text class="title" x="32" y="38">Processing Throughput</text>',
        '  <text class="subtitle" x="32" y="59">'
        "AMD Ryzen 5 3550H · Original vs Optimized (4 workers) · events/s</text>",
        # Legend (top-right aligned)
        '  <rect class="bar-orig" x="502" y="29" width="12" height="12" rx="3" />',
        '  <text class="legend" x="520" y="39">Original</text>',
        '  <rect class="bar-opt" x="588" y="29" width="12" height="12" rx="3" />',
        '  <text class="legend" x="606" y="39">Optimized (4 workers)</text>',
    ]

    for val, lbl in ticks:
        y = top + plot_h - (val / y_max) * plot_h
        cls = "axis" if val == 0 else "grid"
        parts.append(
            f'  <line class="{cls}" x1="{left}" y1="{y:.1f}" x2="{w - right}" y2="{y:.1f}" />'
        )
        parts.append(
            f'  <text class="tick" x="{left - 12}" y="{y + 4:.1f}" text-anchor="end">{lbl}</text>'
        )

    parts.append(
        f'  <text class="tick" transform="translate(22, {top + plot_h / 2:.1f}) rotate(-90)" '
        f'text-anchor="middle">events/s</text>'
    )

    group_w = plot_w / len(data)
    bar_w = 54
    gap = 12
    for i, (label, orig, opt, speedup) in enumerate(data):
        cx = left + group_w * (i + 0.5)
        x_orig = cx - bar_w - gap / 2
        x_opt = cx + gap / 2

        h_orig = (orig / y_max) * plot_h
        h_opt = (opt / y_max) * plot_h
        y_orig = top + plot_h - h_orig
        y_opt = top + plot_h - h_opt

        parts.append(
            f'  <rect class="bar-orig" x="{x_orig:.1f}" y="{y_orig:.1f}" '
            f'width="{bar_w}" height="{h_orig:.1f}" rx="4" />'
        )
        parts.append(
            f'  <rect class="bar-opt" x="{x_opt:.1f}" y="{y_opt:.1f}" '
            f'width="{bar_w}" height="{h_opt:.1f}" rx="4" />'
        )
        parts.append(
            f'  <text class="val" x="{x_orig + bar_w / 2:.1f}" y="{y_orig - 7:.1f}" '
            f'text-anchor="middle">{orig:,}</text>'
        )
        parts.append(
            f'  <text class="val" x="{x_opt + bar_w / 2:.1f}" y="{y_opt - 7:.1f}" '
            f'text-anchor="middle">{opt:,}</text>'
        )
        parts.append(
            f'  <text class="badge" x="{x_opt + bar_w / 2:.1f}" y="{y_opt - 22:.1f}" '
            f'text-anchor="middle">{escape(speedup)}</text>'
        )
        parts.append(
            f'  <text class="cat" x="{cx:.1f}" y="{top + plot_h + 24:.1f}" '
            f'text-anchor="middle">{escape(label)} events</text>'
        )

    parts.append(
        f'  <text class="note" x="32" y="{h - 18}">'
        "Preliminary measurements reported by the project author "
        "(exact o200k_base, SQLite persistence enabled)."
        "</text>"
    )
    return _svg_wrap(
        w,
        h,
        "Processing throughput: Original vs Optimized (4 workers)",
        "Grouped bar chart comparing original and 4-worker optimized LogLens "
        "throughput on 10K, 100K, and 1M events.",
        "\n".join(parts),
    )


def generate_cardinality_svg() -> str:
    w, h = 760, 410
    left, right, top, bottom = 78, 36, 98, 86
    plot_w = w - left - right
    plot_h = h - top - bottom
    y_max = 12000.0
    ticks = [(0, "0"), (3000, "3K"), (6000, "6K"), (9000, "9K"), (12000, "12K")]
    data = [
        ("Unique IDs", "1 template · 100% coverage", 9875),
        ("120 templates", "120 detected · 93.33% coverage", 10444),
        ("1,000 templates", "1,000 detected · 13% coverage", 8786),
    ]

    parts: list[str] = [
        '  <text class="title" x="32" y="38">High-Cardinality Throughput</text>',
        '  <text class="subtitle" x="32" y="59">'
        "1 million persisted events per workload · events/s</text>",
    ]

    for val, lbl in ticks:
        y = top + plot_h - (val / y_max) * plot_h
        cls = "axis" if val == 0 else "grid"
        parts.append(
            f'  <line class="{cls}" x1="{left}" y1="{y:.1f}" x2="{w - right}" y2="{y:.1f}" />'
        )
        parts.append(
            f'  <text class="tick" x="{left - 12}" y="{y + 4:.1f}" text-anchor="end">{lbl}</text>'
        )

    parts.append(
        f'  <text class="tick" transform="translate(22, {top + plot_h / 2:.1f}) rotate(-90)" '
        f'text-anchor="middle">events/s</text>'
    )

    group_w = plot_w / len(data)
    bar_w = 88
    for i, (label, sublabel, val) in enumerate(data):
        cx = left + group_w * (i + 0.5)
        x = cx - bar_w / 2
        bh = (val / y_max) * plot_h
        y = top + plot_h - bh
        parts.append(
            f'  <rect class="bar-card" x="{x:.1f}" y="{y:.1f}" '
            f'width="{bar_w}" height="{bh:.1f}" rx="5" />'
        )
        parts.append(
            f'  <text class="val" x="{cx:.1f}" y="{y - 9:.1f}" '
            f'text-anchor="middle">{val:,} /s</text>'
        )
        parts.append(
            f'  <text class="cat" x="{cx:.1f}" y="{top + plot_h + 24:.1f}" '
            f'text-anchor="middle">{escape(label)}</text>'
        )
        parts.append(
            f'  <text class="subcat" x="{cx:.1f}" y="{top + plot_h + 41:.1f}" '
            f'text-anchor="middle">{escape(sublabel)}</text>'
        )

    parts.append(
        f'  <text class="note" x="32" y="{h - 18}">'
        "Note: High-cardinality hardware configuration should be documented "
        "before formal publication."
        "</text>"
    )
    return _svg_wrap(
        w,
        h,
        "High-cardinality throughput on 1M events",
        "Bar chart showing LogLens throughput on 1M unique IDs (9,875/s), "
        "120 templates (10,444/s), and 1,000 templates (8,786/s).",
        "\n".join(parts),
    )


def generate_compression_svg() -> str:
    w, h = 820, 420
    left, right, top, bottom = 78, 36, 98, 92
    plot_w = w - left - right
    plot_h = h - top - bottom
    y_max = 120000.0
    ticks = [
        (0, "0×"),
        (30000, "30K×"),
        (60000, "60K×"),
        (90000, "90K×"),
        (120000, "120K×"),
    ]
    data = [
        ("10K mixed", "99.76%", 343_000 / 831, "413×"),
        ("100K rep.", "99.97%", 5_004_300 / 1_514, "3.3K×"),
        ("1M rep.", "99.997%", 50_043_000 / 1_531, "32.7K×"),
        ("1M uniq. IDs", "99.999%", 64_160_000 / 668, "96.0K×"),
        ("120 templ.", "99.991%", 43_750_000 / 4_086, "10.7K×"),
        ("1,000 templ.", "99.989%", 38_000_000 / 4_081, "9.3K×"),
    ]

    parts: list[str] = [
        '  <text class="title" x="32" y="38">Compression Ratio</text>',
        '  <text class="subtitle" x="32" y="59">'
        "Input tokens ÷ output tokens across workloads (linear scale, 0× to 120K×)</text>",
    ]

    for val, lbl in ticks:
        y = top + plot_h - (val / y_max) * plot_h
        cls = "axis" if val == 0 else "grid"
        parts.append(
            f'  <line class="{cls}" x1="{left}" y1="{y:.1f}" x2="{w - right}" y2="{y:.1f}" />'
        )
        parts.append(
            f'  <text class="tick" x="{left - 12}" y="{y + 4:.1f}" text-anchor="end">{lbl}</text>'
        )

    parts.append(
        f'  <text class="tick" transform="translate(20, {top + plot_h / 2:.1f}) rotate(-90)" '
        f'text-anchor="middle">compression ratio</text>'
    )

    group_w = plot_w / len(data)
    bar_w = 56
    for i, (label, pct, ratio, ratio_lbl) in enumerate(data):
        cx = left + group_w * (i + 0.5)
        x = cx - bar_w / 2
        # Keep tiny bars (e.g. 413x on 120K scale) visibly drawn at >= 3px height.
        raw_h = (ratio / y_max) * plot_h
        bh = max(3.0, raw_h)
        y = top + plot_h - bh
        parts.append(
            f'  <rect class="bar-comp" x="{x:.1f}" y="{y:.1f}" '
            f'width="{bar_w}" height="{bh:.1f}" rx="4" />'
        )
        parts.append(
            f'  <text class="val" x="{cx:.1f}" y="{y - 8:.1f}" '
            f'text-anchor="middle">{ratio_lbl}</text>'
        )
        parts.append(
            f'  <text class="cat" x="{cx:.1f}" y="{top + plot_h + 24:.1f}" '
            f'text-anchor="middle">{escape(label)}</text>'
        )
        parts.append(
            f'  <text class="subcat" x="{cx:.1f}" y="{top + plot_h + 41:.1f}" '
            f'text-anchor="middle">{escape(pct)} red.</text>'
        )

    parts.append(
        f'  <text class="note" x="32" y="{h - 18}">'
        "Ratios computed from reported input/output token counts. "
        "Token reduction does not imply lossless compression."
        "</text>"
    )
    return _svg_wrap(
        w,
        h,
        "Token compression ratio across workloads",
        "Bar chart showing compression ratios from 413x (10K mixed logs) "
        "up to 96,048x (1M unique identifiers).",
        "\n".join(parts),
    )


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    outputs = {
        "throughput.svg": generate_throughput_svg(),
        "cardinality.svg": generate_cardinality_svg(),
        "compression.svg": generate_compression_svg(),
    }
    for filename, content in outputs.items():
        path = ASSETS_DIR / filename
        path.write_text(content, encoding="utf-8")
        print(f"Wrote {path}")


if __name__ == "__main__":
    main()
