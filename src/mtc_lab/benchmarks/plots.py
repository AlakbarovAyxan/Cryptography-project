"""Small PNG charts rendered from saved benchmark measurements using Pillow."""

from __future__ import annotations

import statistics
from collections import defaultdict
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont

_COLORS = ("#276FBF", "#F28E2B", "#2E8B57", "#B23A48", "#7562A8", "#4E9A9A")
_WIDTH = 1100
_HEIGHT = 650
_LEFT = 120
_RIGHT = 60
_TOP = 90
_BOTTOM = 150


def _font(size: int = 18) -> ImageFont.ImageFont:
    try:
        return ImageFont.load_default(size=size)
    except TypeError:
        return ImageFont.load_default()


def _canvas(title: str, unit: str) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    image = Image.new("RGB", (_WIDTH, _HEIGHT), "white")
    draw = ImageDraw.Draw(image)
    draw.text((_LEFT, 24), title, fill="#15202B", font=_font(28))
    draw.text((20, _TOP), unit, fill="#354052", font=_font(16))
    draw.text(
        (_LEFT, _HEIGHT - 34),
        "Median measurements; vertical axis starts at zero. See summary.json for p95.",
        fill="#354052",
        font=_font(15),
    )
    return image, draw


def _legend(draw: ImageDraw.ImageDraw, labels: list[str], x: int, y: int) -> None:
    font = _font(16)
    for index, label in enumerate(labels):
        color = _COLORS[index % len(_COLORS)]
        draw.rectangle((x, y + 3, x + 16, y + 19), fill=color)
        draw.text((x + 24, y), label, fill="#263238", font=font)
        y += 25


def _draw_bars(
    path: Path,
    title: str,
    unit: str,
    categories: list[str],
    series: list[tuple[str, list[float | None]]],
) -> None:
    usable = [(label, values) for label, values in series if any(v is not None for v in values)]
    if not categories or not usable:
        return
    maximum = max(float(value) for _, values in usable for value in values if value is not None)
    maximum = maximum or 1.0
    image, draw = _canvas(title, unit)
    chart_top = _TOP
    chart_bottom = _HEIGHT - _BOTTOM
    chart_width = _WIDTH - _LEFT - _RIGHT
    chart_height = chart_bottom - chart_top
    for tick in range(6):
        value = maximum * tick / 5
        y = chart_bottom - int(chart_height * tick / 5)
        draw.line((_LEFT, y, _WIDTH - _RIGHT, y), fill="#DFE4EA", width=1)
        draw.text((24, y - 9), f"{value:.2g}", fill="#354052", font=_font(14))
    group_width = chart_width / len(categories)
    gap = 6
    bar_width = max(6, min(44, int(group_width / (len(usable) * 1.6))))
    for category_index, category in enumerate(categories):
        center = _LEFT + group_width * (category_index + 0.5)
        total_width = len(usable) * bar_width + (len(usable) - 1) * gap
        start = center - total_width / 2
        for series_index, (_, values) in enumerate(usable):
            value = values[category_index] if category_index < len(values) else None
            if value is None:
                continue
            height = int(chart_height * float(value) / maximum)
            x1 = int(start + series_index * (bar_width + gap))
            y1 = chart_bottom - height
            draw.rectangle(
                (x1, y1, x1 + bar_width, chart_bottom),
                fill=_COLORS[series_index % len(_COLORS)],
            )
            if bar_width >= 22:
                draw.text(
                    (x1, max(chart_top, y1 - 20)),
                    f"{float(value):.2g}",
                    fill="#263238",
                    font=_font(12),
                )
        label = category.replace("_", " ")
        draw.text((center, chart_bottom + 16), label, fill="#263238", font=_font(15), anchor="mt")
    _legend(draw, [name for name, _ in usable], _LEFT, _HEIGHT - 105)
    image.save(path, format="PNG", optimize=True)


def _draw_lines(
    path: Path,
    title: str,
    unit: str,
    categories: list[str],
    series: list[tuple[str, list[float | None]]],
) -> None:
    usable = [(label, values) for label, values in series if any(v is not None for v in values)]
    if not categories or not usable:
        return
    maximum = max(float(value) for _, values in usable for value in values if value is not None)
    maximum = maximum or 1.0
    image, draw = _canvas(title, unit)
    chart_top = _TOP
    chart_bottom = _HEIGHT - _BOTTOM
    chart_width = _WIDTH - _LEFT - _RIGHT
    chart_height = chart_bottom - chart_top
    for tick in range(6):
        y = chart_bottom - int(chart_height * tick / 5)
        value = maximum * tick / 5
        draw.line((_LEFT, y, _WIDTH - _RIGHT, y), fill="#DFE4EA", width=1)
        draw.text((24, y - 9), f"{value:.2g}", fill="#354052", font=_font(14))
    x_positions = [
        _LEFT + chart_width * index / max(1, len(categories) - 1)
        for index in range(len(categories))
    ]
    if len(categories) == 1:
        x_positions[0] = _LEFT + chart_width / 2
    for series_index, (name, values) in enumerate(usable):
        color = _COLORS[series_index % len(_COLORS)]
        points = []
        for index, value in enumerate(values[: len(categories)]):
            if value is None:
                points.append(None)
                continue
            x = x_positions[index]
            y = chart_bottom - chart_height * float(value) / maximum
            points.append((x, y))
            draw.ellipse((x - 5, y - 5, x + 5, y + 5), fill=color)
        for left, right in zip(points, points[1:]):
            if left is not None and right is not None:
                draw.line((left, right), fill=color, width=3)
    for x, label in zip(x_positions, categories, strict=True):
        draw.text((x, chart_bottom + 16), label, fill="#263238", font=_font(15), anchor="mt")
    _legend(draw, [name for name, _ in usable], _LEFT, _HEIGHT - 105)
    image.save(path, format="PNG", optimize=True)


def _median_map(
    rows: list[dict[str, Any]], metric: str
) -> dict[tuple[str, int | None, int | None], float]:
    values: dict[tuple[str, int | None, int | None], list[float]] = defaultdict(list)
    for row in rows:
        if (
            row["phase"] == "measurement"
            and row["metric"] == metric
            and row["status"] == "ok"
            and row["value"] is not None
        ):
            values[(row["approach"], row["tree_size"], row["amortization_count"])].append(
                float(row["value"])
            )
    return {key: statistics.median(items) for key, items in values.items()}


def generate_graphs(rows: list[dict[str, Any]], directory: Path) -> tuple[Path, ...]:
    """Write academic-style PNG comparisons from raw samples, never hand-entered data."""
    directory.mkdir(parents=True, exist_ok=True)
    outputs: list[Path] = []
    tree_sizes = sorted({int(row["tree_size"]) for row in rows if row["tree_size"] is not None})
    approaches = ["ecdsa_p256", "mldsa44", "standalone_mtc", "landmark_relative_mtc"]
    metrics = {
        "key": _median_map(rows, "public_key_size_bytes"),
        "signature": _median_map(rows, "signature_size_bytes"),
        "payload": _median_map(rows, "complete_authentication_payload_bytes"),
        "sign": _median_map(rows, "signing_time_ns"),
        "mtc_sign": _median_map(rows, "evidence_signing_time_ns"),
        "checkpoint_sign": _median_map(rows, "checkpoint_signing_time_ns"),
        "verify": _median_map(rows, "verification_time_ns"),
        "cold": _median_map(rows, "cold_verification_time_ns"),
        "warm": _median_map(rows, "warm_verification_time_ns"),
        "proof_size": _median_map(rows, "inclusion_proof_size_bytes"),
        "proof_gen": _median_map(rows, "proof_generation_time_ns"),
        "proof_verify": _median_map(rows, "proof_verification_time_ns"),
        "amortized_time": _median_map(rows, "amortized_verification_time_ns"),
        "amortized_payload": _median_map(rows, "amortized_authentication_payload_bytes"),
        "allocation": _median_map(rows, "landmark_allocation_time_ns"),
        "distribution": _median_map(rows, "landmark_distribution_preparation_time_ns"),
        "trusted_setup": _median_map(rows, "trusted_subtree_setup_time_ns"),
    }

    def bars(name: str, title: str, unit: str, metric: str, size: int) -> None:
        values = metrics[metric]
        series = [("median", [values.get((approach, size, None)) for approach in approaches])]
        path = directory / name
        _draw_bars(path, title, unit, approaches, series)
        if path.exists():
            outputs.append(path)

    if tree_sizes:
        largest = tree_sizes[-1]
        bars("public_key_sizes.png", "Public key material sizes", "bytes", "key", largest)
        bars("signature_sizes.png", "Authentication signature bytes", "bytes", "signature", largest)
        bars(
            "complete_payload_sizes.png",
            "Complete authentication payload",
            "bytes",
            "payload",
            largest,
        )
        signing = metrics["sign"]
        mtc_signing = metrics["mtc_sign"]
        _draw_bars(
            directory / "signing_times.png",
            "Authentication signing time",
            "nanoseconds",
            [
                "ecdsa_p256",
                "mldsa44",
                "standalone_mtc_evidence",
                "standalone_mtc_checkpoint",
            ],
            [
                (
                    "median",
                    [
                        signing.get(("ecdsa_p256", largest, None)),
                        signing.get(("mldsa44", largest, None)),
                        mtc_signing.get(("standalone_mtc", largest, None)),
                        metrics["checkpoint_sign"].get(("standalone_mtc", largest, None)),
                    ],
                )
            ],
        )
        outputs.append(directory / "signing_times.png")

        verification_series = []
        for approach in approaches:
            metric = "cold" if approach == "landmark_relative_mtc" else "verify"
            verification_series.append(
                (approach, [metrics[metric].get((approach, size, None)) for size in tree_sizes])
            )
        _draw_lines(
            directory / "verification_times_by_tree_size.png",
            "Verification time by Merkle tree size",
            "nanoseconds",
            [str(size) for size in tree_sizes],
            verification_series,
        )
        outputs.append(directory / "verification_times_by_tree_size.png")

        for metric, filename, title, unit in (
            (
                "proof_size",
                "inclusion_proof_sizes.png",
                "Merkle inclusion proof size",
                "path hash bytes",
            ),
            (
                "proof_gen",
                "proof_generation_times.png",
                "Merkle proof generation time",
                "nanoseconds",
            ),
            (
                "proof_verify",
                "proof_verification_times.png",
                "Merkle proof verification time",
                "nanoseconds",
            ),
        ):
            _draw_lines(
                directory / filename,
                title,
                unit,
                [str(size) for size in tree_sizes],
                [
                    (
                        "median",
                        [metrics[metric].get(("merkle_tree", size, None)) for size in tree_sizes],
                    )
                ],
            )
            outputs.append(directory / filename)

        _draw_lines(
            directory / "landmark_cold_warm_times.png",
            "Landmark relative verification: cold and warm",
            "nanoseconds",
            [str(size) for size in tree_sizes],
            [
                (
                    "cold setup plus verification",
                    [
                        metrics["cold"].get(("landmark_relative_mtc", size, None))
                        for size in tree_sizes
                    ],
                ),
                (
                    "warm verification",
                    [
                        metrics["warm"].get(("landmark_relative_mtc", size, None))
                        for size in tree_sizes
                    ],
                ),
            ],
        )
        outputs.append(directory / "landmark_cold_warm_times.png")

        _draw_lines(
            directory / "landmark_setup_times.png",
            "Landmark allocation and trusted-subtree setup costs",
            "nanoseconds",
            [str(size) for size in tree_sizes],
            [
                (
                    "allocation",
                    [
                        metrics["allocation"].get(("landmark_relative_mtc", size, None))
                        for size in tree_sizes
                    ],
                ),
                (
                    "subtree/proof preparation",
                    [
                        metrics["distribution"].get(("landmark_relative_mtc", size, None))
                        for size in tree_sizes
                    ],
                ),
                (
                    "trusted client setup",
                    [
                        metrics["trusted_setup"].get(("landmark_relative_mtc", size, None))
                        for size in tree_sizes
                    ],
                ),
            ],
        )
        outputs.append(directory / "landmark_setup_times.png")

        counts = sorted(
            {
                key[2]
                for key in metrics["amortized_time"]
                if key[0] == "landmark_relative_mtc" and key[2] is not None
            }
        )
        _draw_lines(
            directory / "landmark_amortization_time.png",
            "Amortized landmark verification cost",
            "nanoseconds per verification",
            [str(count) for count in counts],
            [
                (
                    "median estimate",
                    [
                        metrics["amortized_time"].get(("landmark_relative_mtc", largest, count))
                        for count in counts
                    ],
                )
            ],
        )
        outputs.append(directory / "landmark_amortization_time.png")
        _draw_lines(
            directory / "landmark_amortization_payload.png",
            "Amortized landmark evidence and setup bytes",
            "bytes per verification",
            [str(count) for count in counts],
            [
                (
                    "evidence plus setup share",
                    [
                        metrics["amortized_payload"].get(("landmark_relative_mtc", largest, count))
                        for count in counts
                    ],
                )
            ],
        )
        outputs.append(directory / "landmark_amortization_payload.png")

    return tuple(path for path in outputs if path.exists())
