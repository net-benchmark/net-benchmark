import math
from typing import Any, Optional

from tqdm import tqdm

from net_benchmark.utils.messages import info


def create_progress_bar(total: int, desc: str) -> Any:
    return tqdm(
        total=total, desc=info(desc), bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}"
    )


def format_latency(value: Optional[float], width: int = 0, unit: str = " ms") -> str:
    """--- 0.6.3: format a latency for display, or "N/A" when there is none.

    The analyzers report NaN for a target with no successful query. ``width`` is
    the minimum total width, unit included, so "N/A" lines up with real values.
    Pass ``unit=""`` where the unit is already in a column header.
    """
    if value is None or not math.isfinite(value):
        return "N/A".rjust(width)
    return f"{value:.2f}{unit}".rjust(width)
