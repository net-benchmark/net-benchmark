import json
import math
from typing import Any, Callable, Optional

from tqdm import tqdm

from net_benchmark.utils.messages import info


def create_progress_bar(total: int, desc: str) -> Any:
    return tqdm(
        total=total, desc=info(desc), bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt}"
    )


def format_latency(
    value: Optional[float], width: int = 0, unit: str = " ms", decimals: int = 2
) -> str:
    """--- 0.6.3: format a latency for display, or "N/A" when there is none.

    The analyzers report NaN for a target with no successful query. ``width`` is
    the minimum total width, unit included, so "N/A" lines up with real values.
    Pass ``unit=""`` where the unit is already in a column header.
    """
    if value is None or not math.isfinite(value):
        return "N/A".rjust(width)
    return f"{value:.{decimals}f}{unit}".rjust(width)


def _null_non_finite(value: Any) -> Any:
    """--- 0.6.3: copy of ``value`` with every NaN or infinite float as None."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {key: _null_non_finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_null_non_finite(item) for item in value]
    return value


def to_json(data: Any, default: Optional[Callable[[Any], Any]] = None) -> str:
    """--- 0.6.3: serialize an export as valid JSON, with null for missing numbers.

    json.dump() writes NaN and Infinity as bare words, which are not JSON and
    which strict parsers reject. ``default`` is json.dumps()' own argument, for
    objects it cannot serialize.
    """
    return json.dumps(
        _null_non_finite(data), indent=2, allow_nan=False, default=default
    )
