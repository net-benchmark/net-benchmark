"""--- 0.6.3: output of `ssl check` for a target that gave nothing to measure.

SSLAnalyzer reports NaN for a rate or a timing without data. These tests stub
only the engine and run the real analyzer and exporters, so a real NaN reaches
every export format and the terminal.
"""

from __future__ import annotations

import csv
import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List

import openpyxl
import pytest
from click.testing import CliRunner, Result

from net_benchmark.ssl_check import exporters
from net_benchmark.ssl_check.analysis import SSLAnalyzer
from net_benchmark.ssl_check.cli import ssl
from net_benchmark.ssl_check.core import SSLResult
from net_benchmark.ssl_check.exporters import SSLPDFExporter, build_provenance

from .test_cli import make_cli_result

LIVE = "live.test:443"
DEAD = "dead.test:443"
# Not a rate or a timing: a count, or the outcome of the check itself.
DEFINED_WITHOUT_DATA = {
    "port",
    "total_checks",
    "measured_checks",
    "successful_checks",
    "success_rate",
    "certificates_observed",
    "chains_observed",
    "latency_overflow_count",
}


def live() -> SSLResult:
    """Answered, with enough samples for percentiles."""
    result = make_cli_result(host="live.test")
    result.dns_ms, result.tcp_connect_ms, result.starttls_ms = 1.0, 2.0, 3.0
    result.handshake_samples_ms = [12.0] * 5
    result.handshake_bytes_sent, result.handshake_bytes_received = 1000, 3000
    result.forward_secrecy = True
    assert result.certificate is not None
    result.certificate.signature_hash = "sha256"
    result.certificate.self_signed = False
    return result


def dead() -> SSLResult:
    return make_cli_result(host="dead.test", measured=False)


def strict_json(text: str) -> Any:
    """Parse JSON, rejecting the NaN and Infinity that json.loads accepts."""

    def reject(constant: str) -> None:
        raise ValueError(f"not valid JSON: {constant}")

    return json.loads(text, parse_constant=reject)


def run(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    results: List[SSLResult],
    *extra: str,
) -> Result:
    async def _check(self: Any, targets: Any) -> List[SSLResult]:
        return results

    monkeypatch.setattr(
        "net_benchmark.ssl_check.core.SSLCheckEngine.check_targets", _check
    )
    args = ["check", "--targets", "live.test,dead.test", "--output", str(tmp_path)]
    result = CliRunner().invoke(ssl, [*args, *extra])
    assert result.exit_code == 0, result.output
    assert not re.search(r"\bnan\b", result.output, re.IGNORECASE), result.output
    return result


def summary_lines(output: str) -> Dict[str, str]:
    """`Weak keys: 0` lines of the summary box, by label."""
    found = re.findall(r"([A-Z][A-Za-z ]+):\s+(N/A|\d+)", output)
    return dict(found)


def test_every_unmeasured_field_is_nan_and_no_measured_one() -> None:
    """Compared field by field, so a new metric cannot be forgotten."""
    stats = {s.target: s for s in SSLAnalyzer([live(), dead()]).get_target_statistics()}
    numbers = {
        target: {
            name: value
            for name, value in s.to_dict().items()
            if isinstance(value, (int, float)) and not isinstance(value, bool)
        }
        for target, s in stats.items()
    }
    defined = {name for name, value in numbers[DEAD].items() if not math.isnan(value)}
    assert defined == DEFINED_WITHOUT_DATA
    assert not any(math.isnan(value) for value in numbers[LIVE].values())


def test_csv_and_json(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    run(monkeypatch, tmp_path, [live(), dead()], "--formats", "csv", "--json")
    names = ["weak_key_rate", "avg_latency", "p95_latency", "avg_handshake_bytes"]

    (csv_file,) = tmp_path.glob("*_summary.csv")
    with csv_file.open(encoding="utf-8", newline="") as f:
        rows = {row["target"]: row for row in csv.DictReader(f)}
    assert [rows[DEAD][name] for name in names] == [""] * 4
    assert [float(rows[LIVE][name]) for name in names] == [0.0, 12.0, 12.0, 4000.0]
    assert float(rows[DEAD]["success_rate"]) == 0.0

    (json_file,) = tmp_path.glob("*.json")
    data = strict_json(json_file.read_text(encoding="utf-8"))
    targets = {row["target"]: row for row in data["targets"]}
    assert [targets[DEAD][name] for name in names] == [None] * 4
    assert [targets[LIVE][name] for name in names] == [0.0, 12.0, 12.0, 4000.0]


@pytest.mark.parametrize("results", [[live(), dead()], [dead()]], ids=["one", "all"])
def test_excel_with_charts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, results: List[SSLResult]
) -> None:
    run(monkeypatch, tmp_path, results, "--formats", "excel", "--include-charts")
    (excel_file,) = tmp_path.glob("*.xlsx")
    header, *values = openpyxl.load_workbook(excel_file)["Summary"].values
    rows = {row[0]: dict(zip(header, row)) for row in values}
    columns = [
        "Handshake avg ms",
        "Handshake p95 ms",
        "TLS 1.3 %",
        "Deprecated TLS %",
        "Forward secrecy %",
        "Hostname match %",
        "Handshake bytes",
    ]
    assert [rows[DEAD][column] for column in columns] == [None] * 7
    if LIVE in rows:
        expected = [12, 12, 100, 0, 100, 100, 4000]
        assert [rows[LIVE][column] for column in columns] == expected


def test_chart_leaves_out_a_target_without_timings(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    untimed = live()
    untimed.host, untimed.handshake_ms, untimed.handshake_samples_ms = (
        "b.test",
        None,
        [],
    )
    drawn: Dict[str, List[str]] = {}
    real = exporters.generate_bar_chart

    def spy(names: List[str], values: List[float], *args: Any, **kwargs: Any) -> str:
        drawn[args[1]] = names
        assert all(math.isfinite(value) for value in values)
        return real(names, values, *args, **kwargs)

    monkeypatch.setattr(exporters, "generate_bar_chart", spy)
    results = [live(), untimed]
    run(monkeypatch, tmp_path, results, "--formats", "excel", "--include-charts")
    assert drawn["Mean TLS handshake time"] == [LIVE]


def test_pdf_shows_not_available() -> None:
    results = [live(), dead()]
    html = SSLPDFExporter._generate_html(
        results, SSLAnalyzer(results), build_provenance()
    )
    rows = {
        cells[0]: cells
        for row in re.findall(r"<tr>(.*?)</tr>", html, re.DOTALL)
        if len(cells := re.findall(r"<td[^>]*>(.*?)</td>", row)) == 7
    }
    # Target, measured, mean, P95, days left, alert, TLS 1.3
    assert [rows[DEAD][i] for i in (2, 3, 6)] == ["N/A", "N/A", "N/A"]
    assert [rows[LIVE][i] for i in (2, 3, 6)] == ["12.0", "12.0", "100%"]


def test_withheld_percentile_is_empty_too(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The default single handshake is below --min-samples."""
    single = live()
    single.handshake_samples_ms = [12.0]
    single.handshake_samples_refused = True
    run(monkeypatch, tmp_path, [single], "--formats", "csv", "--json")
    (json_file,) = tmp_path.glob("*.json")
    (target,) = strict_json(json_file.read_text(encoding="utf-8"))["targets"]
    assert target["p95_latency"] is None
    assert target["avg_latency"] == 12.0
    (csv_file,) = tmp_path.glob("*_summary.csv")
    with csv_file.open(encoding="utf-8", newline="") as f:
        (row,) = csv.DictReader(f)
    assert (row["p95_latency"], float(row["avg_latency"])) == ("", 12.0)


def test_terminal_summary(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    labels = ["Deprecated TLS", "Weak keys", "Expired certs", "Hostname mismatch"]
    output = run(monkeypatch, tmp_path, [dead()], "--formats", "").output
    lines = summary_lines(output)
    assert [lines[label] for label in labels] == ["N/A"] * 4
    assert lines["Soonest expiry"] == "N/A"

    output = run(monkeypatch, tmp_path, [live(), dead()], "--formats", "").output
    lines = summary_lines(output)
    assert [lines[label] for label in labels] == ["0"] * 4


def test_overall_counts_are_null_when_nothing_was_assessed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The JSON file and the screen agree: null and N/A, or the same number."""
    labels = {
        "deprecated_tls_targets": "Deprecated TLS",
        "weak_key_targets": "Weak keys",
        "expired_targets": "Expired certs",
        "hostname_mismatch_targets": "Hostname mismatch",
    }
    for name, results, expected in (
        ("dead", [dead()], None),
        ("mixed", [live(), dead()], 0),
    ):
        folder = tmp_path / name
        output = run(monkeypatch, folder, results, "--formats", "csv", "--json").output
        (json_file,) = folder.glob("*.json")
        overall = strict_json(json_file.read_text(encoding="utf-8"))["overall"]
        assert {overall[key] for key in labels} == {expected}
        shown = {summary_lines(output)[label] for label in labels.values()}
        assert shown == {"N/A" if expected is None else "0"}


@pytest.mark.parametrize(
    "error, cells", [("unreachable", ("", "")), (None, (0, False))]
)
def test_failed_deep_probes_leave_their_csv_cells_empty(error: Any, cells: Any) -> None:
    from net_benchmark.ssl_check.deep_introspection import (
        DeepIntrospectionResult,
        NamedGroupsResult,
        TLS13CipherResult,
    )
    from net_benchmark.ssl_check.exporters import _raw_rows

    result = live()
    result.deep_introspection = DeepIntrospectionResult(
        attempted=True,
        named_groups=NamedGroupsResult(attempted=True, error=error),
        tls13_ciphers=TLS13CipherResult(attempted=True, error=error),
    )
    (row,) = _raw_rows([result])
    names = ("negotiable_tls13_cipher_count", "post_quantum_group_negotiable")
    assert tuple("" if row[n] is None else row[n] for n in names) == cells
