"""Output of the HTTP commands for a target that never responded.

HTTPAnalyzer reports NaN latency for such a target, and a NaN standard deviation
for a single response. These tests stub only the engines and run the real
analyzer and exporters, so they receive a real NaN.
"""

import csv
import json
import math
import re
from unittest.mock import AsyncMock, MagicMock, patch

import openpyxl
import pytest
from click.testing import CliRunner

from net_benchmark.cli import cli
from net_benchmark.http_bench.analysis import HTTPAnalyzer, TargetStats
from net_benchmark.http_bench.core import HTTPProtocol, HTTPResult, QueryStatus
from net_benchmark.http_bench.load_test import LoadTestMode, _summarize, _TimedResult
from net_benchmark.http_bench.load_test_exporters import LoadTestPDFExporter

HTTP = "net_benchmark.http_bench"
DEAD = "https://dead.example"
LIVE = "https://live.example"
FIELDS = ["p95_latency", "p99_latency", "jitter", "consistency_score"]


def request(target, status=QueryStatus.SUCCESS, code=200, total_ms=20.0):
    return HTTPResult(
        target=target,
        method="GET",
        start_time=1000.0,
        end_time=1000.0 + total_ms / 1000,
        total_ms=total_ms,
        status=status,
        iteration=1,
        http_status_code=code,
        protocol=HTTPProtocol.HTTP2,
        error_message=None if code else "Request timeout",
    )


def dead(target=DEAD):
    """A request that got no response, so it has no status code."""
    return request(target, QueryStatus.TIMEOUT, None, 5000.0)


def strict_json(text):
    """Parse JSON, rejecting the NaN and Infinity that json.loads accepts."""

    def reject(constant):
        raise ValueError(f"not valid JSON: {constant}")

    return json.loads(text, parse_constant=reject)


def assert_no_nan(text):
    assert not re.search(r"\bnan", text, re.IGNORECASE), text


# Analyzer
def test_target_statistics_without_a_response():
    stats = {
        s.target: s
        for s in HTTPAnalyzer([dead(), request(LIVE)]).get_target_statistics()
    }
    assert all(math.isnan(getattr(stats[DEAD], field)) for field in FIELDS)
    assert [getattr(stats[LIVE], field) for field in FIELDS] == [20.0, 20.0, 0.0, 100.0]


def test_unexpected_status_is_still_measured():
    (stats,) = HTTPAnalyzer(
        [request(DEAD, QueryStatus.UNKNOWN_ERROR, 503)]
    ).get_target_statistics()
    assert [getattr(stats, field) for field in FIELDS] == [20.0, 20.0, 0.0, 100.0]


# http benchmark
def run_benchmark(results, tmp_path, *extra):
    targets = ",".join(dict.fromkeys(r.target for r in results))
    with (
        patch(f"{HTTP}.cli.HTTPBenchmarkEngine.run_benchmark", return_value=results),
        patch(f"{HTTP}.cli.HTTPBenchmarkEngine.close", AsyncMock()),
    ):
        return CliRunner().invoke(
            cli,
            ["http", "benchmark", "--targets", targets, "--output", str(tmp_path)]
            + list(extra),
        )


def test_benchmark_exports(tmp_path):
    result = run_benchmark(
        [dead(), request(LIVE)], tmp_path, "--formats", "csv,excel", "--json"
    )
    assert result.exit_code == 0, result.output
    assert_no_nan(result.output)

    (json_file,) = tmp_path.glob("*.json")
    data = strict_json(json_file.read_text(encoding="utf-8"))
    rows = {row["target"]: row for row in data["target_stats"]}
    assert [rows[DEAD][field] for field in FIELDS] == [None] * 4
    assert [rows[LIVE][field] for field in FIELDS] == [20.0, 20.0, 0.0, 100.0]

    columns = ["p95_latency_ms", "p99_latency_ms", "jitter_ms", "consistency_score"]
    (csv_file,) = [p for p in tmp_path.glob("*.csv") if "summary" in p.name]
    with csv_file.open(encoding="utf-8", newline="") as f:
        rows = {row["target"]: row for row in csv.DictReader(f)}
    assert [rows[DEAD][column] for column in columns] == [""] * 4
    assert [float(rows[LIVE][column]) for column in columns] == [20, 20, 0, 100]

    (excel_file,) = tmp_path.glob("*.xlsx")
    (sheet,) = [
        s
        for s in openpyxl.load_workbook(excel_file)
        if "Consistency" in [cell.value for cell in s[1]]
    ]
    header, *values = sheet.iter_rows(values_only=True)
    rows = {row[0]: dict(zip(header, row)) for row in values}
    columns = ["P95 (ms)", "P99 (ms)", "Jitter", "Consistency"]
    assert [rows[DEAD][column] for column in columns] == [None] * 4
    assert [rows[LIVE][column] for column in columns] == [20, 20, 0, 100]


@pytest.mark.parametrize(
    "threshold",
    ["p95_latency<500", "p99_latency>0", "jitter<=5", "consistency_score>=0"],
)
def test_threshold_still_fails_without_a_response(tmp_path, threshold):
    """The metric is refused with its reason, never compared with NaN."""
    result = run_benchmark([dead()], tmp_path, "--threshold", threshold)
    assert result.exit_code == 1, result.output
    assert "is undefined: the run had no successful" in result.output
    assert_no_nan(result.output)


# http compare
def test_compare_json_with_one_dead_target(tmp_path):
    output_file = tmp_path / "compare.json"
    with (
        patch(
            f"{HTTP}.cli.HTTPBenchmarkEngine.run_benchmark",
            return_value=[dead(), request(LIVE)],
        ),
        patch(f"{HTTP}.cli.HTTPBenchmarkEngine.close", AsyncMock()),
    ):
        result = CliRunner().invoke(
            cli, ["http", "compare", DEAD, LIVE, "--output", str(output_file)]
        )
    assert result.exit_code == 0, result.output
    assert_no_nan(result.output)
    assert f"Fastest: {LIVE} (20.0 ms)" in result.output

    rows = strict_json(output_file.read_text(encoding="utf-8"))["comparison"]
    assert {row["target"]: row["avg_latency_ms"] for row in rows} == {
        DEAD: None,
        LIVE: 20.0,
    }


# http load-test
def summarize(results, offsets=None, **kwargs):
    """``offsets``: when each result completed, in seconds; default one a second."""
    offsets = offsets or [float(i) for i in range(len(results))]
    return _summarize(
        mode=LoadTestMode.THROUGHPUT,
        target=results[0].target,
        duration_s=2.0,
        timed_results=[
            _TimedResult(r, at) for r, at in zip(results, offsets, strict=True)
        ],
        target_rps=None,
        connections_opened=1,
        **kwargs,
    )


def run_load_test(results, tmp_path, *extra, offsets=None):
    """Run `http load-test`; the stub engine reports each interval it made."""
    summary = summarize(results, offsets)

    def make_engine(*args, on_interval=None, **kwargs):
        async def run_throughput(*args, **kwargs):
            for interval in summary.intervals if on_interval else []:
                on_interval(interval)
            return summary

        return MagicMock(run_throughput=run_throughput, close=AsyncMock())

    http_engine = MagicMock(close=AsyncMock())
    with (
        patch(f"{HTTP}.distributed.LoadTestEngine", side_effect=make_engine),
        patch(f"{HTTP}.distributed.HTTPBenchmarkEngine", return_value=http_engine),
    ):
        result = CliRunner().invoke(
            cli,
            ["http", "load-test", "--targets", results[0].target]
            + ["--mode", "throughput", "--duration", "2"]
            + ["--output", str(tmp_path), *extra],
        )
    assert result.exit_code == 0, result.output
    return result.output


def test_load_test_screen(tmp_path):
    output = run_load_test([dead(), dead()], tmp_path, "--formats", "csv", "--live")

    assert_no_nan(output)
    for label in ("Median latency:   ", "P95 latency:      ", "P99 latency:      "):
        assert f"{label}N/A" in output
    assert output.count("avg=      N/A p95=      N/A wait=") == 2


def test_load_test_screen_with_responses(tmp_path):
    output = run_load_test([request(LIVE)], tmp_path, "--formats", "csv", "--live")

    for label in ("Median latency:   ", "P95 latency:      ", "P99 latency:      "):
        assert f"{label}20.0 ms" in output
    assert "avg=   20.0ms p95=   20.0ms wait=" in output


def test_load_test_exports(tmp_path):
    # Second 0 has no response, second 1 has one.
    run_load_test([dead(), request(DEAD)], tmp_path, "--formats", "csv,excel,json")

    (json_file,) = tmp_path.glob("*.json")
    (target,) = strict_json(json_file.read_text(encoding="utf-8"))["targets"]
    p95 = [interval["stats"]["p95_latency"] for interval in target["intervals"]]
    assert p95 == [None, 20.0]
    assert target["stats"]["p95_latency"] == 20.0

    (csv_file,) = [
        p for p in tmp_path.glob("*.csv") if p.name.endswith("_timeline.csv")
    ]
    with csv_file.open(encoding="utf-8", newline="") as f:
        assert [row["p95_latency_ms"] for row in csv.DictReader(f)] == ["", "20.0"]


def test_load_test_pdf_row():
    page = LoadTestPDFExporter._generate_html([summarize([dead()])], {})
    assert_no_nan(re.sub(r"base64,[^\"']+", "", page))
    assert "<td>N/A</td><td>N/A</td><td>N/A</td><td>" in page


def test_json_bundle_of_a_dead_worker_can_be_merged(tmp_path):
    """merge-load-test accepts the JSON export, so its nulls must load again."""
    nodes = []
    for name, results in {"a": [dead(LIVE)], "b": [request(LIVE)]}.items():
        folder = tmp_path / name
        run_load_test(results, folder, "--formats", "json")
        (node,) = folder.glob("*.json")
        nodes.append(str(node))

    merged = tmp_path / "merged"
    result = CliRunner().invoke(
        cli,
        ["http", "merge-load-test", *nodes, "-o", str(merged)]
        + ["--formats", "csv,excel,json"],
    )
    assert result.exit_code == 0, result.output
    assert_no_nan(result.output)
    assert "Responded:        1" in result.output
    assert list(merged.glob("*.json"))
    for path in merged.glob("*.json"):
        strict_json(path.read_text(encoding="utf-8"))


# http load-test --emit-summary
def emit_summary(tmp_path, destination):
    """Second 0 has two requests, second 1 a single one, so no deviation."""
    results = [request(LIVE), request(LIVE, total_ms=40.0), request(LIVE)]
    return run_load_test(
        results,
        tmp_path / "unused",
        *["--formats", "", "--emit-summary", str(destination), "--quiet"],
        offsets=[0.2, 0.6, 1.2],
    )


def deviations(summaries):
    (summary,) = summaries
    return [interval["stats"]["std_latency"] for interval in summary["intervals"]]


def test_emit_summary_to_stdout_is_one_line_of_valid_json(tmp_path, monkeypatch):
    monkeypatch.setenv("NO_BANNER", "1")
    output = emit_summary(tmp_path, "-")
    assert output.endswith("\n") and output.count("\n") == 1
    assert deviations(strict_json(output)) == [pytest.approx(14.142, abs=1e-3), None]


def test_emit_summary_file_is_valid_json_and_can_be_merged(tmp_path):
    """Also with the file of an earlier version, which holds NaN."""
    new, old = tmp_path / "new.json", tmp_path / "old.json"
    emit_summary(tmp_path, new)
    text = new.read_text(encoding="utf-8")
    assert "\n" not in text
    payload = strict_json(text)
    assert deviations(payload) == [pytest.approx(14.142, abs=1e-3), None]

    payload[0]["intervals"][1]["stats"]["std_latency"] = math.nan
    old.write_text(json.dumps(payload), encoding="utf-8")
    assert "NaN" in old.read_text(encoding="utf-8")

    for nodes in ([new], [old], [new, old]):
        merged = tmp_path / "-".join(node.stem for node in nodes)
        result = CliRunner().invoke(
            cli,
            ["http", "merge-load-test", *map(str, nodes), "-o", str(merged)]
            + ["--formats", "json"],
        )
        assert result.exit_code == 0, result.output
        assert_no_nan(result.output)
        (json_file,) = merged.glob("*.json")
        (target,) = strict_json(json_file.read_text(encoding="utf-8"))["targets"]
        assert target["stats"]["total_requests"] == 3 * len(nodes)


def test_from_dict_reads_null_as_nan():
    (stats,) = HTTPAnalyzer([dead()]).get_target_statistics()
    payload = {**vars(stats), "latency_histogram": None}
    payload.update(dict.fromkeys(FIELDS))
    restored = TargetStats.from_dict(payload)
    assert all(math.isnan(getattr(restored, field)) for field in FIELDS)
    # An optional field keeps its None.
    assert restored.cert_expiry_days_min is None
    assert restored.latency_histogram is None
