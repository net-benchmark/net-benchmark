"""Output of the DNS commands for a resolver with no successful query.

BenchmarkAnalyzer reports NaN latency for such a resolver. These tests stub only
the network call and run the real analyzer, so the commands receive a real NaN.
"""

import csv
import json
import re
from types import SimpleNamespace
from unittest.mock import patch

import openpyxl
import pytest
from click.testing import CliRunner

from net_benchmark.cli import cli
from net_benchmark.dns_benchmark.core import DNSQueryResult, QueryStatus
from net_benchmark.utils.helpers import format_latency, to_json

CLI = "net_benchmark.dns_benchmark.cli"
DEAD = "192.0.2.1"
DEAD_2 = "192.0.2.2"
LIVE = "192.0.2.3"


def query(ip, latency_ms, status):
    return DNSQueryResult(
        resolver_ip=ip,
        resolver_name=ip,
        domain="example.com",
        record_type="A",
        start_time=1000.0,
        end_time=1000.0 + latency_ms / 1000,
        latency_ms=latency_ms,
        status=status,
        answers=["192.0.2.9"] if status == QueryStatus.SUCCESS else [],
        ttl=60 if status == QueryStatus.SUCCESS else None,
        error_message=None if status == QueryStatus.SUCCESS else status.value,
    )


def dead(ip=DEAD):
    return query(ip, 1000.0, QueryStatus.TIMEOUT)


def live(latency_ms=20.0):
    return query(LIVE, latency_ms, QueryStatus.SUCCESS)


def run(args, results):
    """Run a DNS command with the network call stubbed; return plain output."""
    with patch(f"{CLI}.DNSQueryEngine.run_benchmark", return_value=results):
        result = CliRunner().invoke(cli, ["dns", *args])
    assert result.exit_code == 0, result.output
    return re.sub(r"\x1b\[[0-9;]*m", "", result.output)


def assert_no_nan(text):
    assert not re.search(r"\bnan\b", text, re.IGNORECASE), text


def strict_json(text):
    """Parse JSON, rejecting the NaN and Infinity that json.loads accepts."""

    def reject(constant):
        raise ValueError(f"not valid JSON: {constant}")

    return json.loads(text, parse_constant=reject)


# Shared helpers
@pytest.mark.parametrize(
    "value, kwargs, expected",
    [
        (12.345, {}, "12.35 ms"),
        (0.0, {}, "0.00 ms"),
        (12.345, {"width": 9}, " 12.35 ms"),
        (12345.678, {"width": 9}, "12345.68 ms"),
        (12.345, {"unit": ""}, "12.35"),
        (12.345, {"unit": "", "decimals": 1}, "12.3"),
        (float("nan"), {}, "N/A"),
        (float("nan"), {"width": 9}, "      N/A"),
        (float("nan"), {"unit": ""}, "N/A"),
        (float("inf"), {}, "N/A"),
        (None, {}, "N/A"),
    ],
)
def test_format_latency(value, kwargs, expected):
    assert format_latency(value, **kwargs) == expected


def test_to_json_writes_null_for_non_finite():
    data = {
        "nan": float("nan"),
        "rows": [{"inf": float("inf")}, (float("-inf"), 1.5)],
        "kept": [0.0, 0, True, None, "NaN"],
    }
    assert strict_json(to_json(data)) == {
        "nan": None,
        "rows": [{"inf": None}, [None, 1.5]],
        "kept": [0.0, 0, True, None, "NaN"],
    }
    # The caller's data is not modified.
    assert data["nan"] != data["nan"]


def test_to_json_indents_unless_told_not_to():
    data = {"nan": float("nan"), "rows": [1, 2]}
    assert to_json(data) == json.dumps({"nan": None, "rows": [1, 2]}, indent=2)
    assert to_json(data, indent=None) == '{"nan": null, "rows": [1, 2]}'


# Monitoring
class FakeClock:
    """Time moves only when the command sleeps, so the check count is exact."""

    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def run_monitoring(results, log_file):
    clock = FakeClock()
    with patch(f"{CLI}.time", SimpleNamespace(time=clock.time, sleep=clock.sleep)):
        return run(
            [
                "monitoring",
                *("--resolvers", f"{DEAD},{LIVE}"),
                *("--domains", "example.com"),
                *("--interval", "2"),
                *("--duration", "2"),
                *("--alert-latency", "150"),
                *("--alert-failure-rate", "10"),
                *("--output", str(log_file)),
            ],
            results,
        )


def test_monitoring_no_successful_query(tmp_path):
    log_file = tmp_path / "dns.log"
    output = run_monitoring([dead()], log_file)
    log = log_file.read_text(encoding="utf-8")

    assert_no_nan(output)
    assert_no_nan(log)
    # Checks at t=0 and t=2.
    assert output.count(f"  {DEAD:<20} 🔴       N/A  🔴   0.0%\n") == 2
    assert log.count(f"] {DEAD}: N/A, 0.0% success\n") == 2

    alert = f"⚠️  {DEAD}: High failure rate (100.0%)"
    assert output.count(alert) == 2
    assert log.count(f"ALERT: {alert}") == 2
    assert "High latency" not in output


def test_monitoring_one_failed_one_answering(tmp_path):
    log_file = tmp_path / "dns.log"
    output = run_monitoring([dead(), live(200.0)], log_file)
    log = log_file.read_text(encoding="utf-8")

    assert_no_nan(output)
    assert_no_nan(log)
    assert f"  {DEAD:<20} 🔴       N/A  🔴   0.0%\n" in output
    assert f"  {LIVE:<20} 🔴 200.00 ms  🟢 100.0%\n" in output
    assert f"] {LIVE}: 200.00 ms, 100.0% success\n" in log
    assert f"{DEAD}: High failure rate (100.0%)" in output
    assert f"{LIVE}: High latency (200.00 ms)" in output
    assert f"{DEAD}: High latency" not in output


# Compare
def run_compare(resolvers, results, output_file):
    return run(
        ["compare", *resolvers, "-d", "example.com", "-o", str(output_file)], results
    )


def test_compare_all_failed(tmp_path):
    output_file = tmp_path / "cmp.json"
    output = run_compare([DEAD, DEAD_2], [dead(), dead(DEAD_2)], output_file)

    assert_no_nan(output)
    for ip in (DEAD, DEAD_2):
        assert re.search(rf"^{re.escape(ip)} +N/A +0\.0% +0/1$", output, re.MULTILINE)
    assert output.count("No resolver answered any query") == 1
    assert "Fastest" not in output
    assert "Most Reliable" not in output

    rows = strict_json(output_file.read_text(encoding="utf-8"))["comparison"]
    assert [row["resolver"] for row in rows] == [DEAD, DEAD_2]
    for row in rows:
        assert row["avg_latency_ms"] is None
        assert row["median_latency_ms"] is None
        assert row["success_rate"] == 0.0


def test_compare_one_failed_one_answering(tmp_path):
    output_file = tmp_path / "cmp.json"
    output = run_compare([DEAD, LIVE], [dead(), live()], output_file)

    assert_no_nan(output)
    assert re.search(rf"^{re.escape(DEAD)} +N/A +0\.0% +0/1$", output, re.MULTILINE)
    assert f"Fastest: {LIVE} (20.00 ms)" in output
    assert f"Most Reliable: {LIVE} (100.0%)" in output
    assert "No resolver answered any query" not in output

    data = strict_json(output_file.read_text(encoding="utf-8"))
    latency = {row["resolver"]: row["avg_latency_ms"] for row in data["comparison"]}
    assert latency == {DEAD: None, LIVE: 20.0}


# Top
def run_top(results, output_file, metric="latency"):
    resolvers = [{"name": r.resolver_name, "ip": r.resolver_ip} for r in results]
    with patch(f"{CLI}.ResolverManager.get_all_resolvers", return_value=resolvers):
        return run(
            ["top", "-d", "example.com", "-m", metric, "-o", str(output_file)], results
        )


TOP_CASES = pytest.mark.parametrize(
    "results, expected",
    [
        ([dead(), dead(DEAD_2)], [(DEAD, None), (DEAD_2, None)]),
        ([dead(), live()], [(LIVE, 20.0), (DEAD, None)]),
    ],
    ids=["all-failed", "one-failed-one-answering"],
)


@TOP_CASES
@pytest.mark.parametrize("metric", ["latency", "success", "reliability"])
def test_top_screen_and_json(tmp_path, results, expected, metric):
    output_file = tmp_path / "top.json"
    output = run_top(results, output_file, metric)

    assert_no_nan(output)
    shown = re.findall(r"Avg Latency: (.+)", output)
    assert shown == [format_latency(latency) for _, latency in expected]

    rows = strict_json(output_file.read_text(encoding="utf-8"))["top_resolvers"]
    assert [(row["name"], row["avg_latency_ms"]) for row in rows] == expected


@TOP_CASES
def test_top_csv(tmp_path, results, expected):
    output_file = tmp_path / "top.csv"
    run_top(results, output_file)

    with output_file.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    assert [(row["Resolver"], row["Avg Latency (ms)"]) for row in rows] == [
        (name, format_latency(latency, unit="")) for name, latency in expected
    ]


@TOP_CASES
def test_top_txt(tmp_path, results, expected):
    output_file = tmp_path / "top.txt"
    run_top(results, output_file)

    text = output_file.read_text(encoding="utf-8")
    assert_no_nan(text)
    shown = re.findall(r"Avg Latency: (.+)", text)
    assert shown == [format_latency(latency) for _, latency in expected]


# Benchmark
def run_benchmark(results, output_dir, fmt, *extra):
    resolvers = ",".join(dict.fromkeys(r.resolver_ip for r in results))
    return run(
        ["benchmark", "-r", resolvers, "-d", "example.com", "-f", fmt]
        + ["-o", str(output_dir), *extra],
        results,
    )


BENCHMARK_CASES = pytest.mark.parametrize(
    "results, expected",
    [
        ([dead(), dead(DEAD_2)], {DEAD: None, DEAD_2: None}),
        ([dead(), live()], {DEAD: None, LIVE: 20.0}),
    ],
    ids=["all-failed", "one-failed-one-answering"],
)


@BENCHMARK_CASES
def test_benchmark_json(tmp_path, results, expected):
    run_benchmark(results, tmp_path, "csv", "--json")

    (json_file,) = tmp_path.glob("*.json")
    data = strict_json(json_file.read_text(encoding="utf-8"))
    rows = {row["resolver_name"]: row for row in data["resolver_stats"]}
    for field in ("min_latency", "avg_latency", "median_latency", "max_latency"):
        assert {name: row[field] for name, row in rows.items()} == expected
    # A standard deviation needs two successful queries.
    assert all(row["std_latency"] is None for row in rows.values())
    assert len(data["raw_results"]) == len(results)


@BENCHMARK_CASES
def test_benchmark_pdf_table(tmp_path, results, expected):
    pages = []

    class FakeHTML:
        """Stands in for weasyprint, which is optional and slow."""

        def __init__(self, string):
            pages.append(string)

        def write_pdf(self, path):
            pass

    with patch("net_benchmark.dns_benchmark.exporters.HTML", FakeHTML):
        run_benchmark(results, tmp_path, "pdf")

    (page,) = pages
    table = page.split("Detailed Statistics", 1)[1]
    assert_no_nan(table)
    for name, latency in expected.items():
        cells = re.search(rf"<tr><td>{re.escape(name)}</td>(.*?)</tr>", table).group(1)
        value = "N/A" if latency is None else "20.0"
        # Columns: IP address, min, avg, max, std dev, P95, success rate
        assert re.findall(r"<td>(.*?)</td>", cells)[1:6] == [
            *[value] * 3,
            "N/A",
            value,
        ]
    # Executive summary
    overall = "20.0 ms" if any(expected.values()) else "N/A"
    assert f"<strong>Average latency:</strong> {overall}</p>" in page
    assert f"<strong>Median latency:</strong> {overall}</p>" in page


@pytest.mark.parametrize("metric", ["latency", "success", "reliability"])
@pytest.mark.parametrize(
    "results, message",
    [
        ([dead(), dead(DEAD_2)], "No successful query from 2 of 2 resolvers"),
        ([dead(), live(), dead(DEAD_2)], "No successful query from 2 of 3 resolvers"),
        ([live()], None),
    ],
    ids=["all-failed", "some-failed", "none-failed"],
)
def test_top_message_matches_ranking(tmp_path, results, message, metric):
    output_file = tmp_path / "top.json"
    output = run_top(results, output_file, metric)

    assert "excluded from ranking" not in output
    if message is None:
        assert "No successful query" not in output
    else:
        assert f"{message} (ranked last)" in output

    rows = strict_json(output_file.read_text(encoding="utf-8"))["top_resolvers"]
    answered = [row["successful_queries"] > 0 for row in rows]
    assert len(rows) == len(results)
    assert answered == sorted(answered, reverse=True)


@BENCHMARK_CASES
def test_benchmark_summary_on_screen(tmp_path, results, expected):
    output = run_benchmark(results, tmp_path, "csv")

    assert_no_nan(output)
    overall = "20.00 ms" if any(expected.values()) else "N/A"
    assert f"Average latency: {overall}" in output
    assert f"Median latency: {overall}" in output


NO_DATA_FIELDS = {
    "overall": ["overall_avg_latency", "overall_median_latency", "overall_std_latency"],
    "resolver_stats": ["p95_latency", "p99_latency", "jitter", "consistency_score"],
    "domain_stats": [
        "min_latency",
        "avg_latency",
        "median_latency",
        "max_latency",
        "p95_latency",
    ],
    "record_type_stats": ["avg_latency", "p95_latency"],
    "protocol_stats": ["avg_latency", "median_latency", "p95_latency"],
}


def test_benchmark_exports_are_empty_not_zero_without_data(tmp_path):
    """Every latency statistic of a failed run is null in JSON, empty in CSV and Excel."""
    run_benchmark(
        [dead(), dead(DEAD_2)],
        tmp_path,
        "csv,excel",
        *("--json", "--domain-stats", "--record-type-stats"),
    )

    (json_file,) = tmp_path.glob("*.json")
    data = strict_json(json_file.read_text(encoding="utf-8"))
    for section, fields in NO_DATA_FIELDS.items():
        rows = data[section] if isinstance(data[section], list) else [data[section]]
        for row in rows:
            assert {field: row[field] for field in fields} == dict.fromkeys(fields)

    cells = {}
    for csv_file in tmp_path.glob("*.csv"):
        with csv_file.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                cells.update({(csv_file.name, k): v for k, v in row.items()})
    (excel_file,) = tmp_path.glob("*.xlsx")
    for sheet in openpyxl.load_workbook(excel_file):
        header, *rows = sheet.iter_rows(values_only=True)
        for row in rows:
            cells.update({(sheet.title, k): v for k, v in zip(header, row)})

    # Raw rows keep the time each failed query took; success rates are a real 0.
    measured = {
        key: value
        for key, value in cells.items()
        if "raw" not in key[0].lower()
        and re.search("latency|jitter|consistency|std", str(key[1]), re.IGNORECASE)
    }
    assert len(measured) >= 2 * 9 + 2 * 5 + 2 * 2 + 3
    assert {key: v for key, v in measured.items() if v not in ("", None)} == {}


def test_one_failed_domain_does_not_affect_the_others(tmp_path):
    failed = dead(LIVE)
    failed.domain = "dead.example"
    run_benchmark([live(), failed], tmp_path, "csv", "--json", "--domain-stats")

    (json_file,) = tmp_path.glob("*.json")
    data = strict_json(json_file.read_text(encoding="utf-8"))
    p95 = {row["domain"]: row["p95_latency"] for row in data["domain_stats"]}
    assert p95 == {"example.com": 20.0, "dead.example": None}
    assert data["overall"]["overall_avg_latency"] == 20.0
