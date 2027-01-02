"""CLI integration tests for http benchmark commands."""

import json
import os
from unittest.mock import AsyncMock, MagicMock

import click
import pytest
from click.testing import CliRunner

from net_benchmark.http_bench.analysis import TargetStats, Threshold, ThresholdResult
from net_benchmark.http_bench.cli import (
    _parse_expected_statuses,
    _parse_thresholds,
    _report_thresholds,
    http,
    parse_threshold,
)
from net_benchmark.http_bench.core import (
    HTTPProtocol,
    HTTPResult,
    QueryStatus,
    TargetManager,
)
from net_benchmark.http_bench.load_test import (
    ConnectionReuseStats,
    LoadTestMode,
    LoadTestSummary,
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def make_success_result(target="https://example.com", total_ms=100):
    """Create a minimal successful HTTPResult for test purposes."""
    return HTTPResult(
        target=target,
        method="GET",
        start_time=1.0,
        end_time=1.0 + total_ms / 1000.0,
        total_ms=total_ms,
        status=QueryStatus.SUCCESS,
        iteration=1,
        attempt_number=1,
        http_status_code=200,
        protocol=HTTPProtocol.HTTP2,
        alpn_negotiated="h2",
        ttfb_ms=50.0,
        response_size_bytes=1024,
        compressed=True,
        content_encoding="gzip",
        content_type="text/html",
        security_headers={"strict-transport-security": "max-age=31536000"},
        cdn_fingerprint="Cloudflare",
        server_header="cloudflare",
        cert_expiry_days=365,
        cert_cn="example.com",
        ip_version="IPv4",
        tcp_connect_ms=10.0,
        tls_handshake_ms=20.0,
        dns_resolve_ms=5.0,
        dns_resolver_ip="8.8.8.8",
        cache_control="public, max-age=3600",
        etag='"abc"',
        last_modified="Wed, 21 Oct 2015 07:28:00 GMT",
        age="123",
        assertion_results={},
    )


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def mock_run_benchmark(monkeypatch):
    """Fixture that patches HTTPBenchmarkEngine.run_benchmark to return a list of fake results."""

    async def _mock_run(self, targets, iterations=1, warmup=False, warmup_fast=False):
        # Return one success per target per iteration
        results = []
        for i in range(iterations):
            for t in targets:
                results.append(make_success_result(target=t))
        return results

    monkeypatch.setattr(
        "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
        _mock_run,
    )
    # Also mock close to avoid warnings
    monkeypatch.setattr(
        "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
        AsyncMock(),
    )


@pytest.fixture
def mock_load_test_components(monkeypatch):
    # --- 0.5.2: patched in distributed, not cli. The load-test path no longer
    # constructs its engines inline — cli.py builds a WorkerConfig and
    # distributed._run_target creates the engine pair, for the local run and
    # for spawned workers alike. Patching cli.* here would silently no-op and
    # these tests would start hitting the network.
    monkeypatch.setattr(
        "net_benchmark.http_bench.distributed.HTTPBenchmarkEngine", MagicMock()
    )
    mock_engine_cls = MagicMock()
    monkeypatch.setattr(
        "net_benchmark.http_bench.distributed.LoadTestEngine", mock_engine_cls
    )
    # Patch exporter references directly in the cli module (where they are used)
    monkeypatch.setattr("net_benchmark.http_bench.cli.LoadTestCSVExporter", MagicMock())
    monkeypatch.setattr(
        "net_benchmark.http_bench.cli.LoadTestExcelExporter", MagicMock()
    )
    monkeypatch.setattr("net_benchmark.http_bench.cli.LoadTestPDFExporter", MagicMock())
    monkeypatch.setattr(
        "net_benchmark.http_bench.cli.LoadTestExportBundle", MagicMock()
    )

    # Configure mock engine
    def _engine_factory(target, http_engine=None, **kwargs):
        engine = MagicMock()
        engine.run_throughput = AsyncMock()
        engine.run_sustained = AsyncMock()
        engine.run_ramp_up = AsyncMock()
        engine.close = AsyncMock()
        engine.run_throughput.return_value = make_summary(target=target)
        engine.run_sustained.return_value = make_summary(
            target=target, mode=LoadTestMode.SUSTAINED, target_rps=100.0
        )
        engine.run_ramp_up.return_value = make_summary(
            target=target, mode=LoadTestMode.RAMP_UP
        )
        return engine

    mock_engine_cls.side_effect = _engine_factory
    return mock_engine_cls


# ---------------------------------------------------------------------------
# Helpers for load test tests
# ---------------------------------------------------------------------------


def make_summary(
    target="https://example.com",
    mode=LoadTestMode.THROUGHPUT,
    total_requests=100,
    success_count=95,
    achieved_rps=50.0,
    target_rps=None,
    connections_opened=3,
) -> LoadTestSummary:
    """Construct a minimal LoadTestSummary that matches the real engine output."""
    stats = TargetStats(
        target=target,
        method="GET",
        total_requests=total_requests,
        successful_requests=success_count,
        success_rate=(success_count / total_requests * 100) if total_requests else 0.0,
        min_latency=5.0,
        max_latency=200.0,
        avg_latency=20.0,
        median_latency=15.0,
        std_latency=5.0,
        p95_latency=100.0,
        p99_latency=180.0,
        jitter=2.0,
        consistency_score=95.0,
        avg_ttfb_ms=10.0,
        p95_ttfb_ms=50.0,
        http2_rate=80.0,
        redirect_rate=10.0,
        avg_response_size_bytes=2048.0,
        avg_dns_ms=3.0,
        avg_tcp_ms=5.0,
        avg_tls_ms=12.0,
        avg_compressed_size_bytes=1500.0,
        avg_redirect_time_ms=0.0,
        http2_downgrade_rate=0.0,
        cache_control_present=50,
        etag_present=40,
        last_modified_present=30,
        age_present=10,
        hsts_present=80,
        csp_present=60,
        cdn_fingerprint="Cloudflare",
        server_header="nginx",
        cert_expiry_days_min=365,
        alt_svc='h3=":443"',
        ip_version="IPv4",
        connection_reuse_rate=25.0,
        tls_resumption_rate=40.0,
        http2_push_total=0,
        avg_upload_throughput_mbps=0.0,
    )

    reuse = ConnectionReuseStats(
        total_requests=total_requests,
        connections_opened=connections_opened,
    )

    status_dist = [
        {
            "status_code": 200,
            "count": success_count,
            "pct": round(success_count / total_requests * 100, 2),
        },
        {
            "status_code": 500,
            "count": total_requests - success_count,
            "pct": round((total_requests - success_count) / total_requests * 100, 2),
        },
    ]

    return LoadTestSummary(
        mode=mode,
        target=target,
        duration_s=2.0,
        target_rps=target_rps,
        stats=stats,
        status_code_distribution=status_dist,
        connection_reuse=reuse,
        intervals=[],
        results=[],
    )


# ---------------------------------------------------------------------------
# benchmark command
# ---------------------------------------------------------------------------


class TestBenchmark:
    def test_missing_targets(self, runner):
        result = runner.invoke(http, ["benchmark"])
        assert result.exit_code == 2
        assert "Provide --targets" in result.output

    def test_use_defaults(self, runner, mock_run_benchmark):
        result = runner.invoke(http, ["benchmark", "--use-defaults", "--quiet"])
        assert result.exit_code == 0
        # Should have created files
        assert os.path.exists("benchmark_results")
        # At least one CSV
        files = os.listdir("benchmark_results")
        assert any(f.endswith(".csv") for f in files)
        # Clean up
        for f in files:
            os.remove(os.path.join("benchmark_results", f))
        os.rmdir("benchmark_results")

    def test_invalid_format(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--formats", "xml"]
        )
        assert result.exit_code == 2
        assert "Invalid format" in result.output

    def test_file_not_found(self, runner):
        result = runner.invoke(http, ["benchmark", "--targets", "nonexistent.txt"])
        assert result.exit_code == 2
        assert "Target file not found" in result.output

    def test_inline_targets(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--targets",
                "https://a.com,https://b.com",
                "--iterations",
                "2",
                "--quiet",
            ],
        )
        assert result.exit_code == 0
        # Should have completed successfully

    def test_with_headers(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--use-defaults",
                "--headers",
                "Authorization:Bearer token,X-Custom:value",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_with_body(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--use-defaults",
                "--method",
                "POST",
                "--body",
                '{"key":"value"}',
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_body_and_body_file_conflict(self, runner):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--use-defaults",
                "--body",
                "test",
                "--body-file",
                "payload.json",
            ],
        )
        assert result.exit_code == 2
        assert "Provide either --body or --body-file" in result.output

    def test_body_file_not_found(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--body-file", "missing.json"]
        )
        assert result.exit_code == 2
        assert "Cannot read body file" in result.output

    def test_basic_auth(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            ["benchmark", "--use-defaults", "--auth", "basic:user:pass", "--quiet"],
        )
        assert result.exit_code == 0

    def test_bearer_auth(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            ["benchmark", "--use-defaults", "--auth", "bearer:token123", "--quiet"],
        )
        assert result.exit_code == 0

    def test_invalid_auth_format(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--auth", "digest:user:pass"]
        )
        assert result.exit_code == 2
        assert "Unknown auth type" in result.output

    def test_invalid_basic_auth_format(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--auth", "basic:user"]
        )
        assert result.exit_code == 2
        assert "Invalid basic auth format" in result.output

    def test_invalid_bearer_auth_format(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--auth", "bearer"]
        )
        assert result.exit_code == 2
        assert "Invalid bearer auth format" in result.output

    def test_cookies(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--use-defaults",
                "--cookie",
                "session=abc",
                "--cookie",
                "region=us",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_invalid_cookie(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--cookie", "invalid"]
        )
        assert result.exit_code == 2
        assert "Invalid cookie" in result.output

    def test_user_agent(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            ["benchmark", "--use-defaults", "--user-agent", "TestBot/1.0", "--quiet"],
        )
        assert result.exit_code == 0

    def test_proxy(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            ["benchmark", "--use-defaults", "--proxy", "http://proxy:8080", "--quiet"],
        )
        assert result.exit_code == 0

    def test_sni_override(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--sni", "example.com", "--quiet"]
        )
        assert result.exit_code == 0

    def test_local_address(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            ["benchmark", "--use-defaults", "--local-address", "127.0.0.1", "--quiet"],
        )
        assert result.exit_code == 0

    def test_inject_request_id(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--inject-request-id", "--quiet"]
        )
        assert result.exit_code == 0

    def test_assertions(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http,
            [
                "benchmark",
                "--use-defaults",
                "--assert",
                "status=200",
                "--assert",
                "body_contains=test",
                "--assert",
                "header_exists=X-Cache",
                "--assert",
                "max_latency=1000",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_invalid_assertion_format(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--assert", "bad_assertion"]
        )
        assert result.exit_code == 2
        assert "Invalid assertion" in result.output

    def test_unknown_assertion_type(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--assert", "unknown=value"]
        )
        assert result.exit_code == 2
        assert "Unknown assertion type" in result.output

    def test_max_latency_non_numeric(self, runner):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--assert", "max_latency=abc"]
        )
        assert result.exit_code == 2
        assert "max_latency must be a number" in result.output

    def test_json_export(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--json", "--quiet"]
        )
        assert result.exit_code == 0
        # Should have created a JSON file
        files = os.listdir("benchmark_results")
        assert any(f.endswith(".json") for f in files)
        for f in files:
            os.remove(os.path.join("benchmark_results", f))
        os.rmdir("benchmark_results")

    def test_pdf_export_without_weasyprint(
        self, runner, mock_run_benchmark, monkeypatch
    ):
        # Simulate PDF export failure
        def mock_pdf_export(*args, **kwargs):
            raise RuntimeError("weasyprint not installed")

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPPDFExporter.export_results",
            mock_pdf_export,
        )
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--formats", "pdf", "--quiet"]
        )
        assert result.exit_code == 0
        assert "PDF export failed" in result.output

    def test_warmup_fast(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--warmup-fast", "--quiet"]
        )
        assert result.exit_code == 0

    def test_warmup_full(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--warmup", "--quiet"]
        )
        assert result.exit_code == 0

    def test_no_http2(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--no-http2", "--quiet"]
        )
        assert result.exit_code == 0

    def test_no_verify_ssl(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--no-verify-ssl", "--quiet"]
        )
        assert result.exit_code == 0

    def test_include_charts(self, runner, mock_run_benchmark):
        result = runner.invoke(
            http, ["benchmark", "--use-defaults", "--include-charts", "--quiet"]
        )
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# usage errors: exit 2, no request sent, nothing written
# ---------------------------------------------------------------------------

BENCH = ["benchmark", "--targets", "https://example.com"]
COMPARE = ["compare", "https://a.com", "https://b.com"]
LOAD_TEST = ["load-test", "--targets", "https://example.com"]


@pytest.fixture
def usage_dir(tmp_path, monkeypatch):
    """An own working directory with the input files the cases below name."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "comments.txt").write_text(
        "# staging\n\n   \n  # indented\n", encoding="utf-8"
    )
    (tmp_path / "body.txt").write_text("payload", encoding="utf-8")
    return tmp_path


@pytest.fixture
def engine_run(monkeypatch):
    """Stands in for every request; a usage error must never reach it."""
    run = AsyncMock(side_effect=AssertionError("a request was about to be sent"))
    monkeypatch.setattr(
        "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", run
    )
    return run


# --- 0.6.3: these printed the error and exited 0, crashed with exit 1, or ran
# anyway, so a misconfigured CI gate passed or failed for the wrong reason.
class TestUsageErrors:
    @staticmethod
    def _assert_refused(runner, engine_run, folder, args, message):
        before = sorted(p.name for p in folder.iterdir())
        result = runner.invoke(http, args)
        assert result.exit_code == 2, result.output
        assert f"Error: {message}" in result.output
        engine_run.assert_not_called()
        assert sorted(p.name for p in folder.iterdir()) == before

    @pytest.mark.parametrize("command", ["benchmark", "top", "monitoring"])
    @pytest.mark.parametrize("targets", ["comments.txt", ",", " , ", " "])
    def test_no_target_in_input(self, runner, engine_run, usage_dir, command, targets):
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            [command, "--targets", targets],
            "Could not load targets: No targets found",
        )

    @pytest.mark.parametrize("command", ["benchmark", "top", "monitoring"])
    def test_missing_targets_file(self, runner, engine_run, usage_dir, command):
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            [command, "--targets", "missing.txt"],
            "Could not load targets: Target file not found: missing.txt",
        )

    @pytest.mark.parametrize(
        "args, message",
        [
            (["--formats", "json"], "Invalid format 'json'"),
            (["--assert", "status"], "Invalid assertion 'status'"),
            (["--assert", "body_contains="], "Invalid assertion 'body_contains='"),
            (["--assert", "status=abc"], "status must be a whole number"),
            (
                ["--assert", "response_size_min=1k"],
                "response_size_min must be a whole number",
            ),
            (
                ["--assert", "response_size_max=1k"],
                "response_size_max must be a whole number",
            ),
            (["--assert", "header_value=X-Cache"], "header_value assertion requires"),
            (["--threshold", "p95_latenci<500"], "unknown metric 'p95_latenci'"),
            (["--threshold", "p95_latency"], "invalid threshold"),
            (["--expected-status", "2xx"], "invalid status code '2xx'"),
        ],
    )
    def test_benchmark_options(self, runner, engine_run, usage_dir, args, message):
        self._assert_refused(runner, engine_run, usage_dir, BENCH + args, message)

    @pytest.mark.parametrize("command", [BENCH, COMPARE], ids=["benchmark", "compare"])
    @pytest.mark.parametrize(
        "args, message",
        [
            (["--iterations", "0"], "--iterations must be >= 1."),
            (["--iterations", "-1"], "--iterations must be >= 1."),
            (["--auth", ""], "Unknown auth type ''"),
            (["--auth", "bearer:"], "Invalid bearer auth format"),
            (["--cookie", "=value"], "Invalid cookie '=value'"),
            (["--body-file", ""], "Cannot read body file"),
            (
                ["--body", "", "--body-file", "body.txt"],
                "Provide either --body or --body-file, not both.",
            ),
        ],
    )
    def test_shared_request_options(
        self, runner, engine_run, usage_dir, command, args, message
    ):
        self._assert_refused(runner, engine_run, usage_dir, command + args, message)

    # --- 0.6.3: most of these never ended.
    @pytest.mark.parametrize("value", ["0", "-1"])
    @pytest.mark.parametrize(
        "command, option",
        [
            (BENCH, "--max-concurrent"),
            (BENCH, "--max-connections"),
            (COMPARE, "--max-concurrent"),
            (LOAD_TEST, "--max-concurrency"),
            (LOAD_TEST, "--max-connections"),
            (LOAD_TEST, "--start-concurrency"),
            (LOAD_TEST, "--ramp-concurrency"),
        ],
    )
    def test_concurrency_limits_below_1(
        self,
        runner,
        engine_run,
        mock_load_test_components,
        usage_dir,
        command,
        option,
        value,
    ):
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            [*command, option, value],
            f"Invalid value for '{option}'",
        )
        mock_load_test_components.assert_not_called()

    def test_ramp_below_start_concurrency(
        self, runner, engine_run, mock_load_test_components, usage_dir
    ):
        """5 is below the default --start-concurrency. Other modes ignore both."""
        args = [*LOAD_TEST, "--ramp-concurrency", "5"]
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            [*args, "--mode", "ramp-up"],
            "--ramp-concurrency (5) must be >= --start-concurrency (10).",
        )
        mock_load_test_components.assert_not_called()
        assert runner.invoke(http, [*args, "--duration", "1"]).exit_code == 0

    def test_compare_does_not_count_a_blank_target(self, runner, engine_run, usage_dir):
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            ["compare", "https://a.com", ""],
            "Need at least 2 targets to compare.",
        )

    @pytest.mark.parametrize("command", ["benchmark", "top", "monitoring"])
    def test_mixed_list_reaches_the_engine(
        self, runner, usage_dir, monkeypatch, command
    ):
        run = AsyncMock(side_effect=KeyboardInterrupt)
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", run
        )
        runner.invoke(http, [command, "--targets", "a.com,https://b.com"])
        call = run.await_args
        targets = call.kwargs.get("targets") or call.args[0]
        assert targets == ["https://a.com", "https://b.com"]

    def test_merge_load_test_unknown_format(self, runner, engine_run, usage_dir):
        self._assert_refused(
            runner,
            engine_run,
            usage_dir,
            ["merge-load-test", "body.txt", "--formats", "xml"],
            "Invalid format 'xml'. Must be csv, excel, pdf, or json.",
        )

    def test_failed_assertion_still_exits_0(self, runner, usage_dir, monkeypatch):
        failed = make_success_result()
        failed.assertion_results = {"status_code": False}
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            AsyncMock(return_value=[failed]),
        )
        args = ["--assert", "status=500", "--threshold", "success_rate>=99"]
        result = runner.invoke(http, BENCH + ["--formats", "csv", *args])
        assert result.exit_code == 0, result.output


# ---------------------------------------------------------------------------
# monitoring command
# ---------------------------------------------------------------------------


class TestMonitoring:
    def test_missing_targets(self, runner):
        result = runner.invoke(http, ["monitoring"])
        assert result.exit_code == 2
        assert "Provide --targets" in result.output

    def test_use_defaults_one_cycle(self, runner, monkeypatch):
        # Mock the engine's run_benchmark and close to avoid real network
        async def mock_run(
            self, targets, iterations=1, warmup=False, warmup_fast=False
        ):
            return [make_success_result(t) for t in targets]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        # To stop after one cycle, we can set duration=1 (but duration check uses time.time, so we can just let it run one cycle and then interrupt with a side effect)
        # We'll use a side effect that raises KeyboardInterrupt after the first loop
        call_count = 0

        def limited_sleep(seconds):
            nonlocal call_count
            call_count += 1
            if call_count >= 1:
                raise KeyboardInterrupt()

        monkeypatch.setattr("time.sleep", limited_sleep)
        # Also mock time.time to avoid real waiting? Not needed because sleep is intercepted.
        result = runner.invoke(
            http, ["monitoring", "--use-defaults", "--interval", "0"]
        )
        assert result.exit_code == 0
        assert "Monitoring stopped by user" in result.output

    def test_invalid_targets_file(self, runner):
        result = runner.invoke(http, ["monitoring", "--targets", "nonexistent.txt"])
        assert result.exit_code == 2
        assert "Could not load targets" in result.output

    def test_with_alerts(self, runner, monkeypatch):
        async def mock_run(
            self, targets, iterations=1, warmup=False, warmup_fast=False
        ):
            return [make_success_result(t) for t in targets]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        # Force stop after one iteration
        monkeypatch.setattr("time.sleep", lambda s: exec("raise KeyboardInterrupt()"))
        result = runner.invoke(
            http,
            [
                "monitoring",
                "--use-defaults",
                "--alert-latency",
                "10",
                "--alert-failure-rate",
                "5",
                "--interval",
                "0",
            ],
        )
        assert result.exit_code == 0
        assert "Monitoring stopped by user" in result.output


# ---------------------------------------------------------------------------
# top command
# ---------------------------------------------------------------------------


class TestTop:
    def test_missing_targets(self, runner):
        result = runner.invoke(http, ["top"])
        assert result.exit_code == 2
        assert "Provide --targets" in result.output

    def test_use_defaults(self, runner, monkeypatch):
        # Mock the engine's run_benchmark to return a couple of results
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com", total_ms=100),
                make_success_result(target="https://b.com", total_ms=200),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        result = runner.invoke(http, ["top", "--use-defaults", "--limit", "2"])
        assert result.exit_code == 0
        # The output strips the scheme, so we check for the hostname
        assert "a.com" in result.output
        assert "b.com" in result.output

    def test_inline_targets(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://example.com", total_ms=50),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        result = runner.invoke(
            http, ["top", "--targets", "https://example.com", "--limit", "1"]
        )
        assert result.exit_code == 0
        assert "example.com" in result.output

    def test_file_not_found(self, runner):
        result = runner.invoke(http, ["top", "--targets", "nonexistent.txt"])
        assert result.exit_code == 2
        assert "Could not load targets" in result.output

    def test_metric_ttfb(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com", total_ms=100),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        result = runner.invoke(
            http, ["top", "--use-defaults", "--metric", "ttfb", "--limit", "1"]
        )
        assert result.exit_code == 0

    def test_metric_success(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com", total_ms=100),
                make_success_result(target="https://b.com", total_ms=200),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark",
            mock_run,
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close",
            AsyncMock(),
        )
        result = runner.invoke(
            http, ["top", "--use-defaults", "--metric", "success", "--limit", "2"]
        )
        assert result.exit_code == 0


# ---------------------------------------------------------------------------
# compare command
# ---------------------------------------------------------------------------


class TestCompare:
    def test_need_at_least_two_targets(self, runner):
        result = runner.invoke(http, ["compare", "https://a.com"])
        assert result.exit_code == 2
        assert "Need at least 2 targets" in result.output

    def test_basic_comparison(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com", total_ms=100),
                make_success_result(target="https://a.com", total_ms=110),
                make_success_result(target="https://b.com", total_ms=200),
                make_success_result(target="https://b.com", total_ms=190),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        # Do not use --quiet; we want to see the output
        result = runner.invoke(
            http, ["compare", "https://a.com", "https://b.com", "--iterations", "2"]
        )
        assert result.exit_code == 0
        assert "a.com" in result.output
        assert "b.com" in result.output

    def test_auto_scheme(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            targets = kwargs.get("targets", [])
            return [make_success_result(target=t) for t in targets]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(
            http, ["compare", "example.com", "httpbin.org", "--iterations", "1"]
        )
        assert result.exit_code == 0
        assert "example.com" in result.output
        assert "httpbin.org" in result.output

    def test_show_details(self, runner, monkeypatch):
        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com", total_ms=100),
                make_success_result(target="https://a.com", total_ms=110),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(
            http,
            [
                "compare",
                "https://a.com",
                "https://b.com",
                "--iterations",
                "2",
                "--show-details",
            ],
        )
        assert result.exit_code == 0
        assert "Iter 1:" in result.output
        assert "Iter 2:" in result.output

    def test_headers_parsing(self, runner, monkeypatch):
        """Cover header parsing inside compare."""

        async def mock_run(self, *args, **kwargs):
            return [make_success_result(target="https://a.com") for _ in range(2)]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--headers",
                "X-Custom:value,Authorization:Bearer tok",
                "--iterations",
                "1",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_body_file_success(self, runner, monkeypatch, tmp_path):
        """Cover body-file success path."""
        payload = tmp_path / "payload.json"
        payload.write_text('{"test":true}')

        async def mock_run(self, *args, **kwargs):
            return [make_success_result(target="https://a.com") for _ in range(2)]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--body-file",
                str(payload),
                "--iterations",
                "1",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_body_file_not_found(self, runner):
        """Cover body-file error branch."""
        result = runner.invoke(
            http, ["compare", "a.com", "b.com", "--body-file", "nonexistent.json"]
        )
        assert result.exit_code == 2
        assert "Cannot read body file" in result.output

    def test_body_content_type_auto_json(self, runner, monkeypatch):
        """Cover auto JSON content-type detection."""

        async def mock_run(self, *args, **kwargs):
            return [make_success_result(target="https://a.com") for _ in range(2)]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        # Inline JSON body without content-type header
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--body",
                '{"key":"val"}',
                "--iterations",
                "1",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_body_file_json_extension(self, runner, monkeypatch, tmp_path):
        """Cover auto JSON content-type from .json file extension."""
        payload = tmp_path / "data.json"
        payload.write_text("{}")

        async def mock_run(self, *args, **kwargs):
            return [make_success_result(target="https://a.com") for _ in range(2)]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--body-file",
                str(payload),
                "--iterations",
                "1",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

    def test_auth_basic_invalid(self, runner):
        """Cover invalid basic auth format in compare."""
        result = runner.invoke(
            http, ["compare", "a.com", "b.com", "--auth", "basic:user"]
        )
        assert result.exit_code == 2
        assert "Invalid basic auth format" in result.output

    def test_auth_bearer_invalid(self, runner):
        """Cover invalid bearer auth format."""
        result = runner.invoke(http, ["compare", "a.com", "b.com", "--auth", "bearer"])
        assert result.exit_code == 2
        assert "Invalid bearer auth format" in result.output

    def test_auth_unknown_type(self, runner):
        """Cover unknown auth type."""
        result = runner.invoke(
            http, ["compare", "a.com", "b.com", "--auth", "digest:user:pass"]
        )
        assert result.exit_code == 2
        assert "Unknown auth type" in result.output

    def test_cookie_invalid(self, runner):
        """Cover invalid cookie format."""
        result = runner.invoke(
            http, ["compare", "a.com", "b.com", "--cookie", "badcookie"]
        )
        assert result.exit_code == 2
        assert "Invalid cookie" in result.output

    def test_export_txt(self, runner, monkeypatch, tmp_path):
        """Cover .txt export branch."""

        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com"),
                make_success_result(target="https://b.com"),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        out_file = tmp_path / "comp.txt"
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--iterations",
                "1",
                "--quiet",
                "--output",
                str(out_file),
            ],
        )
        assert result.exit_code == 0
        assert out_file.exists()

    def test_export_json(self, runner, monkeypatch, tmp_path):
        """Cover JSON export branch explicitly (already exist but may need coverage)."""

        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com"),
                make_success_result(target="https://b.com"),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        out_file = tmp_path / "comp.json"
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--iterations",
                "1",
                "--quiet",
                "--output",
                str(out_file),
            ],
        )
        assert result.exit_code == 0
        assert out_file.exists()

    def test_export_csv(self, runner, monkeypatch, tmp_path):
        """Cover CSV export branch explicitly."""

        async def mock_run(self, *args, **kwargs):
            return [
                make_success_result(target="https://a.com"),
                make_success_result(target="https://b.com"),
            ]

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        out_file = tmp_path / "comp.csv"
        result = runner.invoke(
            http,
            [
                "compare",
                "a.com",
                "b.com",
                "--iterations",
                "1",
                "--quiet",
                "--output",
                str(out_file),
            ],
        )
        assert result.exit_code == 0
        assert out_file.exists()

    def test_compare_interrupted(self, runner, monkeypatch):
        """Cover KeyboardInterrupt exception handling."""

        async def mock_run(self, *args, **kwargs):
            raise KeyboardInterrupt()

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(http, ["compare", "a.com", "b.com", "--iterations", "1"])
        assert result.exit_code == 0
        assert "Comparison interrupted by user" in result.output

    def test_compare_generic_exception(self, runner, monkeypatch):
        """Cover generic exception handling."""

        async def mock_run(self, *args, **kwargs):
            raise RuntimeError("test error")

        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.run_benchmark", mock_run
        )
        monkeypatch.setattr(
            "net_benchmark.http_bench.cli.HTTPBenchmarkEngine.close", AsyncMock()
        )
        result = runner.invoke(http, ["compare", "a.com", "b.com", "--iterations", "1"])
        assert result.exit_code == 1
        assert "Error during comparison: test error" in result.output


# ---------------------------------------------------------------------------
# Load test command tests (0.5.1)
# ---------------------------------------------------------------------------


class TestLoadTest:
    def test_missing_targets(self, runner):
        result = runner.invoke(http, ["load-test"])
        assert result.exit_code == 2
        assert "Provide --targets or use --use-defaults" in result.output

    def test_invalid_format(self, runner):
        result = runner.invoke(
            http, ["load-test", "--use-defaults", "--formats", "xml"]
        )
        assert result.exit_code == 2
        assert "Invalid format 'xml'" in result.output

    def test_file_not_found(self, runner):
        result = runner.invoke(http, ["load-test", "--targets", "nonexistent.txt"])
        assert result.exit_code == 2
        assert "Target file not found" in result.output

    # --- 0.6.3: --threshold is there because an empty run passed it.
    @pytest.mark.parametrize("targets", [",", " , ", " ", "targets.txt"])
    def test_empty_target_list_exits_2_before_the_run(
        self, runner, mock_load_test_components, tmp_path, monkeypatch, targets
    ):
        monkeypatch.chdir(tmp_path)
        (tmp_path / "targets.txt").write_text("# staging\n\n   \n", encoding="utf-8")
        result = runner.invoke(
            http,
            ["load-test", "--targets", targets, "--threshold", "success_rate>=99"],
        )
        assert result.exit_code == 2
        assert "No targets found" in result.output
        mock_load_test_components.assert_not_called()
        assert [p.name for p in tmp_path.iterdir()] == ["targets.txt"]

    @pytest.mark.parametrize(
        "args, message",
        [
            (["--workers", "0"], "--workers must be >= 1."),
            (
                ["--start-at", "1754320000", "--start-delay", "5"],
                "Use --start-at or --start-delay, not both.",
            ),
        ],
    )
    def test_invalid_option_values_exit_2_before_the_run(
        self, runner, mock_load_test_components, tmp_path, args, message
    ):
        out = tmp_path / "results"
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(out),
                *args,
            ],
        )
        assert result.exit_code == 2
        assert message in result.output
        mock_load_test_components.assert_not_called()
        assert not out.exists()

    # --- 0.6.3: exit 2, not 0. --rps 0 offers no load either, so it is refused
    # the same way as a missing --rps.
    @pytest.mark.parametrize("rps_args", [[], ["--rps", "0"]])
    def test_sustained_missing_rps(
        self, runner, mock_load_test_components, tmp_path, rps_args
    ):
        out = tmp_path / "results"
        result = runner.invoke(
            http,
            [
                "load-test",
                "--use-defaults",
                "--mode",
                "sustained",
                "--duration",
                "5",
                "--output",
                str(out),
                *rps_args,
            ],
        )
        assert result.exit_code == 2
        assert "--mode sustained requires --rps" in result.output
        # Refused before any engine exists, so no request can have been sent.
        mock_load_test_components.assert_not_called()
        assert not out.exists()

    def test_throughput_mode_exports(self, runner, mock_load_test_components):
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--mode",
                "throughput",
                "--duration",
                "2",
                "--formats",
                "csv,excel,json",
                "--quiet",
            ],
        )
        assert result.exit_code == 0

        # Import the mocked exporters from cli
        from net_benchmark.http_bench.cli import (
            LoadTestCSVExporter,
            LoadTestExcelExporter,
            LoadTestExportBundle,
            LoadTestPDFExporter,
        )

        LoadTestCSVExporter.export_raw_results.assert_called_once()
        LoadTestCSVExporter.export_summary.assert_called_once()
        LoadTestCSVExporter.export_intervals.assert_called_once()
        LoadTestCSVExporter.export_error_breakdown.assert_called_once()
        LoadTestExcelExporter.export_results.assert_called_once()
        LoadTestExportBundle.export_json.assert_called_once()
        LoadTestPDFExporter.export_results.assert_not_called()

    def test_sustained_mode_summary_output(self, runner, mock_load_test_components):
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--mode",
                "sustained",
                "--rps",
                "100",
                "--duration",
                "2",
                "--enable-connection-reuse",
                "--formats",
                "csv",
            ],
        )
        assert result.exit_code == 0
        output = result.output
        assert "Mode:             sustained" in output
        assert "Target RPS:       100.0" in output
        assert "Achieved RPS:" in output
        assert "Connections open:" in output
        assert "Reuse rate:" in output
        assert "TLS resumption:" not in output

    def test_ramp_up_mode_config_output(self, runner, mock_load_test_components):
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--mode",
                "ramp-up",
                "--start-concurrency",
                "5",
                "--ramp-concurrency",
                "50",
                "--ramp-duration",
                "10",
                "--hold-duration",
                "5",
                "--formats",
                "csv",
            ],
        )
        assert result.exit_code == 0
        output = result.output
        assert "Concurrency:  5 -> 50" in output
        assert "Ramp:         10.0s, hold 5.0s" in output

    def test_feature_flags_config_message(self, runner, mock_load_test_components):
        result = runner.invoke(
            http,
            [
                "load-test",
                "--use-defaults",
                "--mode",
                "throughput",
                "--enable-connection-reuse",
                "--enable-tls-resumption",
                "--enable-push-detection",
                "--formats",
                "csv",
            ],
        )
        assert result.exit_code == 0
        output = result.output
        assert "Connection reuse tracking: always on" in output
        assert "TLS resumption detection:  on" in output
        assert "HTTP/2 push detection:     on" in output

    def test_multiple_targets_create_separate_engines(
        self, runner, mock_load_test_components
    ):
        mock_cls = mock_load_test_components
        mock_cls.reset_mock()

        runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://a.com,https://b.com",
                "--mode",
                "throughput",
                "--duration",
                "2",
                "--formats",
                "csv",
                "--quiet",
            ],
        )
        assert mock_cls.call_count == 2
        calls = [c.args[0] for c in mock_cls.call_args_list]
        assert "https://a.com" in calls
        assert "https://b.com" in calls

    def test_use_defaults_targets(self, runner, mock_load_test_components):
        mock_cls = mock_load_test_components
        mock_cls.reset_mock()

        runner.invoke(
            http,
            [
                "load-test",
                "--use-defaults",
                "--mode",
                "throughput",
                "--duration",
                "2",
                "--formats",
                "csv",
                "--quiet",
            ],
        )
        expected = TargetManager.get_default_targets()
        assert mock_cls.call_count == len(expected)
        seen = [c.args[0] for c in mock_cls.call_args_list]
        for t in expected:
            assert t in seen

    def test_output_directory_creation(
        self, runner, mock_load_test_components, tmp_path
    ):
        out = tmp_path / "results"
        runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(out),
                "--formats",
                "csv",
                "--quiet",
            ],
        )
        assert out.exists()
        # Since exporters are mocked, no real files are written.
        # Verify that the exporter methods were called instead.
        from net_benchmark.http_bench.cli import LoadTestCSVExporter

        LoadTestCSVExporter.export_raw_results.assert_called_once()

    # ------------------------------------------------------------------
    # --- 0.6.3: --formats '' means "no exports"
    # ------------------------------------------------------------------
    @pytest.mark.parametrize("formats", ["", " ", ","])
    def test_empty_formats_writes_only_the_emitted_summary(
        self, runner, mock_load_test_components, tmp_path, monkeypatch, formats
    ):
        """The per-node command from the multi-machine section of the guide."""
        # --output is left at its default, a path relative to the cwd, so a
        # stray results folder would show up in tmp_path.
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--mode",
                "sustained",
                "--rps",
                "250",
                "--duration",
                "60",
                "--worker-id",
                "hel1",
                "--region",
                "eu-north",
                "--emit-summary",
                "hel1.json",
                "--formats",
                formats,
            ],
        )
        assert result.exit_code == 0, result.output
        assert "Invalid format" not in result.output
        mock_load_test_components.assert_called_once()

        assert [p.name for p in tmp_path.iterdir()] == ["hel1.json"]
        payload = json.loads((tmp_path / "hel1.json").read_text(encoding="utf-8"))
        assert [s["target"] for s in payload] == ["https://example.com"]

        from net_benchmark.http_bench import cli as cli_module

        assert cli_module.LoadTestCSVExporter.mock_calls == []
        assert cli_module.LoadTestExcelExporter.mock_calls == []
        assert cli_module.LoadTestPDFExporter.mock_calls == []
        assert cli_module.LoadTestExportBundle.mock_calls == []

        assert "Worker summary written to: hel1.json" in result.output
        assert "No exports requested" in result.output
        assert "Exporting results" not in result.output
        assert "All exports completed" not in result.output
        assert "Results saved to" not in result.output

    def test_empty_formats_emits_summary_into_missing_folder(
        self, runner, mock_load_test_components, tmp_path
    ):
        """--output is not created without exports, so a summary path inside it
        must not fail once the run is already over."""
        summary = tmp_path / "nodes" / "hel1.json"
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(summary.parent),
                "--emit-summary",
                str(summary),
                "--formats",
                "",
                "--quiet",
            ],
        )
        assert result.exit_code == 0, result.output
        assert [p.name for p in summary.parent.iterdir()] == ["hel1.json"]

    def test_empty_formats_with_json_flag_still_exports_json(
        self, runner, mock_load_test_components, tmp_path
    ):
        out = tmp_path / "results"
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(out),
                "--formats",
                "",
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        assert out.is_dir()
        assert "All exports completed" in result.output

        from net_benchmark.http_bench import cli as cli_module

        cli_module.LoadTestExportBundle.export_json.assert_called_once()
        assert cli_module.LoadTestCSVExporter.mock_calls == []

    @pytest.mark.parametrize(
        "threshold, exit_code", [("success_rate>=99", 1), ("success_rate>=90", 0)]
    )
    def test_empty_formats_still_evaluates_thresholds(
        self,
        runner,
        mock_load_test_components,
        tmp_path,
        monkeypatch,
        threshold,
        exit_code,
    ):
        # success_rate, not a latency: make_summary() reports 95% success but
        # leaves responded_requests at 0, which drops every latency metric.
        monkeypatch.chdir(tmp_path)
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--formats",
                "",
                "--threshold",
                threshold,
            ],
        )
        assert result.exit_code == exit_code, result.output
        assert f"{threshold}  actual=95.00" in result.output
        assert "Could not write thresholds CSV" not in result.output
        assert list(tmp_path.iterdir()) == []

    def test_empty_entry_next_to_a_format_is_skipped(
        self, runner, mock_load_test_components, tmp_path
    ):
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(tmp_path),
                "--formats",
                "csv,",
                "--quiet",
            ],
        )
        assert result.exit_code == 0, result.output

        from net_benchmark.http_bench import cli as cli_module

        cli_module.LoadTestCSVExporter.export_raw_results.assert_called_once()
        assert cli_module.LoadTestExcelExporter.mock_calls == []

    @pytest.mark.parametrize("formats", ["xml", ",xml", "csv,xml"])
    def test_unknown_format_is_refused_before_the_run(
        self, runner, mock_load_test_components, tmp_path, formats
    ):
        out = tmp_path / "results"
        result = runner.invoke(
            http,
            [
                "load-test",
                "--targets",
                "https://example.com",
                "--output",
                str(out),
                "--formats",
                formats,
            ],
        )
        assert result.exit_code == 2
        assert "Invalid format 'xml'" in result.output
        mock_load_test_components.assert_not_called()
        assert not out.exists()


class TestHelperFunctions:
    """Tests for the CLI helper functions added in 0.5.2."""

    # ------------------------------------------------------------------
    # _parse_expected_statuses
    # ------------------------------------------------------------------
    def test_parse_expected_statuses_default(self):
        result = _parse_expected_statuses(None)
        assert result == set(range(200, 400))

    def test_parse_expected_statuses_empty_string(self):
        result = _parse_expected_statuses("")
        assert result == set(range(200, 400))

    def test_parse_expected_statuses_single_code(self):
        result = _parse_expected_statuses("200")
        assert result == {200}

    def test_parse_expected_statuses_multiple_codes(self):
        result = _parse_expected_statuses("200,404,301")
        assert result == {200, 404, 301}

    def test_parse_expected_statuses_range(self):
        result = _parse_expected_statuses("200-299")
        assert result == set(range(200, 300))

    def test_parse_expected_statuses_mixed(self):
        result = _parse_expected_statuses("200-299,404")
        expected = set(range(200, 300)) | {404}
        assert result == expected

    def test_parse_expected_statuses_invalid_range(self):
        with pytest.raises(click.UsageError, match="invalid status range"):
            _parse_expected_statuses("200-abc")

    def test_parse_expected_statuses_invalid_code(self):
        with pytest.raises(click.UsageError, match="invalid status code"):
            _parse_expected_statuses("abc")

    def test_parse_expected_statuses_whitespace_handling(self):
        result = _parse_expected_statuses(" 200 , 404 ")
        assert result == {200, 404}

    # ------------------------------------------------------------------
    # _parse_thresholds
    # ------------------------------------------------------------------
    def test_parse_thresholds_valid(self):
        result = _parse_thresholds(["p95_latency<500"])
        assert len(result) == 1
        assert isinstance(result[0], Threshold)
        assert str(result[0]) == "p95_latency<500"

    def test_parse_thresholds_multiple_valid(self):
        result = _parse_thresholds(["p95_latency<500", "error_rate<=1"])
        assert len(result) == 2

    def test_parse_thresholds_invalid_raises_usage_error(self):
        with pytest.raises(click.UsageError, match="invalid threshold"):
            _parse_thresholds(["nonsense"])

    def test_parse_thresholds_empty_list(self):
        result = _parse_thresholds([])
        assert result == []

    # ------------------------------------------------------------------
    # _report_thresholds
    # ------------------------------------------------------------------
    def test_report_thresholds_all_pass(self, capsys):
        results = [
            ThresholdResult(
                threshold=parse_threshold("p95_latency<500"),
                passed=True,
                actual=120.0,
                error=None,
            )
        ]
        all_ok = _report_thresholds("example.com", results, quiet=False)
        captured = capsys.readouterr()
        assert "PASS" in captured.out
        assert "p95_latency<500" in captured.out
        assert "actual=120.00" in captured.out
        assert all_ok is True

    def test_report_thresholds_one_fail(self, capsys):
        results = [
            ThresholdResult(
                threshold=parse_threshold("p95_latency<500"),
                passed=False,
                actual=600.0,
                error=None,
            )
        ]
        all_ok = _report_thresholds("example.com", results, quiet=False)
        captured = capsys.readouterr()
        assert "FAIL" in captured.out
        assert "p95_latency<500" in captured.out
        assert "actual=600.00" in captured.out
        assert all_ok is False

    def test_report_thresholds_with_error(self, capsys):
        results = [
            ThresholdResult(
                threshold=parse_threshold("cert_expiry_days>30"),
                passed=False,
                actual=None,
                error="No TLS data",
            )
        ]
        all_ok = _report_thresholds("example.com", results, quiet=False)
        captured = capsys.readouterr()
        assert "FAIL" in captured.out
        assert "cert_expiry_days>30" in captured.out
        assert "actual=n/a" in captured.out
        assert "No TLS data" in captured.out
        assert all_ok is False

    def test_report_thresholds_quiet(self, capsys):
        results = [
            ThresholdResult(
                threshold=parse_threshold("p95_latency<500"),
                passed=True,
                actual=200.0,
                error=None,
            )
        ]
        all_ok = _report_thresholds("example.com", results, quiet=True)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert all_ok is True

    def test_report_thresholds_empty_results(self, capsys):
        all_ok = _report_thresholds("example.com", [], quiet=False)
        captured = capsys.readouterr()
        assert captured.out == ""
        assert all_ok is True


# --- 0.6.3: --use-defaults used to win silently over --targets
@pytest.mark.parametrize("command", ["benchmark", "top", "monitoring", "load-test"])
@pytest.mark.parametrize("targets", ["https://mine.test", ""])
def test_targets_with_use_defaults_is_refused(monkeypatch, tmp_path, command, targets):
    """Refused before any target list is loaded, so nothing can be requested."""
    monkeypatch.chdir(tmp_path)
    loaded = MagicMock(side_effect=AssertionError("targets were loaded"))
    monkeypatch.setattr(TargetManager, "get_default_targets", loaded)
    monkeypatch.setattr(TargetManager, "parse_targets_input", loaded)
    result = CliRunner().invoke(http, [command, "--targets", targets, "--use-defaults"])
    assert result.exit_code == 2, result.output
    assert "Error: --targets cannot be used with --use-defaults" in result.output
    loaded.assert_not_called()
    assert list(tmp_path.iterdir()) == []
