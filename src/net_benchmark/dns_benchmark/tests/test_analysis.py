import math

import pytest

from net_benchmark.dns_benchmark.analysis import BenchmarkAnalyzer
from net_benchmark.dns_benchmark.core import DNSQueryResult, QueryStatus


def test_analyzer_domain_record_error_stats(sample_results):
    analyzer = BenchmarkAnalyzer(sample_results)

    domains = analyzer.get_domain_statistics()
    assert domains and any(d["domain"] == "example.com" for d in domains)
    assert any("avg_latency" in d for d in domains)

    record_types = analyzer.get_record_type_statistics()
    assert record_types and any(rt["record_type"] == "A" for rt in record_types)

    errors = analyzer.get_error_statistics()
    assert isinstance(errors, dict)
    assert errors.get("Non-existent domain", 0) >= 1

    overall = analyzer.get_overall_statistics()
    assert overall["total_queries"] == len(sample_results)
    assert "fastest_resolver" in overall
    assert "slowest_resolver" in overall


def resolver_stats(*queries):
    """Statistics of one resolver, from (latency_ms, status) pairs."""
    results = [
        DNSQueryResult(
            resolver_ip="192.0.2.1",
            resolver_name="Test",
            domain="example.com",
            record_type="A",
            start_time=1000.0,
            end_time=1000.0 + latency_ms / 1000,
            latency_ms=latency_ms,
            status=status,
            answers=[],
            ttl=None,
        )
        for latency_ms, status in queries
    ]
    (stats,) = BenchmarkAnalyzer(results).get_resolver_statistics()
    return stats


@pytest.mark.parametrize(
    "queries",
    [
        [(20.0, QueryStatus.SUCCESS)],
        [(20.0, QueryStatus.SUCCESS), (5000.0, QueryStatus.TIMEOUT)],
        [(20.0, QueryStatus.DNSSEC_FAILED)],
    ],
    ids=["only-query", "others-failed", "dnssec-failed-still-measured"],
)
def test_consistency_score_with_one_measured_query(queries):
    stats = resolver_stats(*queries)
    assert stats.successful_queries == 1
    assert stats.consistency_score == 100.0
    assert stats.jitter == 0.0
    # Not measurable from one query; the score must not be derived from it.
    assert math.isnan(stats.std_latency)


@pytest.mark.parametrize(
    "latencies, expected",
    [
        ([20.0, 20.0], 100.0),
        # mean 20, sample standard deviation 10: 100 - 50
        ([10.0, 20.0, 30.0], 50.0),
        # mean 34, sample standard deviation above the mean: clamped
        ([1.0, 1.0, 100.0], 0.0),
    ],
)
def test_consistency_score_with_several_queries(latencies, expected):
    stats = resolver_stats(*((ms, QueryStatus.SUCCESS) for ms in latencies))
    assert stats.consistency_score == pytest.approx(expected)
