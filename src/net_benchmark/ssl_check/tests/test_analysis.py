"""Tests for `net_benchmark.ssl_check.analysis`.

The central risk this module guards against is a threshold passing
vacuously — a metric that is missing, withheld, or fabricated as 0.0 still
satisfying a `<` comparison and driving a green CI exit. Every class below
that touches thresholds has at least one test asserting FAILURE for exactly
that reason.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Tuple

import pytest
from cryptography.hazmat.primitives import serialization

from net_benchmark.http_bench.analysis import LatencyHistogram
from net_benchmark.ssl_check.analysis import (
    SSLAnalyzer,
    build_ssl_metric_namespace,
    evaluate_thresholds,
    expiry_timeline,
    parse_threshold,
    ssl_metric_names,
    thresholds_passed,
)
from net_benchmark.ssl_check.certificate import (
    CertificateInfo,
    HostnameMatch,
    KeyType,
    LifetimeAudit,
    LifetimeVerdict,
    PublicKeyInfo,
    parse_certificate,
)
from net_benchmark.ssl_check.core import (
    PolicyConfig,
    SSLCheckEngine,
    SSLResult,
    SSLTarget,
    evaluate_policy,
)
from net_benchmark.ssl_check.handshake import (
    HandshakeStatus,
    StartTLSProtocol,
    TLSVersion,
)

from .conftest import TLSServerHandle, make_cert, make_key

TLSServerFactory = Callable[..., Coroutine[None, None, TLSServerHandle]]


@pytest.fixture
async def mixed_fleet(
    tls_server: TLSServerFactory, unreachable_target: Tuple[str, int]
) -> List[SSLResult]:
    """One healthy target, one expiring-soon target, one unreachable target —
    exercises the full range of what get_target_statistics has to handle."""
    healthy = await tls_server(validity_days=150)
    expiring = await tls_server(validity_days=90, age_days=87, filename_hint="exp")

    engine = SSLCheckEngine(
        handshake_samples=6,
        min_samples=5,
        warmup_handshakes=0,
        connect_timeout=3,
        handshake_timeout=6,
    )
    unreachable_host, unreachable_port = unreachable_target
    targets = [
        SSLTarget("localhost", healthy.port, pinned_ip="127.0.0.1"),
        SSLTarget("localhost", expiring.port, pinned_ip="127.0.0.1"),
        SSLTarget(unreachable_host, unreachable_port),
    ]
    results = await engine.check_targets(targets)
    policy = PolicyConfig(min_days_remaining=30)
    for result in results:
        evaluate_policy(result, policy)
    return results


class TestHostStatsAggregation:
    async def test_one_row_per_target(self, mixed_fleet: List[SSLResult]) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = analyzer.get_target_statistics()
        assert len(stats) == 3

    async def test_healthy_target_stats(self, mixed_fleet: List[SSLResult]) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        by_target = {s.target: s for s in analyzer.get_target_statistics()}
        healthy = next(
            s
            for t, s in by_target.items()
            if s.cert_expiry_days_min and s.cert_expiry_days_min > 100
        )
        assert healthy.measured_checks == 1
        assert healthy.successful_checks == 1
        assert healthy.success_rate == 100.0
        assert healthy.tls13_rate == 100.0
        assert healthy.percentiles_refused is False
        assert healthy.p95_latency > 0

    async def test_unreachable_target_no_fabricated_values(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        """The single most load-bearing assertion in this file: an
        unreachable target must never get a 0 where a real measurement would
        go — a 0 for cert_expiry_days_min reads as 'expires today'."""
        analyzer = SSLAnalyzer(mixed_fleet)
        by_target = {s.target: s for s in analyzer.get_target_statistics()}
        dead = next(s for s in by_target.values() if s.measured_checks == 0)
        assert dead.cert_expiry_days_min is None
        assert dead.cert_expiry_days_avg is None
        assert dead.certificates_observed == 0

    async def test_success_rate_over_evaluated_rows_only(
        self, tls_server: TLSServerFactory
    ) -> None:
        """With no policy evaluated (compliant stays None everywhere),
        success_rate must fall back to the measured rate rather than reading
        0% for a fleet of perfectly healthy endpoints."""
        handle = await tls_server()
        engine = SSLCheckEngine(
            handshake_samples=1, warmup_handshakes=0, connect_timeout=3
        )
        result = await engine.check_target(
            SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
        )
        # Deliberately NOT calling evaluate_policy — compliant stays None.
        analyzer = SSLAnalyzer([result])
        stats = analyzer.get_target_statistics()[0]
        assert stats.success_rate == 100.0

    async def test_histograms_merged_not_averaged(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        """Percentiles come from a merged histogram; averaging per-check
        percentiles produces a different, wrong number."""
        merged = [r for r in mixed_fleet if r.handshake_histogram is not None]
        combined = LatencyHistogram.merge_all(
            [r.handshake_histogram for r in merged if r.handshake_histogram]
        )
        total_samples = sum(len(r.handshake_samples_ms) for r in merged)
        assert combined.count == total_samples


class TestExpiryTimeline:
    """Items 42, 43 — unreachable targets go to 'unknown', never the most
    urgent bucket."""

    async def test_unreachable_target_in_unknown_bucket(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        timeline = {g["label"]: g for g in expiry_timeline(mixed_fleet)}
        assert timeline["unknown"]["count"] == 1

    async def test_expiring_target_in_correct_bucket(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        timeline = {g["label"]: g for g in expiry_timeline(mixed_fleet)}
        # The 90-day cert with 3 days left lands under the 7-day bucket.
        assert timeline["<7d"]["count"] == 1

    def test_empty_results(self) -> None:
        timeline = expiry_timeline([])
        assert all(g["count"] == 0 for g in timeline if g["label"] != "unknown")


class TestMetricNamespace:
    """Item 50 — the metric names a Threshold may reference."""

    async def test_cert_expiry_days_present_when_measured(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = {s.target: s for s in analyzer.get_target_statistics()}
        measured = next(s for s in stats.values() if s.measured_checks > 0)
        namespace = build_ssl_metric_namespace(measured)
        assert "cert_expiry_days" in namespace

    async def test_cert_expiry_days_absent_when_unreachable(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = {s.target: s for s in analyzer.get_target_statistics()}
        dead = next(s for s in stats.values() if s.measured_checks == 0)
        namespace = build_ssl_metric_namespace(dead)
        assert "cert_expiry_days" not in namespace

    async def test_sample_dependent_metrics_dropped_when_unmeasured(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = {s.target: s for s in analyzer.get_target_statistics()}
        dead = next(s for s in stats.values() if s.measured_checks == 0)
        namespace = build_ssl_metric_namespace(dead)
        assert "p95_handshake_ms" not in namespace
        assert "avg_handshake_ms" not in namespace

    async def test_percentiles_dropped_when_refused(
        self, tls_server: TLSServerFactory
    ) -> None:
        """Item 57 — withheld percentiles must not appear in the namespace as
        0.0, or a threshold against them passes vacuously."""
        handle = await tls_server()
        engine = SSLCheckEngine(
            handshake_samples=2,
            min_samples=5,
            warmup_handshakes=0,
            connect_timeout=3,
            handshake_timeout=6,
        )
        result = await engine.check_target(
            SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
        )
        analyzer = SSLAnalyzer([result])
        stats = analyzer.get_target_statistics()[0]
        namespace = build_ssl_metric_namespace(stats)
        assert "p95_handshake_ms" not in namespace
        # Mean is exact at any sample count and must survive.
        assert "avg_handshake_ms" in namespace

    def test_metric_names_catches_typo_before_run(self) -> None:
        names = ssl_metric_names()
        assert "cert_expiry_days" in names
        assert "p95_handshake_ms" in names
        assert "cert_expiry_dayz" not in names


class TestThresholdVacuousPass:
    """Every test in this class asserts a threshold FAILS in a situation
    where a naive implementation would let it pass."""

    async def test_unreachable_target_fails_expiry_threshold(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = {s.target: s for s in analyzer.get_target_statistics()}
        dead = next(s for s in stats.values() if s.measured_checks == 0)
        namespace = build_ssl_metric_namespace(dead)
        results = evaluate_thresholds(
            [parse_threshold("cert_expiry_days>30")], namespace
        )
        assert thresholds_passed(results) is False
        assert results[0].error is not None

    async def test_healthy_target_passes_same_threshold(
        self, mixed_fleet: List[SSLResult]
    ) -> None:
        analyzer = SSLAnalyzer(mixed_fleet)
        stats = {s.target: s for s in analyzer.get_target_statistics()}
        healthy = next(
            s
            for s in stats.values()
            if s.cert_expiry_days_min and s.cert_expiry_days_min > 100
        )
        namespace = build_ssl_metric_namespace(healthy)
        results = evaluate_thresholds(
            [parse_threshold("cert_expiry_days>30")], namespace
        )
        assert thresholds_passed(results) is True

    async def test_withheld_percentile_fails_not_passes_on_zero(
        self, tls_server: TLSServerFactory
    ) -> None:
        handle = await tls_server()
        engine = SSLCheckEngine(
            handshake_samples=2,
            min_samples=5,
            warmup_handshakes=0,
            connect_timeout=3,
            handshake_timeout=6,
        )
        result = await engine.check_target(
            SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
        )
        analyzer = SSLAnalyzer([result])
        stats = analyzer.get_target_statistics()[0]
        namespace = build_ssl_metric_namespace(stats)
        results = evaluate_thresholds(
            [parse_threshold("p95_handshake_ms<10000")], namespace
        )
        # A withheld p95 defaulting to 0.0 would pass this trivially.
        assert thresholds_passed(results) is False


# --- 0.6.3: a metric without data is left out of the thresholds
ALWAYS_DEFINED = {
    "total_checks",
    "measured_checks",
    "successful_checks",
    "success_rate",
    "failure_rate",
}


def _result(measured: bool = True, **fields: Any) -> SSLResult:
    """A result with every rate assessed, unless `fields` says otherwise."""
    now = datetime.now(timezone.utc)
    base: Dict[str, Any] = {
        "host": "a.test",
        "port": 443,
        "starttls": StartTLSProtocol.NONE,
        "status": HandshakeStatus.OK if measured else HandshakeStatus.TCP_REFUSED,
        "start_time": 0.0,
        "end_time": 0.1,
        "measured": measured,
    }
    if measured:
        base.update(
            handshake_ms=12.0,
            dns_ms=1.0,
            tcp_connect_ms=2.0,
            starttls_ms=3.0,
            tls_version=TLSVersion.TLSV1_3,
            forward_secrecy=True,
            hostname_match=HostnameMatch.MATCH,
            certificate=CertificateInfo(
                subject_dn="CN=a.test",
                issuer_dn="CN=CA",
                serial_number="01",
                version="v3",
                signature_hash="sha256",
                public_key=PublicKeyInfo(key_type=KeyType.ECDSA, key_size=256),
                lifetime=LifetimeAudit(
                    not_before=now - timedelta(days=10),
                    not_after=now + timedelta(days=80),
                    lifetime_days=90,
                    days_remaining=80,
                    verdict=LifetimeVerdict.COMPLIANT,
                ),
                self_signed=False,
            ),
        )
    base.update(fields)
    return SSLResult(**base)


def _namespace(*results: SSLResult) -> Dict[str, float]:
    stats = SSLAnalyzer(list(results)).get_target_statistics()
    assert len(stats) == 1
    return build_ssl_metric_namespace(stats[0])


def _certificate(**fields: Any) -> CertificateInfo:
    certificate = _result().certificate
    assert certificate is not None
    return replace(certificate, **fields)


class TestMetricsWithoutData:
    def test_unreachable_target_keeps_only_counts_and_outcome_rates(self) -> None:
        """Compared as a whole set, so a new metric cannot be forgotten."""
        assert set(_namespace(_result(measured=False))) == ALWAYS_DEFINED

    @pytest.mark.parametrize("metric", sorted(ssl_metric_names() - ALWAYS_DEFINED))
    @pytest.mark.parametrize("comparison", ["==0", "<=100", ">=0"])
    def test_no_gate_passes_for_an_unreachable_target(
        self, metric: str, comparison: str
    ) -> None:
        threshold = parse_threshold(f"{metric}{comparison}")
        analyzer = SSLAnalyzer([_result(measured=False)])
        (outcome,) = analyzer.get_thresholds_report([threshold])["a.test:443"]
        assert outcome.passed is False
        assert outcome.error == (
            f"{metric} was not measured: no handshake with this target completed"
        )

    def test_nothing_is_dropped_when_everything_was_assessed(self) -> None:
        missing = ssl_metric_names() - set(_namespace(_result()))
        # Both need an option or an interpreter this result did not have.
        assert missing == {"resumption_rate", "avg_chain_bytes"}

    @pytest.mark.parametrize(
        "fields, dropped",
        [
            ({"starttls_ms": None}, {"avg_starttls_ms"}),
            ({"forward_secrecy": None}, {"forward_secrecy_rate"}),
            (
                {"hostname_match": HostnameMatch.NOT_CHECKED},
                {"hostname_match_rate"},
            ),
            (
                {"tls_version": TLSVersion.UNKNOWN},
                {"tls13_rate", "deprecated_tls_rate"},
            ),
            (
                {"certificate": None},
                {
                    "cert_expiry_days",
                    "weak_key_rate",
                    "weak_signature_rate",
                    "self_signed_rate",
                    "expired_rate",
                    "must_staple_rate",
                    "revocation_source_rate",
                    "lifetime_compliant_rate",
                    "lifetime_fails_next_renewal_rate",
                },
            ),
        ],
    )
    def test_measured_target_drops_only_what_it_lacks(
        self, fields: Dict[str, Any], dropped: set[str]
    ) -> None:
        full = set(_namespace(_result()))
        assert full - set(_namespace(_result(**fields))) == dropped

    @pytest.mark.parametrize(
        "fields, dropped",
        [
            (
                {"public_key": PublicKeyInfo(key_type=KeyType.UNKNOWN)},
                {"weak_key_rate"},
            ),
            ({"signature_hash": None}, {"weak_signature_rate"}),
            ({"self_issued": True, "self_signed": None}, {"self_signed_rate"}),
            (
                {"lifetime": None},
                {
                    "cert_expiry_days",
                    "expired_rate",
                    "lifetime_compliant_rate",
                    "lifetime_fails_next_renewal_rate",
                },
            ),
        ],
    )
    def test_verdict_not_reached_is_not_a_clean_result(
        self, fields: Dict[str, Any], dropped: set[str]
    ) -> None:
        full = set(_namespace(_result()))
        partial = _namespace(_result(certificate=_certificate(**fields)))
        assert full - set(partial) == dropped

    def test_certificate_older_than_the_lifetime_schedule(self) -> None:
        """It has no cap to be compliant with, but its expiry is known."""
        lifetime = _certificate().lifetime
        assert lifetime is not None
        old = replace(lifetime, verdict=LifetimeVerdict.UNKNOWN, expired=True)
        namespace = _namespace(_result(certificate=_certificate(lifetime=old)))
        assert "lifetime_fails_next_renewal_rate" not in namespace
        assert namespace["expired_rate"] == 100.0

    def test_ed25519_signature_counts_as_assessed(self, tmp_path: Path) -> None:
        """It has no separate hash, which must not read as unknown."""
        _, _, x509_certificate = make_cert(tmp_path, key=make_key("ed25519"))
        der = x509_certificate.public_bytes(serialization.Encoding.DER)
        certificate = parse_certificate(der)
        assert certificate.signature_hash is None
        namespace = _namespace(_result(certificate=certificate))
        assert namespace["weak_signature_rate"] == 0.0

    def test_rate_counts_only_the_assessed_rows(self) -> None:
        weak = PublicKeyInfo(key_type=KeyType.RSA, key_size=1024, weak=True)
        namespace = _namespace(
            _result(certificate=_certificate(public_key=weak)),
            _result(measured=False),
            _result(certificate=None),
        )
        assert namespace["weak_key_rate"] == 100.0

    def test_withheld_percentile_names_min_samples(self) -> None:
        analyzer = SSLAnalyzer([_result(handshake_samples_refused=True)])
        threshold = parse_threshold("p95_latency<500")
        (outcome,) = analyzer.get_thresholds_report([threshold])["a.test:443"]
        assert outcome.passed is False
        assert outcome.error is not None and "--min-samples" in outcome.error

    def test_overall_counts_with_mixed_results(self) -> None:
        """Verdicts that were not reached are counted in no category."""
        weak = PublicKeyInfo(key_type=KeyType.RSA, key_size=1024, weak=True)
        overall = SSLAnalyzer(
            [
                _result(certificate=_certificate(public_key=weak)),
                _result(host="b.test", certificate=None),
                _result(host="c.test", measured=False),
            ]
        ).get_overall_statistics()
        assert overall["weak_key_targets"] == 1
        assert overall["expired_targets"] == 0
        assert overall["deprecated_tls_targets"] == 0
