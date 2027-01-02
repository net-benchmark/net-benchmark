"""--- 0.6.3: gates that passed or failed for the wrong reason.

An option that was dropped without a word let a CI job pass, a certificate
from a CA failed `self_signed_rate==0`, and TLS 1.0 and 1.1 were never offered,
so nothing could be said about them.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from pathlib import Path
from typing import Any, List, Optional

import pytest
from click.testing import CliRunner

from net_benchmark.http_bench.analysis import parse_threshold
from net_benchmark.ssl_check.analysis import SSLAnalyzer
from net_benchmark.ssl_check.certificate import parse_certificate
from net_benchmark.ssl_check.cli import ssl as ssl_group
from net_benchmark.ssl_check.core import (
    PolicyConfig,
    SSLCheckEngine,
    SSLResult,
    SSLTarget,
    TargetManager,
    evaluate_policy,
    parse_resolve_flags,
    unused_resolve_flags,
)
from net_benchmark.ssl_check.handshake import (
    HandshakeResult,
    HandshakeStatus,
    StartTLSProtocol,
    TLSVersion,
)

from .conftest import make_key
from .test_cli import make_cli_result

LEGACY = "DEFAULT:@SECLEVEL=0"
GATE = ["--threshold", "success_rate>=100", "--formats", "csv", "--quiet"]


@pytest.fixture
def checked(monkeypatch: pytest.MonkeyPatch) -> List[SSLTarget]:
    """Every target is healthy; records which ones were checked."""
    seen: List[SSLTarget] = []

    async def _check(self: Any, targets: Any) -> List[SSLResult]:
        seen.extend(targets)
        return [make_cli_result(host=t.host, port=t.port) for t in targets]

    monkeypatch.setattr(SSLCheckEngine, "check_targets", _check)
    return seen


def _check(tmp_path: Path, *args: str) -> Any:
    return CliRunner().invoke(
        ssl_group, ["check", *args, *GATE, "--output", str(tmp_path)]
    )


def _engine(**options: Any) -> SSLCheckEngine:
    return SSLCheckEngine(
        warmup_handshakes=0, connect_timeout=5, handshake_timeout=5, **options
    )


def _rate(result: SSLResult, spec: str) -> Any:
    ((outcome,),) = (
        SSLAnalyzer([result]).get_thresholds_report([parse_threshold(spec)]).values()
    )
    return outcome


class TestIgnoredOptions:
    @pytest.mark.parametrize(
        "args, message",
        [
            (["--resolve", "typo.test:443:192.0.2.1"], "not used by any target"),
            (
                [
                    "--resolve",
                    "a.test:443:192.0.2.1",
                    "--resolve",
                    "a.test:443:192.0.2.2",
                ],
                "a.test:443:192.0.2.1 is not used",
            ),
            (["--expected-issuer", ""], "--expected-issuer is empty"),
            (["--expected-issuer", " "], "--expected-issuer is empty"),
            (["--max-concurrent", "0"], "--max-concurrent"),
            (["--max-concurrent", "-1"], "--max-concurrent"),
            (["--crypto-executor-workers", "0"], "--crypto-executor-workers"),
            (["--connect-timeout", "nan"], "--connect-timeout"),
            (["--handshake-timeout", "0"], "--handshake-timeout"),
            (["--threshold", "expird_rate==0"], "unknown metric"),
        ],
    )
    def test_exits_2_before_any_connection(
        self, checked: List[SSLTarget], tmp_path: Path, args: List[str], message: str
    ) -> None:
        result = _check(tmp_path, "--targets", "a.test", *args)
        assert result.exit_code == 2, result.output
        assert message in " ".join(result.output.split())
        assert checked == []

    @pytest.mark.parametrize("target", ["https://A.test", "A.TEST", "a.test"])
    @pytest.mark.parametrize("pin", ["A.test:443:192.0.2.1", "a.TEST:443:192.0.2.1"])
    def test_pin_ignores_case(
        self, checked: List[SSLTarget], tmp_path: Path, target: str, pin: str
    ) -> None:
        result = _check(tmp_path, "--targets", target, "--resolve", pin)
        assert result.exit_code == 0, result.output
        assert [t.pinned_ip for t in checked] == ["192.0.2.1"]

    def test_pin_for_another_port_still_covers_the_host(self) -> None:
        values = ["a.test:8443:2001:db8::1"]
        targets = TargetManager.parse_targets_input(
            "a.test", ports=[443, 8443], resolve_map=parse_resolve_flags(values)
        ).targets
        assert {t.pinned_ip for t in targets} == {"2001:db8::1"}
        assert unused_resolve_flags(values, targets) == []


async def test_certificate_from_a_ca_is_not_self_signed(tls_server) -> None:
    handle = await tls_server(issuer_cn="Some CA")
    result = await _engine().check_target(
        SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
    )
    assert result.certificate is not None
    assert result.certificate.self_signed is None  # the signature is not checked
    assert _rate(result, "self_signed_rate==0").passed is True


async def test_self_signed_certificate_still_fails(tls_server, cert_factory) -> None:
    handle = await tls_server(common_name="localhost", issuer_cn="localhost")
    result = await _engine().check_target(
        SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
    )
    outcome = _rate(result, "self_signed_rate==0")
    assert (outcome.passed, outcome.actual) == (False, 100.0)
    _, _, cert = cert_factory(common_name="r", issuer_cn="r")
    from cryptography.hazmat.primitives.serialization import Encoding

    assert parse_certificate(cert.public_bytes(Encoding.DER)).self_signed is True


class TestDeprecatedTls:
    async def _server(self, tls_server: Any, **versions: Any) -> SSLTarget:
        handle = await tls_server(
            key=make_key("rsa2048"), cipher_string=LEGACY, **versions
        )
        return SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")

    async def test_server_with_nothing_newer_is_measured(self, tls_server) -> None:
        target = await self._server(
            tls_server,
            min_version=ssl.TLSVersion.TLSv1,
            max_version=ssl.TLSVersion.TLSv1_1,
        )
        result = await _engine(handshake_samples=3).check_target(target)
        assert result.status is HandshakeStatus.OK, result.error_message
        assert result.tls_version is TLSVersion.TLSV1_1
        assert len(result.handshake_samples_ms) == 3
        assert evaluate_policy(result, PolicyConfig()).compliant is False
        allowed = PolicyConfig(reject_deprecated_tls=False)
        assert evaluate_policy(result, allowed).compliant is True

    @pytest.mark.parametrize(
        "options",
        [{"check_deprecated_tls": True}, {"enumerate_protocol": True}],
    )
    @pytest.mark.parametrize(
        "oldest, rate",
        [(ssl.TLSVersion.TLSv1, 100.0), (ssl.TLSVersion.TLSv1_2, 0.0)],
    )
    async def test_rate_covers_versions_that_were_not_negotiated(
        self, tls_server, options: dict[str, bool], oldest: Any, rate: float
    ) -> None:
        target = await self._server(tls_server, min_version=oldest)
        result = await _engine(enumerate_ciphers=False, **options).check_target(target)
        assert result.tls_version is TLSVersion.TLSV1_3
        assert result.to_dict()["deprecated_tls_supported"] is bool(rate)
        outcome = _rate(result, "deprecated_tls_rate==0")
        assert (outcome.passed, outcome.actual) == (rate == 0, rate)

    async def test_another_failure_is_reported_as_it_was(self, tls_server) -> None:
        """TLS 1.2 is enabled, with a suite Python does not offer by default. The
        second handshake would negotiate it at TLS 1.2: not a finding about old
        versions, so the first failure stands."""
        handle = await tls_server(
            key=make_key("rsa2048"),
            cipher_string="ECDHE-RSA-AES128-SHA:@SECLEVEL=0",
            min_version=ssl.TLSVersion.TLSv1,
            max_version=ssl.TLSVersion.TLSv1_2,
        )
        result = await _engine().check_target(
            SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
        )
        assert result.measured is False
        assert result.tls_version is TLSVersion.UNKNOWN

    async def test_caller_version_range_is_not_widened(self, tls_server) -> None:
        target = await self._server(
            tls_server,
            min_version=ssl.TLSVersion.TLSv1,
            max_version=ssl.TLSVersion.TLSv1_1,
        )
        engine = _engine(min_version=ssl.TLSVersion.TLSv1_2)
        assert (await engine.check_target(target)).measured is False

    async def test_unanswered_probe_fails_the_gate(
        self, tls_server, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import net_benchmark.ssl_check.enumeration as enumeration

        async def _silent(*args: Any, **kwargs: Any) -> HandshakeResult:
            return HandshakeResult(
                host="localhost",
                port=1,
                starttls=StartTLSProtocol.NONE,
                status=HandshakeStatus.HANDSHAKE_TIMEOUT,
                start_time=0.0,
                handshake_bytes_sent=200,
            )

        monkeypatch.setattr(enumeration, "probe_tls", _silent)
        target = await self._server(tls_server)
        result = await _engine(check_deprecated_tls=True).check_target(target)
        assert result.deprecated_tls_supported is None
        outcome = _rate(result, "deprecated_tls_rate==0")
        assert outcome.passed is False
        assert outcome.error is not None and "deprecated_tls_error" in outcome.error

    @pytest.mark.parametrize(
        "threshold, extra",
        [("success_rate>=0", False), ("deprecated_tls_rate==0", True)],
    )
    def test_cli_makes_the_extra_handshake_only_for_its_threshold(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        threshold: str,
        extra: bool,
    ) -> None:
        flags: List[Optional[bool]] = []

        async def _record(self: Any, targets: Any) -> List[SSLResult]:
            await asyncio.sleep(0)
            flags.append(self.check_deprecated_tls)
            return [make_cli_result(host=t.host, port=t.port) for t in targets]

        monkeypatch.setattr(SSLCheckEngine, "check_targets", _record)
        result = _check(tmp_path, "--targets", "a.test", "--threshold", threshold)
        assert result.exit_code == 0, result.output
        assert flags == [extra]
        assert json.dumps(make_cli_result().to_dict()["deprecated_tls_error"]) == "null"
