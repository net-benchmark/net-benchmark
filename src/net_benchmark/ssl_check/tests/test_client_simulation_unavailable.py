"""--- 0.6.3: `ssl check --simulate-clients` without the `[crypto]` extra.

Separate from test_deep_introspection.py, which is skipped as a whole when
CryptoLyzer is absent. The missing package is simulated, so these tests also run
where it is installed.
"""

from __future__ import annotations

import sys

import pytest

from net_benchmark.ssl_check.core import SSLCheckEngine, SSLTarget
from net_benchmark.ssl_check.deep_introspection import (
    default_crypto_executor,
    probe_client_simulation,
)
from net_benchmark.ssl_check.handshake import HandshakeStatus

INSTALL_HINT = "pip install 'net-benchmark[crypto]'"


@pytest.fixture(autouse=True)
def without_cryptolyzer(monkeypatch: pytest.MonkeyPatch) -> None:
    """None in sys.modules makes an import raise ModuleNotFoundError. Modules
    that an earlier test loaded need it too, or importing them still works."""
    loaded = [name for name in sys.modules if name.startswith("cryptolyzer.")]
    for name in ["cryptolyzer", *loaded]:
        monkeypatch.setitem(sys.modules, name, None)


async def test_probe_reports_the_missing_extra() -> None:
    executor = default_crypto_executor(max_workers=1)
    try:
        result = await probe_client_simulation("localhost", 1, executor=executor)
    finally:
        executor.shutdown(wait=False)
    assert result.attempted is True
    assert result.entries == []
    assert result.error is not None
    assert "CryptoLyzer is not installed" in result.error
    assert INSTALL_HINT in result.error


async def test_engine_keeps_the_status_and_results_of_the_target(tls_server) -> None:
    handle = await tls_server()
    engine = SSLCheckEngine(
        handshake_samples=1,
        warmup_handshakes=0,
        connect_timeout=3,
        handshake_timeout=6,
        simulate_clients=True,
    )
    try:
        result = await engine.check_target(
            SSLTarget("localhost", handle.port, pinned_ip="127.0.0.1")
        )
    finally:
        await engine.aclose()
    assert result.status is HandshakeStatus.OK
    assert result.error_message is None
    assert result.certificate is not None
    assert result.handshake_ms is not None
    simulation = result.to_dict()["client_simulation"]
    assert simulation["entries"] == []
    assert INSTALL_HINT in simulation["error"]
