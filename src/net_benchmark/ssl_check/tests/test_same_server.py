"""--- 0.6.3: every check of a target talks to the server the handshake used.

With --resolve, four checks looked the name up in DNS and tested another
server; with --sni-hostname, --measure-0rtt connected to that host. A server that
accepted connections and never answered kept --deep-introspection busy for
minutes.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from typing import Any, AsyncIterator, Tuple

import pytest

pytest.importorskip("cryptolyzer", reason="needs the [crypto] extra")
pytest.importorskip("jarm", reason="needs the [crypto] extra")

from net_benchmark.ssl_check import deep_introspection as deep  # noqa: E402
from net_benchmark.ssl_check.core import SSLCheckEngine, SSLTarget  # noqa: E402
from net_benchmark.ssl_check.handshake import HandshakeStatus  # noqa: E402
from net_benchmark.ssl_check.zero_rtt import (  # noqa: E402
    _connect_arguments,
    openssl_available,
)

from .conftest import make_key  # noqa: E402

# RFC 6761: never resolves, so a check that looks it up cannot pass.
NAME = "pinned.invalid"


def _engine(**options: Any) -> SSLCheckEngine:
    return SSLCheckEngine(
        warmup_handshakes=0, max_retries=0, connect_timeout=5, **options
    )


@pytest.fixture
async def silent_server() -> AsyncIterator[Tuple[int, list[float]]]:
    """Accepts, reads, never answers. Yields its port and connection times."""
    seen: list[float] = []

    async def _handle(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        seen.append(time.monotonic())
        with contextlib.suppress(ConnectionError):
            await reader.read()
        writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1], seen


@pytest.mark.parametrize("sni", [None, "other.invalid"])
async def test_pinned_name_that_is_not_in_dns(tls_server, sni: Any) -> None:
    handle = await tls_server(key=make_key("rsa2048"))
    engine = _engine(
        deep_introspection=True,
        simulate_clients=True,
        jarm=True,
        measure_zero_rtt=openssl_available(),
        server_hostname=sni,
    )
    result = await engine.check_target(
        SSLTarget(NAME, handle.port, pinned_ip="127.0.0.1")
    )
    await engine.aclose()

    assert result.status is HandshakeStatus.OK, result.error_message
    checked = result.deep_introspection
    assert checked is not None and checked.versions is not None
    assert checked.versions.error is None
    assert checked.versions.versions == ["TLS 1.2", "TLS 1.3"]
    assert checked.named_groups is not None and checked.named_groups.groups
    assert result.client_simulation is not None
    assert result.client_simulation.error is None
    assert result.client_simulation.entries
    assert result.jarm is not None and result.jarm.error is None
    if openssl_available():
        assert result.zero_rtt_timing is not None
        assert result.zero_rtt_timing.full_handshake_ms is not None


def test_cryptolyzer_client_connects_to_the_address_and_names_the_host() -> None:
    client = deep._make_client(NAME, 443, deep.ProbeLink(address="127.0.0.1"))
    assert client.address == NAME  # what the analyzers put into SNI
    assert str(client.ip) == "127.0.0.1"
    assert client.l4_socket_params.timeout == 5.0


@pytest.mark.parametrize(
    "arguments, expected",
    [
        (("a.test", None, True), ["a.test:443", "-servername", "a.test"]),
        (
            ("a.test", "2001:db8::1", True),
            ["[2001:db8::1]:443", "-servername", "a.test"],
        ),
        (("a.test", "192.0.2.1", False), ["192.0.2.1:443", "-noservername"]),
        (("192.0.2.1", None, True), ["192.0.2.1:443"]),
    ],
)
def test_openssl_arguments(arguments: Any, expected: list[str]) -> None:
    host, address, send_sni = arguments
    assert _connect_arguments(host, 443, address, send_sni) == ["-connect", *expected]


async def test_silent_target_is_not_probed_further(silent_server) -> None:
    port, seen = silent_server
    engine = _engine(
        deep_introspection=True, simulate_clients=True, handshake_timeout=0.5
    )
    started = time.monotonic()
    result = await engine.check_target(SSLTarget("127.0.0.1", port))
    await engine.aclose()
    assert time.monotonic() - started < 5
    assert len(seen) == 1
    assert result.status is HandshakeStatus.HANDSHAKE_TIMEOUT
    for check in (result.deep_introspection, result.client_simulation):
        assert check is not None and check.error is not None
        assert "no answer from this target (handshake_timeout)" in check.error


async def test_target_that_goes_silent_during_the_scan(silent_server) -> None:
    """The handshake worked, then the server stopped answering, as a rate limit
    does. All probes together give up after _MAX_UNANSWERED handshakes."""
    port, seen = silent_server
    link = deep.ProbeLink(address="127.0.0.1", timeout=0.1)
    executor = deep.default_crypto_executor(1)
    started = time.monotonic()
    result = await deep.probe_deep_introspection(
        NAME, port, executor=executor, link=link
    )
    executor.shutdown(wait=True)
    assert time.monotonic() - started < 15
    # One plain connection per probe besides the unanswered handshakes.
    assert len(seen) <= deep._MAX_UNANSWERED + 7
    assert result.vulnerabilities is not None
    assert result.vulnerabilities.error is not None
    assert "TargetSilentError" in result.vulnerabilities.error


def test_an_answer_resets_the_count() -> None:
    from cryptolyzer.common.exception import NetworkError, NetworkErrorType

    link = deep.ProbeLink(address="127.0.0.1", timeout=0.01)
    client = deep._make_client(NAME, 1, link)
    link.unanswered = deep._MAX_UNANSWERED - 1
    with pytest.raises(NetworkError) as refused:
        client.do_tls_handshake(None)
    assert refused.value.error is NetworkErrorType.NO_CONNECTION
    assert link.unanswered == 0
