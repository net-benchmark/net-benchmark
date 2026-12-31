"""Tests for `net_benchmark.ssl_check.jarm`.

Requires the `[crypto]` extra (pyjarm) to exercise the real probe path.
"""

from __future__ import annotations

import asyncio
import contextlib
import time

import pytest

pytest.importorskip("jarm", reason="jarm.py tests require the [crypto] extra (pyjarm)")

from net_benchmark.ssl_check.jarm import (  # noqa: E402
    JarmAvailability,
    jarm_availability,
    probe_jarm,
)


class TestAvailability:
    def test_available_when_installed(self) -> None:
        assert jarm_availability() is JarmAvailability.AVAILABLE


class TestProbeJarm:
    async def test_real_local_server_produces_fingerprint(self, tls_server) -> None:
        from .conftest import make_key

        handle = await tls_server(key=make_key("rsa2048"))
        result = await probe_jarm("localhost", handle.port, timeout=10)
        assert result.attempted is True
        assert result.error is None
        assert result.fingerprint is not None
        assert len(result.fingerprint) == 62

    async def test_same_fingerprint_as_pyjarm(self, tls_server) -> None:
        from jarm.scanner.scanner import Scanner

        from .conftest import make_key

        handle = await tls_server(key=make_key("rsa2048"))
        expected, _, _ = await Scanner.scan_async(
            "127.0.0.1", handle.port, timeout=10, proxy="ignore"
        )
        result = await probe_jarm("127.0.0.1", handle.port, timeout=10)
        assert result.fingerprint == expected
        assert set(expected) != {"0"}

    async def test_plaintext_server_has_the_zero_fingerprint(self) -> None:
        """JARM's own result for "this answers, but not as a TLS server"."""

        async def _http(reader, writer) -> None:
            await reader.read(100)
            writer.write(b"HTTP/1.0 400 Bad Request\r\n\r\n")
            writer.close()

        server = await asyncio.start_server(_http, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            result = await probe_jarm("127.0.0.1", port, timeout=5)
        assert result.error is None
        assert result.fingerprint == "0" * 62

    # --- 0.6.3: the zero fingerprint was returned here too, without an error.
    async def test_unreachable_target_has_an_error_and_no_fingerprint(self) -> None:
        result = await probe_jarm("127.0.0.1", 1, timeout=5)
        assert result.attempted is True
        assert result.fingerprint is None
        assert result.error is not None and "ConnectionRefused" in result.error

    async def test_silent_target_has_an_error_and_no_fingerprint(self) -> None:
        async def _silent(reader, writer) -> None:
            with contextlib.suppress(ConnectionError):
                await reader.read()
            writer.close()

        server = await asyncio.start_server(_silent, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            started = time.monotonic()
            result = await probe_jarm("127.0.0.1", port, timeout=0.5)
        assert result.fingerprint is None
        assert result.error == "TimeoutError: no answer within 0.5 s"
        assert time.monotonic() - started < 5

    async def test_https_proxy_is_not_used(
        self, tls_server, monkeypatch: pytest.MonkeyPatch, capsys
    ) -> None:
        from .conftest import make_key

        handle = await tls_server(key=make_key("rsa2048"))
        for name in ("HTTPS_PROXY", "https_proxy"):
            monkeypatch.setenv(name, "http://127.0.0.1:1")
        result = await probe_jarm("127.0.0.1", handle.port, timeout=10)
        assert result.error is None
        assert result.fingerprint is not None and set(result.fingerprint) != {"0"}
        assert "Traceback" not in capsys.readouterr().err

    def test_to_dict_shape(self) -> None:
        from net_benchmark.ssl_check.jarm import JarmResult

        r = JarmResult(attempted=True, fingerprint="0" * 62)
        d = r.to_dict()
        assert d["attempted"] is True
        assert d["fingerprint"] == "0" * 62
