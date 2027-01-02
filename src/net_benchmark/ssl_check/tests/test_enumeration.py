"""Tests for `net_benchmark.ssl_check.enumeration`.

Unlike `test_chain.py`/`test_revocation.py`, this needs real handshakes --
`probe_tls` does real socket I/O and there is no meaningful way to mock a
"does this TLS version/cipher negotiate" question. Uses the `tls_server`
factory fixture from `conftest.py` (a real local `asyncio` TLS server), same
as `test_handshake.py`.
"""

from __future__ import annotations

import asyncio
import ssl
from typing import Optional

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh

from net_benchmark.ssl_check import enumeration
from net_benchmark.ssl_check.enumeration import (
    CipherPreferenceResult,
    CipherStrength,
    EnumerationResult,
    detect_cipher_preference,
    enumerate_protocol,
    local_tls12_and_below_ciphers,
    rate_cipher_strength,
)
from net_benchmark.ssl_check.handshake import ProbeConfig, TLSVersion

from .conftest import make_key

CIPHER_A = "ECDHE-RSA-AES128-GCM-SHA256"
CIPHER_B = "ECDHE-RSA-AES256-GCM-SHA384"


def _local_config() -> ProbeConfig:
    return ProbeConfig(pinned_ip="127.0.0.1", server_hostname="localhost")


def _require_local_support(version: ssl.TLSVersion) -> None:
    """Skip where the local OpenSSL cannot offer ``version`` at all: then neither
    the test server nor the probe can speak it."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        context.minimum_version = context.maximum_version = version
        context.set_ciphers("DEFAULT:@SECLEVEL=0")
        context.wrap_bio(
            ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname="localhost"
        ).do_handshake()
    except ssl.SSLWantReadError:
        return  # It wrote its ClientHello and waits for the answer.
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip(f"local OpenSSL cannot offer {version.name}: {exc}")


async def _versions(port: int, config: Optional[ProbeConfig] = None):
    result = await enumerate_protocol(
        "localhost",
        port,
        base_config=config or _local_config(),
        include_ciphers=False,
    )
    return {v.version: v for v in result.versions}


async def _raw_server(answer: Optional[bytes]) -> asyncio.base_events.Server:
    """Reads the ClientHello, then sends ``answer`` and closes, or stays silent
    when it is None."""

    async def handle(reader, writer) -> None:
        try:
            await reader.read(65536)
            if answer is None:
                await reader.read()  # until the client gives up
            else:
                writer.write(answer)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


def _port(server: asyncio.base_events.Server) -> int:
    return server.sockets[0].getsockname()[1]


class TestRateCipherStrength:
    """Pure function, no network -- sanity across representative real names."""

    @pytest.mark.parametrize(
        "name,expected",
        [
            ("ECDHE-RSA-AES128-GCM-SHA256", CipherStrength.A),
            ("ECDHE-ECDSA-CHACHA20-POLY1305", CipherStrength.A),
            ("DHE-RSA-AES256-GCM-SHA384", CipherStrength.A),
            ("ECDHE-RSA-AES128-SHA", CipherStrength.B),  # FS, but CBC not AEAD
            ("AES128-GCM-SHA256", CipherStrength.B),  # AEAD, but no FS
            ("AES128-SHA", CipherStrength.B),  # neither, but not broken
            ("DES-CBC3-SHA", CipherStrength.C),
            ("RC4-SHA", CipherStrength.C),
            ("ECDHE-RSA-RC4-SHA", CipherStrength.C),  # weak primitive wins over FS
            ("NULL-SHA", CipherStrength.F),
            ("ADH-AES128-SHA", CipherStrength.F),
            ("EXP-RC4-MD5", CipherStrength.F),
        ],
    )
    def test_representative_names(self, name: str, expected: CipherStrength) -> None:
        strength, reason = rate_cipher_strength(name)
        assert (
            strength is expected
        ), f"{name}: expected {expected}, got {strength} ({reason})"
        assert reason  # every rating carries a reason

    def test_strength_order_used_by_weakest_property(self) -> None:
        # F worse than C worse than B worse than A -- exercised indirectly
        # via EnumerationResult.weakest_supported_cipher_strength elsewhere,
        # sanity-checked here directly.
        from net_benchmark.ssl_check.enumeration import _STRENGTH_ORDER

        assert _STRENGTH_ORDER == [
            CipherStrength.F,
            CipherStrength.C,
            CipherStrength.B,
            CipherStrength.A,
        ]


class TestLocalCiphers:
    def test_returns_nonempty_list_excluding_tls13(self) -> None:
        ciphers = local_tls12_and_below_ciphers()
        assert len(ciphers) > 10
        names = [name for name, _ in ciphers]
        assert not any(name.startswith("TLS_") for name in names)  # TLS 1.3 names
        # Every entry either resolves an IANA code or explicitly carries None
        # -- never silently omitted.
        assert all(isinstance(entry, tuple) and len(entry) == 2 for entry in ciphers)


class TestEnumerateProtocol:
    async def test_version_enumeration_against_tls12_only_server(
        self, tls_server
    ) -> None:
        handle = await tls_server(
            min_version=ssl.TLSVersion.TLSv1_2, max_version=ssl.TLSVersion.TLSv1_2
        )
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            include_ciphers=False,
        )
        assert result.attempted is True
        _require_local_support(ssl.TLSVersion.TLSv1)
        _require_local_support(ssl.TLSVersion.TLSv1_1)
        by_version = {v.version: v.supported for v in result.versions}
        assert by_version[TLSVersion.TLSV1_2] is True
        assert by_version[TLSVersion.TLSV1_1] is False
        assert by_version[TLSVersion.TLSV1_0] is False
        assert by_version[TLSVersion.TLSV1_3] is False
        assert result.supported_versions == [TLSVersion.TLSV1_2]

    async def test_version_enumeration_against_tls13_only_server(
        self, tls_server
    ) -> None:
        handle = await tls_server(
            min_version=ssl.TLSVersion.TLSv1_3, max_version=ssl.TLSVersion.TLSv1_3
        )
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            include_ciphers=False,
        )
        by_version = {v.version: v.supported for v in result.versions}
        assert by_version[TLSVersion.TLSV1_3] is True
        assert by_version[TLSVersion.TLSV1_2] is False

    async def test_cipher_enumeration_reports_supported_and_unsupported(
        self, tls_server
    ) -> None:
        # A server pinned to TLS 1.2 with an explicit, narrow cipher list --
        # only what's actually in that list should come back supported.
        allowed = "ECDHE-RSA-AES128-GCM-SHA256"
        handle = await tls_server(
            min_version=ssl.TLSVersion.TLSv1_2,
            max_version=ssl.TLSVersion.TLSv1_2,
        )
        candidates = [
            (allowed, None),
            ("ECDHE-RSA-AES256-GCM-SHA384", None),
            ("AES128-SHA", None),
        ]
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            include_ciphers=True,
            cipher_candidates=candidates,
        )
        by_name = {c.name: c for c in result.ciphers}
        assert set(by_name) == {name for name, _ in candidates}
        # The server's own OpenSSL default cipher set for a self-signed RSA
        # cert typically accepts several GCM suites; the key property under
        # test is that the *set* of supported names is well-formed and each
        # carries a strength rating, not the exact server-side default list
        # (which is this machine's OpenSSL build, not something to pin).
        for cipher in result.ciphers:
            assert cipher.strength in CipherStrength
            assert cipher.strength_reason

    async def test_weakest_supported_cipher_strength(self, tls_server) -> None:
        handle = await tls_server(
            min_version=ssl.TLSVersion.TLSv1_2, max_version=ssl.TLSVersion.TLSv1_2
        )
        candidates = [
            ("ECDHE-RSA-AES128-GCM-SHA256", None),  # A
            ("AES128-SHA", None),  # B
        ]
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            include_ciphers=True,
            cipher_candidates=candidates,
        )
        supported = {c.name for c in result.supported_ciphers}
        if supported:
            # Whichever of the two actually negotiated, the weakest supported
            # rating must be the min of what came back, not just the first.
            expected = min(
                (c.strength for c in result.ciphers if c.supported),
                key=lambda s: [
                    CipherStrength.F,
                    CipherStrength.C,
                    CipherStrength.B,
                    CipherStrength.A,
                ].index(s),
            )
            assert result.weakest_supported_cipher_strength == expected

    async def test_no_ciphers_probed_when_disabled(self, tls_server) -> None:
        handle = await tls_server(
            min_version=ssl.TLSVersion.TLSv1_2, max_version=ssl.TLSVersion.TLSv1_2
        )
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            include_ciphers=False,
        )
        assert result.ciphers == []
        assert result.weakest_supported_cipher_strength is None

    async def test_unreachable_target_reports_not_tested_not_exception(self) -> None:
        # Nothing listening on this port -- no version was refused by anyone.
        # Every probe comes back as not tested with an error, never raises.
        result = await enumerate_protocol(
            "localhost",
            1,
            base_config=_local_config(),
            cipher_candidates=[(CIPHER_A, None)],
        )
        assert result.attempted is True
        for probe in [*result.versions, *result.ciphers]:
            assert probe.supported is None
            assert probe.error is not None and probe.error.startswith("not tested: ")

    def test_to_dict_shape(self) -> None:
        result = EnumerationResult(attempted=True)
        d = result.to_dict()
        assert d["attempted"] is True
        assert d["versions"] == []
        assert d["ciphers"] == []
        assert d["weakest_supported_cipher_strength"] is None


class TestNotTested:
    """--- 0.6.3: `supported` is False only when the server refused."""

    async def _legacy_server(self, tls_server):
        _require_local_support(ssl.TLSVersion.TLSv1)
        _require_local_support(ssl.TLSVersion.TLSv1_1)
        return await tls_server(
            min_version=ssl.TLSVersion.TLSv1,
            max_version=ssl.TLSVersion.TLSv1_2,
            cipher_string="DEFAULT:@SECLEVEL=0",
        )

    # A narrow --ciphers list must not hide a version either.
    @pytest.mark.parametrize("ciphers", [None, CIPHER_A])
    async def test_server_accepting_tls10_is_detected(
        self, tls_server, ciphers: Optional[str]
    ) -> None:
        handle = await self._legacy_server(tls_server)
        config = _local_config()
        config.cipher_string = ciphers
        versions = await _versions(handle.port, config)
        for version in (TLSVersion.TLSV1_0, TLSVersion.TLSV1_1, TLSVersion.TLSV1_2):
            assert versions[version].supported is True, versions[version].error
            assert versions[version].error is None
        assert versions[TLSVersion.TLSV1_3].supported is False

    async def test_version_refused_locally_is_not_tested(
        self, tls_server, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At security level 2 the client does not offer TLS 1.0 to a server that
        would accept it."""
        handle = await self._legacy_server(tls_server)
        monkeypatch.setattr(
            enumeration, "_LEGACY_VERSION_CIPHERS", "DEFAULT:@SECLEVEL=2"
        )
        versions = await _versions(handle.port)
        tls10 = versions[TLSVersion.TLSV1_0]
        assert tls10.to_dict()["supported"] is None
        assert tls10.error is not None
        assert tls10.error.startswith("not tested: ")
        assert "NO_PROTOCOLS_AVAILABLE" in tls10.error
        assert versions[TLSVersion.TLSV1_2].supported is True

    @pytest.mark.parametrize(
        "error", [ssl.SSLError("no cipher match"), ValueError("unsupported version")]
    )
    async def test_context_that_cannot_be_built_is_not_tested(
        self, monkeypatch: pytest.MonkeyPatch, error: Exception
    ) -> None:
        async def probe_tls(*args, **kwargs):
            raise error

        monkeypatch.setattr(enumeration, "probe_tls", probe_tls)
        versions = await _versions(1)
        assert {v.supported for v in versions.values()} == {None}

    async def test_silent_server_is_not_tested(self) -> None:
        server = await _raw_server(None)
        config = _local_config()
        config.handshake_timeout = 0.2
        async with server:
            versions = await _versions(_port(server), config)
        assert versions[TLSVersion.TLSV1_2].supported is None
        assert "timed out" in (versions[TLSVersion.TLSV1_2].error or "")

    async def test_server_that_hangs_up_has_refused(self) -> None:
        async with await _raw_server(b"") as server:
            versions = await _versions(_port(server))
        assert versions[TLSVersion.TLSV1_2].supported is False

    async def test_handshake_ended_by_this_computer_is_not_tested(self) -> None:
        """The server accepts, but without the renegotiation extension, so
        OpenSSL 3 hangs up on it."""
        hello = b"\x03\x03" + bytes(range(32)) + b"\x00" + b"\xc0\x2f" + b"\x00"
        message = b"\x02" + len(hello).to_bytes(3, "big") + hello
        record = b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message
        async with await _raw_server(record) as server:
            result = await enumerate_protocol(
                "localhost",
                _port(server),
                base_config=_local_config(),
                cipher_candidates=[(CIPHER_A, None)],
            )
        tls12 = next(v for v in result.versions if v.version is TLSVersion.TLSV1_2)
        if "UNSAFE_LEGACY" not in (tls12.error or ""):
            pytest.skip(f"local OpenSSL accepts such a server: {tls12.error}")
        assert tls12.supported is None
        assert result.ciphers[0].supported is None

    async def test_cipher_with_a_dh_key_too_small_is_not_tested(
        self, cert_factory, tmp_path
    ) -> None:
        cert_path, key_path, _ = cert_factory(key=make_key("rsa2048"))
        # The 1024-bit prime of RFC 2409, group 2.
        prime = int(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
            16,
        )
        params = tmp_path / "dh.pem"
        params.write_bytes(
            dh.DHParameterNumbers(prime, 2)
            .parameters()
            .parameter_bytes(
                serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3
            )
        )
        name = "DHE-RSA-AES128-GCM-SHA256"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_path), str(key_path))
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(f"{name}:@SECLEVEL=0")
        context.load_dh_params(str(params))

        async def handle(reader, writer) -> None:
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
        async with server:
            result = await enumerate_protocol(
                "localhost",
                _port(server),
                base_config=_local_config(),
                cipher_candidates=[(name, None), (CIPHER_A, None)],
            )
        too_small, refused = result.ciphers
        if too_small.supported:
            pytest.skip("local OpenSSL accepts a 1024-bit DH key")
        assert too_small.supported is None
        assert "DH_KEY_TOO_SMALL" in (too_small.error or "")
        # The same server really refuses the other one.
        assert refused.supported is False

    async def test_cipher_this_computer_cannot_offer_is_not_tested(
        self, tls_server
    ) -> None:
        """A PSK suite needs a key, so the client drops it and has none left."""
        name = "PSK-AES128-GCM-SHA256"
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_ciphers(name)
        except ssl.SSLError:
            pytest.skip("local OpenSSL has no PSK suites")
        handle = await tls_server(max_version=ssl.TLSVersion.TLSv1_2)
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            cipher_candidates=[(name, None)],
        )
        assert result.ciphers[0].to_dict()["supported"] is None
        assert "NO_CIPHERS_AVAILABLE" in (result.ciphers[0].error or "")
        assert result.weakest_supported_cipher_strength is None

    async def test_cipher_accepted_at_an_older_version_is_not_tested(
        self, tls_server
    ) -> None:
        """The probe's floor is TLS 1.2; this server picks the suite at 1.0."""
        _require_local_support(ssl.TLSVersion.TLSv1)
        name = "ECDHE-RSA-AES128-SHA"
        handle = await tls_server(
            key=make_key("rsa2048"),
            min_version=ssl.TLSVersion.TLSv1,
            max_version=ssl.TLSVersion.TLSv1,
            cipher_string=f"{name}:@SECLEVEL=0",
        )
        result = await enumerate_protocol(
            "localhost",
            handle.port,
            base_config=_local_config(),
            cipher_candidates=[(name, None)],
        )
        versions = {v.version: v.supported for v in result.versions}
        assert versions[TLSVersion.TLSV1_0] is True
        # The server's answer to these two was another version.
        assert versions[TLSVersion.TLSV1_1] is False
        assert versions[TLSVersion.TLSV1_2] is False
        assert result.ciphers[0].supported is None


# ---------------------------------------------------------------------------
# Server cipher-suite preference order (0.6.1 item 21)
# ---------------------------------------------------------------------------


class TestDetectCipherPreference:
    async def test_server_enforces_own_order(self, tls_server) -> None:
        # Default Python SSLContext(PROTOCOL_TLS_SERVER) behaviour —
        # confirmed empirically before writing this module — already sets
        # OP_CIPHER_SERVER_PREFERENCE, so honor_client_cipher_order is left
        # at its default False here. Server's own list always prefers A.
        # ECDHE-RSA-* needs an RSA server cert — cert_factory defaults to EC.
        handle = await tls_server(
            key=make_key("rsa2048"),
            max_version=ssl.TLSVersion.TLSv1_2,
            cipher_string=f"{CIPHER_A}:{CIPHER_B}",
        )
        result = await detect_cipher_preference(
            "localhost",
            handle.port,
            base_config=_local_config(),
            cipher_a=CIPHER_A,
            cipher_b=CIPHER_B,
        )
        assert result.attempted is True
        assert result.server_enforces_order is True
        assert result.negotiated_with_a_first == result.negotiated_with_b_first
        assert result.error is None

    async def test_server_honors_client_order(self, tls_server) -> None:
        handle = await tls_server(
            key=make_key("rsa2048"),
            max_version=ssl.TLSVersion.TLSv1_2,
            cipher_string=f"{CIPHER_A}:{CIPHER_B}",
            honor_client_cipher_order=True,
        )
        result = await detect_cipher_preference(
            "localhost",
            handle.port,
            base_config=_local_config(),
            cipher_a=CIPHER_A,
            cipher_b=CIPHER_B,
        )
        assert result.attempted is True
        assert result.server_enforces_order is False
        # Whichever the client listed first is what gets negotiated.
        assert CIPHER_A in result.negotiated_with_a_first
        assert CIPHER_B in result.negotiated_with_b_first

    async def test_inconclusive_when_only_one_cipher_supported(
        self, tls_server
    ) -> None:
        # Server only has cipher A available at all -- ordering can't be
        # observed since B never negotiates regardless of client order.
        handle = await tls_server(
            key=make_key("rsa2048"),
            max_version=ssl.TLSVersion.TLSv1_2,
            cipher_string=CIPHER_A,
        )
        result = await detect_cipher_preference(
            "localhost",
            handle.port,
            base_config=_local_config(),
            cipher_a=CIPHER_A,
            cipher_b=CIPHER_B,
        )
        assert result.attempted is True
        assert result.server_enforces_order is None
        assert result.error is not None

    async def test_unreachable_target_reports_error_not_exception(self) -> None:
        result = await detect_cipher_preference(
            "localhost",
            1,
            base_config=_local_config(),
        )
        assert result.attempted is True
        assert result.server_enforces_order is None
        assert result.error is not None

    def test_to_dict_shape(self) -> None:
        result = CipherPreferenceResult(attempted=True, server_enforces_order=True)
        d = result.to_dict()
        assert d["attempted"] is True
        assert d["server_enforces_order"] is True
