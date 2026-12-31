"""JARM server fingerprinting (0.6.2 item 24), via `pyjarm`.

Scope: JARM only, not JA4S
------------------------------
Item 24 names both JARM and JA4S. JARM ships here; JA4S does not, for two
separate, verified reasons rather than one vague "not available":

- Every maintained Python JA4S implementation found (`ja4plus`) is built
  around offline/live *packet capture* (scapy, pcap files) — a
  fundamentally different operating model than this project's own
  connect-and-handshake one. Getting JA4S here would mean either capturing
  raw packets during this project's own handshakes (a real architectural
  change, and one that commonly needs elevated privileges) or
  reimplementing JA4S's own hashing scheme independently against the
  ServerHello data already parsed elsewhere in this module.
- `ja4plus`'s JA4S support (along with every JA4+ method besides JA4
  itself) ships under FoxIO's own "FoxIO License 1.1" — not a standard MIT/
  BSD/Apache term, and its own stated scope ("academic, internal business,
  and security research use") is unclear for a project this permissive
  elsewhere, distributed for others to build on, including inside a
  commercial SaaS layer. That is a licensing call worth naming rather than
  making silently by installing it anyway.

Why `pyjarm`, verified rather than assumed
------------------------------------------------
`pyjarm` (PyPI, ISC licence, PaloAltoNetworks-maintained, zero runtime
dependencies) was checked directly before adopting it, the same way
`pkilint` and `CryptoLyzer` were: installed and run against a real live
target, producing a real, correctly-formatted 62-character JARM hash.
Its most recent release (0.0.5, Feb 2021) is old enough to be worth
naming plainly — the same "low recent activity" category of risk that
turned out to be real for `oscrypto` earlier in this project — but JARM
itself is a frozen 2020 specification with no protocol evolution to keep
pace with, unlike a live TLS stack implementation, so a library not
receiving frequent updates is a materially different risk here than it
was for `oscrypto`.

Concurrency
-------------
`pyjarm` ships native asyncio support (`Scanner.scan_async`) — no executor
bridging needed here, unlike the CryptoLyzer-backed probes in
`deep_introspection.py`. `_scan` uses pyjarm's packet builder, parser and
hash, not its `scan_async`; see its docstring for why.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional

DEFAULT_JARM_TIMEOUT = 20.0


class JarmAvailability(str, Enum):
    AVAILABLE = "available"
    NOT_INSTALLED = "not_installed"


def jarm_availability() -> JarmAvailability:
    try:
        import jarm  # noqa: F401
    except ImportError:
        return JarmAvailability.NOT_INSTALLED
    return JarmAvailability.AVAILABLE


@dataclass
class JarmResult:
    attempted: bool = False
    availability: JarmAvailability = JarmAvailability.NOT_INSTALLED
    fingerprint: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "attempted": self.attempted,
            "availability": self.availability.value,
            "fingerprint": self.fingerprint,
            "error": self.error,
        }


async def _exchange(address: str, port: int, hello: bytes) -> bytes:
    """--- 0.6.3: send one ClientHello and return the start of the answer.

    pyjarm's own version leaves the connection open when it is cancelled, which
    is what a timeout does.
    """
    reader, writer = await asyncio.open_connection(address, port)
    try:
        writer.write(hello)
        await writer.drain()
        return await reader.read(1484)  # pyjarm's own limit
    finally:
        writer.close()


async def _scan(host: str, address: str, port: int, timeout: float) -> str:
    """--- 0.6.3: what `Scanner.scan_async` does, with three differences.

    - It connects to `address` and keeps `host` for SNI, for --resolve.
    - It connects directly. pyjarm reads HTTPS_PROXY, ignores NO_PROXY, and would
      be the only check here to go through a proxy.
    - It raises when a probe could not be sent or got no answer. pyjarm logs a
      traceback and returns the all-zero fingerprint, which is also the result
      for a server that answers without TLS.

    Two probes at a time, as in pyjarm. A reset connection is an answer.
    """
    from jarm.constants import FAILED_PACKET
    from jarm.hashing.hashing import Hasher
    from jarm.scanner.scanner import Scanner

    packets = Scanner._generate_packets(dest_host=host, dest_port=port)
    answers: List[str] = []
    for start in range(0, len(packets), 2):
        pair = packets[start : start + 2]
        outcomes = await asyncio.gather(
            *(
                asyncio.wait_for(_exchange(address, port, hello), timeout)
                for _, hello in pair
            ),
            return_exceptions=True,
        )
        for packet, outcome in zip(pair, outcomes):
            if isinstance(outcome, (ConnectionResetError, BrokenPipeError)):
                answers.append(FAILED_PACKET)
            elif isinstance(outcome, asyncio.TimeoutError):
                raise TimeoutError(f"no answer within {timeout:g} s")
            elif isinstance(outcome, BaseException):
                raise outcome
            else:
                answers.append(Scanner._parse_server_hello(outcome, packet))
    return str(Hasher.jarm(",".join(answers)))


async def probe_jarm(
    host: str,
    port: int,
    *,
    timeout: float = DEFAULT_JARM_TIMEOUT,
    address: Optional[str] = None,
) -> JarmResult:
    """Compute a JARM fingerprint for `host:port`. A JARM of all zeros
    (`"00000...0"`) is itself a meaningful, valid result — it means the
    target answered none of the ten probe ClientHellos as a TLS server
    would — so it is returned as-is, not treated as a failure.

    --- 0.6.3: a target that could not be reached, or did not answer in time, has
    no fingerprint and an `error`. `address` is an IP to connect to instead of
    looking `host` up.
    """
    result = JarmResult(attempted=True)
    result.availability = jarm_availability()
    if result.availability is not JarmAvailability.AVAILABLE:
        result.error = (
            "pyjarm is not installed. JARM fingerprinting requires the "
            "[crypto] extra: pip install 'net-benchmark[crypto]'"
        )
        return result

    try:
        result.fingerprint = await _scan(host, address or host, port, timeout)
    except Exception as exc:  # noqa: BLE001 — third-party scanner, arbitrary targets
        result.error = f"{type(exc).__name__}: {exc}"
    return result


__all__ = [
    "DEFAULT_JARM_TIMEOUT",
    "JarmAvailability",
    "JarmResult",
    "jarm_availability",
    "probe_jarm",
]
