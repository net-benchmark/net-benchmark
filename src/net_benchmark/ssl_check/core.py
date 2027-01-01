"""Core SSL/TLS checking functionality.

net-benchmark 0.6.0 — SSL items 1, 2, 3, 4, 5, 33, 34, 35, 38, 40, 41, 54, 57.

Mirrors `dns_benchmark/core.py` and `http_bench/core.py`: a result dataclass, a
target manager, and an async engine with bounded concurrency, retry/backoff and
a progress callback.

Unit of measurement
-------------------
DNS produces one `DNSQueryResult` per query; HTTP one `HTTPResult` per request.
SSL produces one `SSLResult` per **host:port**, not per handshake.

That difference is deliberate. A certificate is a property of the endpoint, not
of an individual handshake, so a row-per-handshake layout would repeat the
whole parsed certificate — SANs, chain, fingerprints — N times in the raw
export for a single scan. Handshake timing, the one thing that genuinely varies
across repetitions, is carried inside the result as a sample list plus a
`LatencyHistogram`, which is also what makes it mergeable across runs.

`measured` and `compliant`
--------------------------
The `responded` / `completed` split that HTTP 0.5.2 introduced applies here
with different names and the same rule:

* **`measured`** — the handshake completed, so timing, version, cipher and
  certificate fields are real. This is what latency aggregates filter on.
* **`compliant`** — the endpoint passed policy. This is what outcome
  aggregates filter on.

Conflating them produces the same class of self-contradictory summary that HTTP
hit: an expired, self-signed certificate on a server that handshakes perfectly
is fully *measured* and not *compliant*, and its handshake latency belongs in
the percentiles. Excluding it because it failed policy would make a badly
configured server look faster than a healthy one.

`compliant` is `Optional[bool]` and is `None` until policy is evaluated.
`None` is not `False`: an unevaluated endpoint has not failed.
"""

from __future__ import annotations

import asyncio
import ssl
import time
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)
from urllib.parse import urlparse

import httpx
from cryptography.x509.verification import Store

# Foundation item 8 relocates LatencyHistogram to a module-neutral package.
# Imported from its current home rather than reimplemented — a second
# histogram would be a second set of merge semantics, and the whole point of
# the primitive is that there is exactly one.
from net_benchmark.http_bench.analysis import LatencyHistogram
from net_benchmark.ssl_check.certificate import (
    CertificateInfo,
    ExpiryAlert,
    HostnameMatch,
    expiry_alert,
    match_hostname,
    parse_certificate,
)
from net_benchmark.ssl_check.chain import (
    DEFAULT_AIA_TIMEOUT,
    DEFAULT_MAX_CHAIN_DEPTH,
    ChainAudit,
    build_chain_audit,
    default_trust_store,
)
from net_benchmark.ssl_check.ct import (
    DEFAULT_LOG_LIST_TIMEOUT,
    DEFAULT_LOG_LIST_URL,
    CTAudit,
    CTLogRegistry,
    check_ct_logs as check_ct_logs_status,
    fetch_log_registry,
)
from net_benchmark.ssl_check.deep_introspection import (
    ClientSimulationResult,
    DeepIntrospectionResult,
    ProbeLink,
    default_crypto_executor,
    probe_client_simulation,
    probe_deep_introspection,
)
from net_benchmark.ssl_check.enumeration import (
    CipherPreferenceResult,
    EnumerationResult,
    detect_cipher_preference,
    enumerate_protocol,
    legacy_probe_config,
    probe_deprecated_tls,
)
from net_benchmark.ssl_check.grading import GradeResult, grade_certificate
from net_benchmark.ssl_check.handshake import (
    HandshakeResult,
    HandshakeStatus,
    ProbeConfig,
    StartTLSProtocol,
    TLSVersion,
    build_client_context,
    probe_tls,
    starttls_for_port,
)
from net_benchmark.ssl_check.jarm import JarmResult, probe_jarm
from net_benchmark.ssl_check.lint import LintAudit, lint_certificate
from net_benchmark.ssl_check.mozilla_profile import (
    MozillaProfileAudit,
    check_mozilla_profiles as run_mozilla_profile_checks,
)
from net_benchmark.ssl_check.multi_store import (
    MultiStoreAudit,
    check_multi_store_trust as run_multi_store_trust_check,
)
from net_benchmark.ssl_check.pinning import PinSetResult, generate_pin_set
from net_benchmark.ssl_check.revocation import (
    DEFAULT_CRL_TIMEOUT,
    DEFAULT_OCSP_TIMEOUT,
    CRLStatus,
    OCSPStatus,
    RevocationAudit,
    check_revocation as check_revocation_status,
)
from net_benchmark.ssl_check.san_audit import SanAuditResult, audit_san_entries
from net_benchmark.ssl_check.topology import (
    DualStackAudit,
    check_dual_stack_consistency,
)
from net_benchmark.ssl_check.zero_rtt import (
    ZeroRttTimingResult,
    measure_zero_rtt_timing,
)

# ---------------------------------------------------------------------------
# Ports (item 41)
# ---------------------------------------------------------------------------

DEFAULT_SCAN_PORTS: Tuple[int, ...] = (443, 8443, 465, 993, 995, 587, 636)

# Timeouts that indicate the path is being filtered or rate-limited, as opposed
# to a port simply being closed. Only these drive backoff — see
# `SSLCheckEngine._backoff_delay`.
_BACKOFF_STATUSES = frozenset(
    {
        HandshakeStatus.TCP_TIMEOUT,
        HandshakeStatus.HANDSHAKE_TIMEOUT,
        HandshakeStatus.HANDSHAKE_ABANDONED,
    }
)


# ---------------------------------------------------------------------------
# Target
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SSLTarget:
    """One host:port to check, with its TLS entry mode.

    Frozen so it can key the per-host lock and failure maps without a caller
    mutating a live key out from under them.
    """

    host: str
    port: int = 443
    starttls: StartTLSProtocol = StartTLSProtocol.NONE
    # Item 3 — `--resolve host:port:ip`. Pins this target to one address.
    pinned_ip: Optional[str] = None

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


class TargetManager:
    """Parse and validate SSL scan targets.

    Mirrors `http_bench.core.TargetManager` and the DNS
    `ResolverManager`/`DomainManager` pair: accepts an inline comma-separated
    list or a file path, and normalises each entry.
    """

    DEFAULT_TARGETS: List[str] = [
        "www.cloudflare.com",
        "www.google.com",
        "github.com",
        "www.wikipedia.org",
        "www.apple.com",
    ]

    _FILE_SUFFIXES = (".txt", ".csv", ".list", ".conf", ".yaml", ".yml")

    def __init__(self, targets: List[SSLTarget]) -> None:
        self._targets = targets

    @property
    def targets(self) -> List[SSLTarget]:
        return self._targets

    def __len__(self) -> int:
        return len(self._targets)

    @classmethod
    def get_default_targets(cls) -> List[str]:
        return list(cls.DEFAULT_TARGETS)

    @classmethod
    def parse_targets_input(
        cls,
        input_value: Optional[str],
        ports: Optional[Sequence[int]] = None,
        resolve_map: Optional[Dict[str, str]] = None,
    ) -> "TargetManager":
        """Build the host x port matrix from user input.

        `ports` applies only to entries that did not carry an explicit port. A
        target written as `mail.example.com:587` means that one port; expanding
        it across the whole scan list as well would silently multiply the scan
        the user asked for.
        """
        if not input_value:
            raise ValueError("Target input cannot be empty")

        raw = input_value.strip()

        # A comma decides it: this is an inline list, not a path. The
        # file heuristic below tests for "/" anywhere in the string, so a
        # mixed list such as "example.com,https://a.io/x" would otherwise be
        # read as a filename because of the slash inside a later entry.
        # `http_bench.core.TargetManager` still has that defect and raises
        # FileNotFoundError on exactly that input.
        if "," in raw:
            entries = cls._parse_inline(raw)
        elif raw.startswith(("http://", "https://")):
            entries = cls._parse_inline(raw)
        else:
            likely_file = (
                "/" in raw or "\\" in raw or Path(raw).suffix in cls._FILE_SUFFIXES
            )
            if likely_file:
                path = Path(raw)
                if not path.exists() or not path.is_file():
                    raise FileNotFoundError(f"Target file not found: {raw}")
                entries = cls._load_from_file(str(path))
            else:
                entries = cls._parse_inline(raw)

        scan_ports = tuple(ports) if ports else (443,)
        # --- 0.6.3: host names are case-insensitive, and a URL target is always
        # lowercase, so pins are looked up in lowercase.
        pins = {key.lower(): ip for key, ip in (resolve_map or {}).items()}

        targets: List[SSLTarget] = []
        seen: Set[Tuple[str, int]] = set()

        for entry in entries:
            host, explicit_port = cls._split_host_port(entry)
            entry_ports = (explicit_port,) if explicit_port is not None else scan_ports
            for port in entry_ports:
                if (host, port) in seen:
                    continue
                seen.add((host, port))
                targets.append(
                    SSLTarget(
                        host=host,
                        port=port,
                        starttls=starttls_for_port(port),
                        pinned_ip=pins.get(f"{host}:{port}".lower())
                        or pins.get(host.lower()),
                    )
                )

        if not targets:
            raise ValueError("No usable targets parsed from input")
        return cls(targets)

    @staticmethod
    def _split_host_port(entry: str) -> Tuple[str, Optional[int]]:
        """Normalise one entry to (host, port or None).

        Accepts `example.com`, `example.com:8443`, `https://example.com/path`
        and `[2001:db8::1]:443`. A URL is reduced to its authority: the path is
        meaningless for a TLS handshake, and keeping it would produce a target
        key that never matches the same host reached another way.
        """
        value = entry.strip()
        if not value:
            raise ValueError("Empty target entry")

        if "://" in value:
            parsed = urlparse(value)
            host = parsed.hostname or ""
            if not host:
                raise ValueError(f"Cannot extract host from {entry!r}")
            port = parsed.port
            if port is None and parsed.scheme == "https":
                # Left as None so the caller's --ports still applies; only an
                # explicitly written port pins the target.
                return host, None
            return host, port

        # Bracketed IPv6 literal, optionally with a port.
        if value.startswith("["):
            close = value.find("]")
            if close == -1:
                raise ValueError(f"Unterminated IPv6 literal in {entry!r}")
            host = value[1:close]
            remainder = value[close + 1 :]
            if remainder.startswith(":"):
                return host, int(remainder[1:])
            return host, None

        # A bare IPv6 literal has multiple colons and no port.
        if value.count(":") > 1:
            return value, None

        if ":" in value:
            host, _, port_text = value.partition(":")
            if not port_text.isdigit():
                raise ValueError(f"Invalid port in {entry!r}")
            return host, int(port_text)

        return value, None

    @staticmethod
    def _load_from_file(file_path: str) -> List[str]:
        with open(file_path, encoding="utf-8") as handle:
            return [
                line.strip()
                for line in handle
                if line.strip() and not line.startswith("#")
            ]

    @staticmethod
    def _parse_inline(targets_str: str) -> List[str]:
        seen: Set[str] = set()
        result: List[str] = []
        for part in targets_str.split(","):
            value = part.strip()
            if value and value not in seen:
                seen.add(value)
                result.append(value)
        return result


def parse_resolve_flags(values: Iterable[str]) -> Dict[str, str]:
    """Parse `--resolve host:port:ip` values into a lookup map (item 3).

    Both `host:port` and bare `host` keys are produced, so a single
    `--resolve example.com:443:192.0.2.1` also pins a scan of that host on
    other ports unless a more specific entry overrides it.
    """
    resolve_map: Dict[str, str] = {}
    for value in values:
        parts = value.split(":")
        if len(parts) < 3:
            raise ValueError(f"invalid --resolve {value!r}; expected 'host:port:ip'")
        host = parts[0]
        port = parts[1]
        ip = ":".join(parts[2:])  # IPv6 literals contain colons
        if not port.isdigit():
            raise ValueError(f"invalid port in --resolve {value!r}")
        resolve_map[f"{host}:{port}"] = ip
        resolve_map.setdefault(host, ip)
    return resolve_map


def unused_resolve_flags(
    values: Iterable[str], targets: Iterable[SSLTarget]
) -> List[str]:
    """--- 0.6.3: the `--resolve` values that pin none of `targets`.

    Such a pin names another host, or a second pin for the same host and port
    won. The target is then checked at another address than the one asked for.
    """
    pinned = {(t.host.lower(), t.pinned_ip) for t in targets}
    unused: List[str] = []
    for value in values:
        host, _, rest = value.partition(":")
        ip = rest.partition(":")[2]
        if (host.lower(), ip) not in pinned:
            unused.append(value)
    return unused


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class SSLResult:
    """Result of checking one host:port.

    Field layout mirrors `HTTPResult` and `DNSQueryResult`: identity, then
    timing, then protocol facts, then verdicts. Verdicts are held apart from
    the facts that produced them so a consumer can re-derive a verdict under
    different policy without re-running the scan.
    """

    # --- identity ---
    host: str
    port: int
    starttls: StartTLSProtocol
    status: HandshakeStatus
    start_time: float
    end_time: float
    check_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    resolved_ip: Optional[str] = None
    ip_version: Optional[int] = None
    error_message: Optional[str] = None
    attempt_number: int = 1

    # --- gates (see module docstring) ---
    # Handshake completed; timing/protocol/certificate fields are real.
    measured: bool = False
    # Policy verdict. None until evaluated — never defaulted to False.
    compliant: Optional[bool] = None
    policy_failures: List[str] = field(default_factory=list)

    # --- timing (ms) ---
    dns_ms: Optional[float] = None
    tcp_connect_ms: Optional[float] = None
    starttls_ms: Optional[float] = None
    # First (or only) handshake. Kept separate from the aggregate below so a
    # single-sample scan still reports something meaningful.
    handshake_ms: Optional[float] = None
    total_ms: Optional[float] = None

    # --- handshake timing distribution (items 38, 57) ---
    handshake_samples_ms: List[float] = field(default_factory=list)
    handshake_histogram: Optional[LatencyHistogram] = None
    # Percentiles are None, not 0.0, when there are too few samples to report
    # them. Same rule as foundation item 15: a percentile over three samples
    # printed identically to one over three hundred is the failure class the
    # 0.5.2 threshold work removed.
    handshake_min_ms: Optional[float] = None
    handshake_mean_ms: Optional[float] = None
    handshake_median_ms: Optional[float] = None
    handshake_p95_ms: Optional[float] = None
    handshake_p99_ms: Optional[float] = None
    handshake_samples_refused: bool = False

    # --- negotiated (items 33, 34, 35) ---
    tls_version: TLSVersion = TLSVersion.UNKNOWN
    tls_version_deprecated: bool = False
    # --- 0.6.3: whether the server accepts TLS 1.0 or 1.1 at all, whatever this
    # handshake negotiated. Known only after --enumerate-protocol,
    # --deep-introspection or SSLCheckEngine(check_deprecated_tls=True); None
    # with an error means that it was looked for and could not be determined.
    deprecated_tls_supported: Optional[bool] = None
    deprecated_tls_error: Optional[str] = None
    cipher_name: Optional[str] = None
    cipher_protocol: Optional[str] = None
    cipher_bits: Optional[int] = None
    # IANA code point for the negotiated suite (item 34).
    cipher_id: Optional[int] = None
    alpn_protocol: Optional[str] = None
    forward_secrecy: Optional[bool] = None

    # --- session (items 4, 47) ---
    session_reused: Optional[bool] = None
    session_id: Optional[str] = None
    # Set only when a deliberate resumption probe ran. None means not tested,
    # which is distinct from "does not resume".
    resumption_supported: Optional[bool] = None

    # --- bytes on the wire (item 54) ---
    handshake_bytes_sent: int = 0
    handshake_bytes_received: int = 0
    starttls_bytes_sent: int = 0
    starttls_bytes_received: int = 0
    # Total DER size of every certificate the peer sent. None when the chain
    # is not observable — see handshake.py on the 3.13 requirement.
    chain_bytes: Optional[int] = None

    # --- certificate ---
    certificate: Optional[CertificateInfo] = None
    hostname_match: HostnameMatch = HostnameMatch.NOT_CHECKED
    # Item 42. UNKNOWN when no certificate was observed — never EXPIRED.
    expiry_alert: ExpiryAlert = ExpiryAlert.UNKNOWN
    peer_offered_no_certificate: bool = False

    # --- chain (items 19-26 consume this; 0.6.0 only observes it) ---
    chain_observed: bool = False
    chain_length: Optional[int] = None
    chain_unavailable_reason: Optional[str] = None
    chain_certificates: List[CertificateInfo] = field(default_factory=list)

    # --- validated chain (roadmap discussion #45, SSL items 11-16) ---
    # `chain_certificates` above is what the peer sent, unvalidated, parsed
    # for observation only. `chain_audit` is the AIA-completed, trust-store-
    # validated result from `chain.py` — None when chain verification was
    # never attempted (the default; see `SSLCheckEngine(verify_chain=...)`).
    chain_audit: Optional[ChainAudit] = None

    # --- live revocation check (roadmap discussion #45, SSL items 17-18) ---
    # None when the scan did not run with --check-revocation. When both
    # --verify-chain and --check-revocation ran, the immediate issuer this
    # used came from chain_audit rather than a second AIA fetch -- see
    # SSLCheckEngine._check_revocation.
    revocation_audit: Optional[RevocationAudit] = None

    # --- protocol & cipher enumeration (0.6.1 items 1-3) -------------------
    # None when the scan did not run with --enumerate-protocol.
    enumeration: Optional[EnumerationResult] = None

    # --- server cipher-suite preference order (0.6.1 item 21) -------------
    # Only attempted when enumerate_protocol AND enumerate_ciphers are both
    # True — this needs the cipher probing item 1-3's flag already gates.
    cipher_preference: Optional[CipherPreferenceResult] = None

    # --- CT log identification & trust status (0.6.1 items 10, 12) --------
    # None when the scan did not run with --check-ct-logs.
    ct_audit: Optional[CTAudit] = None

    # --- CA/B Baseline Requirements linting via pkilint (0.6.1 item 37) ---
    # None when the scan did not run with --lint. Requires the [lint]
    # extra; when not installed, `lint_audit.availability` says so rather
    # than this field silently staying None the way an un-run check would.
    lint_audit: Optional[LintAudit] = None

    # --- IPv4/IPv6 certificate consistency (0.6.1 item 17) ----------------
    # None when the scan did not run with --check-dual-stack.
    dual_stack_audit: Optional[DualStackAudit] = None

    # --- TLS deep introspection via CryptoLyzer (0.6.2 items 1-9) --------
    # None when the scan did not run with --deep-introspection. Requires
    # the [crypto] extra; when not installed,
    # deep_introspection.availability says so rather than this field
    # silently staying None the way an un-run check would.
    deep_introspection: Optional[DeepIntrospectionResult] = None

    # --- Client simulation (0.6.2 item 23) --------------------------------
    # None when the scan did not run with --simulate-clients. Separate
    # opt-in from --deep-introspection: this makes roughly 70 real
    # handshake attempts per target (confirmed empirically) — bundling it
    # into the deep-introspection default would make the common case far
    # slower for a check most callers will not want every time.
    client_simulation: Optional[ClientSimulationResult] = None

    # --- JARM server fingerprinting (0.6.2 item 24) -----------------------
    # None when the scan did not run with --jarm. JA4S is not implemented —
    # see jarm.py's own module docstring for the two independent reasons
    # (packet-capture-based tooling only, and a non-standard licence on
    # the one implementation found).
    jarm: Optional[JarmResult] = None

    # --- Full multi-store trust validation (0.6.2 item 22) ----------------
    # None when the scan did not run with --check-multi-store. Only
    # meaningful alongside --verify-chain (needs a built chain to test
    # against each additional store) — see multi_store.py's own docstring.
    multi_store_audit: Optional[MultiStoreAudit] = None

    # --- Multi-SAN audit against active subdomains (0.6.2 item 27) --------
    # None when the scan did not run with --audit-san.
    san_audit: Optional[SanAuditResult] = None

    # --- TLS 1.3 0-RTT timing (0.6.2 item 11) -------------------------------
    # None when the scan did not run with --measure-0rtt. Requires the
    # system openssl CLI — see zero_rtt.py's own docstring on why no
    # Python library covers this.
    zero_rtt_timing: Optional[ZeroRttTimingResult] = None

    # --- SSL Labs-style grade (0.6.2 items 20-21) -------------------------
    # None when the scan did not run with --grade. Synchronous, computed
    # from whatever the other checks above already populated — see
    # grading.py's own docstring on why the grade is best-effort and names
    # its own data gaps when e.g. --enumerate-protocol wasn't also passed,
    # rather than silently scoring against incomplete data.
    grade: Optional[GradeResult] = None

    # --- Server Side TLS (formerly Mozilla, now TLSRef) profile compliance -
    # (0.6.2 item 21). None when the scan did not run with
    # --check-mozilla-profiles.
    mozilla_profile_audit: Optional[MozillaProfileAudit] = None

    # --- SPKI pin set generation (0.6.2 item 25) ---------------------------
    # None when the scan did not run with --generate-pin-set.
    pin_set: Optional[PinSetResult] = None

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def days_remaining(self) -> Optional[int]:
        if self.certificate is None or self.certificate.lifetime is None:
            return None
        return self.certificate.lifetime.days_remaining

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "starttls": self.starttls.value,
            "status": self.status.value,
            "check_id": self.check_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "resolved_ip": self.resolved_ip,
            "ip_version": self.ip_version,
            "error_message": self.error_message,
            "attempt_number": self.attempt_number,
            "measured": self.measured,
            "compliant": self.compliant,
            "policy_failures": list(self.policy_failures),
            "dns_ms": self.dns_ms,
            "tcp_connect_ms": self.tcp_connect_ms,
            "starttls_ms": self.starttls_ms,
            "handshake_ms": self.handshake_ms,
            "total_ms": self.total_ms,
            "handshake_sample_count": len(self.handshake_samples_ms),
            "handshake_min_ms": self.handshake_min_ms,
            "handshake_mean_ms": self.handshake_mean_ms,
            "handshake_median_ms": self.handshake_median_ms,
            "handshake_p95_ms": self.handshake_p95_ms,
            "handshake_p99_ms": self.handshake_p99_ms,
            "handshake_samples_refused": self.handshake_samples_refused,
            "handshake_histogram": (
                self.handshake_histogram.to_dict()
                if self.handshake_histogram is not None
                else None
            ),
            "tls_version": self.tls_version.value,
            "tls_version_deprecated": self.tls_version_deprecated,
            "deprecated_tls_supported": self.deprecated_tls_supported,
            "deprecated_tls_error": self.deprecated_tls_error,
            "cipher_name": self.cipher_name,
            "cipher_protocol": self.cipher_protocol,
            "cipher_bits": self.cipher_bits,
            "cipher_id": self.cipher_id,
            "cipher_iana_hex": (
                f"0x{self.cipher_id:04x}" if self.cipher_id is not None else None
            ),
            "alpn_protocol": self.alpn_protocol,
            "forward_secrecy": self.forward_secrecy,
            "session_reused": self.session_reused,
            "session_id": self.session_id,
            "resumption_supported": self.resumption_supported,
            "handshake_bytes_sent": self.handshake_bytes_sent,
            "handshake_bytes_received": self.handshake_bytes_received,
            "handshake_bytes_total": (
                self.handshake_bytes_sent + self.handshake_bytes_received
            ),
            "starttls_bytes_sent": self.starttls_bytes_sent,
            "starttls_bytes_received": self.starttls_bytes_received,
            "chain_bytes": self.chain_bytes,
            "hostname_match": self.hostname_match.value,
            "expiry_alert": self.expiry_alert.value,
            "peer_offered_no_certificate": self.peer_offered_no_certificate,
            "chain_observed": self.chain_observed,
            "chain_length": self.chain_length,
            "chain_unavailable_reason": self.chain_unavailable_reason,
            "certificate": (
                self.certificate.to_dict() if self.certificate is not None else None
            ),
            "chain_certificates": [c.to_dict() for c in self.chain_certificates],
            "chain_audit": (
                self.chain_audit.to_dict() if self.chain_audit is not None else None
            ),
            "revocation_audit": (
                self.revocation_audit.to_dict()
                if self.revocation_audit is not None
                else None
            ),
            "enumeration": (
                self.enumeration.to_dict() if self.enumeration is not None else None
            ),
            "cipher_preference": (
                self.cipher_preference.to_dict()
                if self.cipher_preference is not None
                else None
            ),
            "ct_audit": (
                self.ct_audit.to_dict() if self.ct_audit is not None else None
            ),
            "lint_audit": (
                self.lint_audit.to_dict() if self.lint_audit is not None else None
            ),
            "dual_stack_audit": (
                self.dual_stack_audit.to_dict()
                if self.dual_stack_audit is not None
                else None
            ),
            "deep_introspection": (
                self.deep_introspection.to_dict()
                if self.deep_introspection is not None
                else None
            ),
            "client_simulation": (
                self.client_simulation.to_dict()
                if self.client_simulation is not None
                else None
            ),
            "jarm": self.jarm.to_dict() if self.jarm is not None else None,
            "multi_store_audit": (
                self.multi_store_audit.to_dict()
                if self.multi_store_audit is not None
                else None
            ),
            "san_audit": (
                self.san_audit.to_dict() if self.san_audit is not None else None
            ),
            "zero_rtt_timing": (
                self.zero_rtt_timing.to_dict()
                if self.zero_rtt_timing is not None
                else None
            ),
            "grade": self.grade.to_dict() if self.grade is not None else None,
            "mozilla_profile_audit": (
                self.mozilla_profile_audit.to_dict()
                if self.mozilla_profile_audit is not None
                else None
            ),
            "pin_set": self.pin_set.to_dict() if self.pin_set is not None else None,
        }


def detect_forward_secrecy(
    version: TLSVersion,
    cipher_name: Optional[str],
) -> Optional[bool]:
    """Infer forward secrecy from the negotiated suite (item 35).

    Every TLS 1.3 cipher suite uses an ephemeral key exchange, and the TLS 1.3
    suite names (`TLS_AES_256_GCM_SHA384`) deliberately carry no key-exchange
    component. So the suite name cannot be inspected for `ECDHE` under TLS 1.3;
    the version itself is the answer. Reading the name alone would report every
    TLS 1.3 server as lacking forward secrecy — the strongest configurations in
    the tool flagged as the weakest.

    Returns None when the version is unknown or no cipher was negotiated,
    because an inference from missing data is a guess, not a measurement.
    """
    if version is TLSVersion.TLSV1_3:
        return True
    if cipher_name is None or version is TLSVersion.UNKNOWN:
        return None
    upper = cipher_name.upper()
    return "ECDHE" in upper or "DHE" in upper


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class SSLCheckEngine:
    """Async TLS checking engine with bounded fan-out and backoff.

    Mirrors `DNSQueryEngine` and `HTTPBenchmarkEngine`: lazily created asyncio
    primitives, a semaphore, retry with exponential backoff, and a progress
    callback isolated from consumer exceptions.
    """

    def __init__(
        self,
        max_concurrent: int = 20,
        connect_timeout: float = 10.0,
        handshake_timeout: float = 15.0,
        starttls_timeout: float = 15.0,
        max_retries: int = 1,
        retry_backoff_multiplier: float = 0.5,
        retry_backoff_base: float = 2.0,
        # Item 38 — handshakes per target for the timing distribution.
        handshake_samples: int = 1,
        # Item 4 — discarded handshakes before measurement begins.
        warmup_handshakes: int = 1,
        # Item 57 — refuse percentiles below this many samples.
        min_samples: int = 5,
        # Item 2 — serialise all ports of one host instead of fanning out
        # across them. Halves throughput; the correct default for scanning
        # someone else's infrastructure, which is why it is offered at all.
        per_host_serial: bool = False,
        # Item 2 — pause before re-probing a host that has timed out.
        backoff_on_timeout: bool = True,
        # Item 4/47 — run a dedicated pair of handshakes to test resumption.
        check_resumption: bool = False,
        # Window spent reading after the session-capture handshake. Under TLS
        # 1.3 the NewSessionTicket is a post-handshake message, so a session
        # captured without this drain is not resumable and the probe would
        # report every TLS 1.3 server as not resuming.
        resumption_drain_s: float = 0.5,
        # Foundation item 9. Raise PermissionError to block an address.
        address_policy: Optional[Callable[[str], None]] = None,
        alpn_protocols: Optional[List[str]] = None,
        min_version: Optional[ssl.TLSVersion] = None,
        max_version: Optional[ssl.TLSVersion] = None,
        cipher_string: Optional[str] = None,
        send_sni: bool = True,
        server_hostname: Optional[str] = None,
        # Item 55 — --as-of. A fixed evaluation instant for every lifetime and
        # expiry-alert verdict in the run, rather than each call reading
        # wall-clock time independently.
        #
        # Independent reads is not a hypothetical: a scan spanning several
        # minutes across many targets would otherwise judge earlier targets
        # against an earlier "now" than later ones, so the SAME certificate
        # could report a different days_remaining depending only on where it
        # fell in the run — and a threshold gate evaluated after the run
        # completes would be checking a lifetime that has already drifted out
        # from under it by the run's own duration.
        #
        # --- 0.6.3: revocation is the exception. It says what the CA states
        # today, so the age of a CRL or OCSP answer is not judged by as_of.
        #
        # None means "now, read once at construction" — not "read live on
        # every call" — for exactly that reason: a `None` sentinel threaded
        # through per-call would still leave every call reading the clock
        # independently, reintroducing the drift this parameter exists to
        # remove.
        as_of: Optional[datetime] = None,
        # --- chain of trust (roadmap discussion #45, SSL items 11-16) ---
        # Off by default: this is the one class of check in the engine that
        # makes network calls beyond the target itself (AIA fetches to
        # whichever CA issued the chain), so it is opt-in rather than
        # something every existing scan silently starts doing.
        verify_chain: bool = False,
        chain_timeout: float = DEFAULT_AIA_TIMEOUT,
        max_chain_depth: int = DEFAULT_MAX_CHAIN_DEPTH,
        # Extra PEM files of trust anchors, added to certifi's bundle and the
        # OS store. See `chain.default_trust_store`.
        trust_anchor_paths: Optional[Sequence[Path]] = None,
        # Item 15, and only ever attempted when `verify_chain` is also True.
        # A second, independent AIA walk beyond what completing the chain
        # already required — see `chain._check_cross_sign` — so it is a
        # separate opt-in rather than bundled into `verify_chain`.
        check_cross_sign: bool = False,
        # --- live revocation checking (roadmap discussion #45, items 17-18) ---
        # Independently opt-in from `verify_chain` -- OCSP/CRL only need the
        # leaf's immediate issuer, not a full trust-store-validated chain, so
        # this is useful on its own. When both run, the issuer chain_audit
        # already fetched is reused rather than fetched a second time; see
        # `SSLCheckEngine._check_revocation`.
        check_revocation: bool = False,
        ocsp_timeout: float = DEFAULT_OCSP_TIMEOUT,
        crl_timeout: float = DEFAULT_CRL_TIMEOUT,
        # --- protocol & cipher enumeration (0.6.1 items 1-3) ---------------
        # Also independently opt-in, and independently expensive in its own
        # way: not extra network calls to third parties like the two above,
        # but 5-70 extra handshakes against the target itself per scan.
        enumerate_protocol: bool = False,
        # Cipher probing is most of that cost; version probing alone is 5
        # handshakes and often enough on its own.
        enumerate_ciphers: bool = True,
        # --- CT log identification & trust status (0.6.1 items 10, 12) -----
        # Independently opt-in -- this resolves SCTs certificate.py already
        # always extracts (item 11), against a registry fetched once per
        # engine (not per target; the registry doesn't depend on what's
        # being scanned).
        check_ct_logs: bool = False,
        ct_log_list_url: str = DEFAULT_LOG_LIST_URL,
        ct_log_list_timeout: float = DEFAULT_LOG_LIST_TIMEOUT,
        # --- CA/B Baseline Requirements linting (0.6.1 item 37) -----------
        # Synchronous, no network -- unlike every other opt-in above, this
        # costs no extra round trips, only CPU. Still opt-in because it
        # requires the [lint] extra, and a caller without it installed
        # should get that as an explicit, once-stated fact
        # (`lint_audit.availability`), not a field that's silently always
        # None the way it would be for an unrelated, never-requested check.
        lint: bool = False,
        # --- IPv4/IPv6 certificate consistency (0.6.1 item 17) ------------
        # Independently opt-in: two extra handshakes against explicitly
        # resolved A/AAAA addresses, only meaningful for targets that are
        # actually dual-stack. `--resolve`-pinned targets skip this — the
        # whole point is comparing what DNS itself hands back for the two
        # families, which a pin bypasses by design.
        check_dual_stack: bool = False,
        # --- TLS deep introspection via CryptoLyzer (0.6.2 items 1-9) -----
        # Independently opt-in, and a different kind of cost than every
        # other flag above: not extra network round trips alone, but a
        # synchronous third-party library bridged onto this async engine
        # via a dedicated thread pool (see deep_introspection.py's module
        # docstring on why, and its own dependency-audit trace).
        deep_introspection: bool = False,
        crypto_executor_workers: int = 10,
        # --- SSL Labs-style grade (0.6.2 items 20-21) ---------------------
        # Synchronous, no new network cost of its own — scores whatever the
        # other checks above already collected. Still its own opt-in flag,
        # since without --enumerate-protocol/--deep-introspection also
        # having run there is little to grade; see grading.py.
        grade: bool = False,
        # --- Server Side TLS profile compliance (0.6.2 item 21) -----------
        # `mozilla_profiles=None` (the default) checks every profile the
        # fetched guidelines document actually contains — see
        # mozilla_profile.py on why that currently means Modern and
        # Intermediate, not a hardcoded third "Old" that no longer exists
        # upstream.
        check_mozilla_profiles: bool = False,
        mozilla_profiles: Optional[List[str]] = None,
        # --- SPKI pin set generation (0.6.2 item 25) -----------------------
        generate_pin_set_output: bool = False,
        pin_set_include_root: bool = True,
        # --- Client simulation (0.6.2 item 23) -----------------------------
        # Reuses the same crypto executor as --deep-introspection; requires
        # the [crypto] extra for the same reason.
        simulate_clients: bool = False,
        # --- JARM server fingerprinting (0.6.2 item 24) --------------------
        jarm: bool = False,
        jarm_timeout: float = 20.0,
        # --- Full multi-store trust validation (0.6.2 item 22) ------------
        check_multi_store: bool = False,
        # --- Multi-SAN audit against active subdomains (0.6.2 item 27) ----
        audit_san: bool = False,
        san_audit_max_entries: int = 25,
        san_audit_concurrency: int = 10,
        san_audit_timeout: float = 5.0,
        # --- TLS 1.3 0-RTT timing (0.6.2 item 11) --------------------------
        measure_zero_rtt: bool = False,
        zero_rtt_timeout: float = 10.0,
        # --- 0.6.3: one more handshake per target, offering TLS 1.0 and 1.1
        # only. A normal handshake negotiates the newest version, so it cannot
        # show that an old one is still enabled.
        check_deprecated_tls: bool = False,
    ) -> None:
        self.max_concurrent = max_concurrent
        self.connect_timeout = connect_timeout
        self.handshake_timeout = handshake_timeout
        self.starttls_timeout = starttls_timeout
        self.max_retries = max_retries
        self.retry_backoff_multiplier = retry_backoff_multiplier
        self.retry_backoff_base = retry_backoff_base
        self.handshake_samples = max(1, handshake_samples)
        self.warmup_handshakes = max(0, warmup_handshakes)
        self.min_samples = max(1, min_samples)
        self.per_host_serial = per_host_serial
        self.backoff_on_timeout = backoff_on_timeout
        self.check_resumption = check_resumption
        self.resumption_drain_s = resumption_drain_s
        self.address_policy = address_policy
        self.alpn_protocols = alpn_protocols
        self.min_version = min_version
        self.max_version = max_version
        self.cipher_string = cipher_string
        self.send_sni = send_sni
        self.server_hostname = server_hostname
        # Resolved once here — see the as_of parameter docstring above for
        # why a live default computed per-call would defeat the point.
        self.as_of: datetime = (
            as_of if as_of is not None else datetime.now(tz=timezone.utc)
        )
        self.verify_chain = verify_chain
        self.chain_timeout = chain_timeout
        self.max_chain_depth = max_chain_depth
        self.trust_anchor_paths: Tuple[str, ...] = tuple(
            str(p) for p in (trust_anchor_paths or ())
        )
        self.check_cross_sign = check_cross_sign
        self.check_revocation = check_revocation
        self.ocsp_timeout = ocsp_timeout
        self.crl_timeout = crl_timeout
        self.enumerate_protocol = enumerate_protocol
        self.enumerate_ciphers = enumerate_ciphers
        self.check_ct_logs = check_ct_logs
        self.ct_log_list_url = ct_log_list_url
        self.ct_log_list_timeout = ct_log_list_timeout
        self.lint = lint
        self.check_dual_stack = check_dual_stack
        self.deep_introspection = deep_introspection
        self.crypto_executor_workers = crypto_executor_workers
        self.grade = grade
        self.check_mozilla_profiles = check_mozilla_profiles
        self.mozilla_profiles = mozilla_profiles
        self.generate_pin_set_output = generate_pin_set_output
        self.pin_set_include_root = pin_set_include_root
        self.simulate_clients = simulate_clients
        self.jarm = jarm
        self.jarm_timeout = jarm_timeout
        self.check_multi_store = check_multi_store
        self.audit_san = audit_san
        self.san_audit_max_entries = san_audit_max_entries
        self.san_audit_concurrency = san_audit_concurrency
        self.san_audit_timeout = san_audit_timeout
        self.measure_zero_rtt = measure_zero_rtt
        self.zero_rtt_timeout = zero_rtt_timeout
        self.check_deprecated_tls = check_deprecated_tls

        # Lazily created inside a running loop, matching DNSQueryEngine — an
        # asyncio.Semaphore constructed at import time binds to whichever loop
        # happens to be current, which is the wrong one under `asyncio.run`.
        self.semaphore: Optional[asyncio.Semaphore] = None
        self._lock: Optional[asyncio.Lock] = None
        self._host_locks: Dict[str, asyncio.Lock] = {}
        # Shared across every target in the run rather than one per target —
        # connection reuse to repeat AIA hosts (the same CA serves the AIA
        # endpoint for every certificate it issues) and one parse of the
        # trust store instead of one per target. Created lazily for the same
        # reason as the semaphore: bound to whichever loop is running when
        # first used, not to whichever loop existed at construction time.
        self._http_client: Optional[httpx.AsyncClient] = None
        self._trust_store: Optional[Store] = None
        # Fetched once, on first use, and reused for every target in the
        # scan -- the log registry doesn't depend on what's being scanned.
        # Not created in _ensure_async_primitives like the trust store,
        # since fetching it needs a request (async I/O), not just parsing
        # local files; see _check_ct_logs.
        self._ct_registry: Optional[CTLogRegistry] = None
        # Same one-fetch-per-engine-run reasoning as _ct_registry: the
        # guidelines document is identical across every target in a scan.
        # _mozilla_guidelines_fetched distinguishes "haven't tried yet"
        # from "tried and it failed" — both leave _mozilla_guidelines at
        # None, but only the first should trigger a retry on the next
        # target; a failing fetch should not be retried for every target
        # in the scan.
        self._mozilla_guidelines: Optional[Dict[str, Any]] = None
        self._mozilla_guidelines_fetched: bool = False
        self._mozilla_guidelines_error: Optional[str] = None
        # Lazily created, same reasoning as _http_client: a ThreadPoolExecutor
        # created at construction time isn't bound to a specific event loop
        # the way asyncio primitives are, but creating it unconditionally
        # would spin up worker threads for a check that may never run.
        self._crypto_executor: Optional[ThreadPoolExecutor] = None

        self.progress_callback: Optional[Callable[[int, int], None]] = None
        self.check_counter = 0
        self.total_checks = 0
        # Progress ticks dropped because the consumer callback raised. Exposed
        # for the same reason DNSQueryEngine.progress_errors is: a silently
        # broken consumer should be visible after the run rather than never.
        self.progress_errors = 0

        # Consecutive timeout-class failures per host, driving backoff.
        self.failed_hosts: Dict[str, int] = defaultdict(int)

    # -- plumbing ---------------------------------------------------------

    def set_progress_callback(self, callback: Callable[[int, int], None]) -> None:
        self.progress_callback = callback

    async def _ensure_async_primitives(self) -> None:
        if self.semaphore is None:
            self.semaphore = asyncio.Semaphore(self.max_concurrent)
        if self._lock is None:
            self._lock = asyncio.Lock()
        if (
            self.verify_chain
            or self.check_revocation
            or self.check_ct_logs
            or self.check_mozilla_profiles
            or self.check_multi_store
        ) and self._http_client is None:
            self._http_client = httpx.AsyncClient()
        if self.verify_chain and self._trust_store is None:
            self._trust_store = default_trust_store(self.trust_anchor_paths)
        if (
            self.deep_introspection or self.simulate_clients
        ) and self._crypto_executor is None:
            self._crypto_executor = default_crypto_executor(
                self.crypto_executor_workers
            )

    async def aclose(self) -> None:
        """Release the shared AIA HTTP client and crypto thread pool, when
        either ran.

        Not called automatically at the end of `check_targets()` — a caller
        that re-runs `check_targets()` against the same engine instance (the
        SaaS layer, a future monitoring loop) wants the client, the parsed
        trust store, and the thread pool to survive across batches. Call
        this once the engine itself is done, the same lifecycle contract
        `httpx.AsyncClient` and `ThreadPoolExecutor` each ask of any owner.
        """
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None
        if self._crypto_executor is not None:
            self._crypto_executor.shutdown(wait=False)
            self._crypto_executor = None

    def _host_lock(self, host: str) -> asyncio.Lock:
        """Per-host lock for `per_host_serial`.

        Created without awaiting between the membership test and the insert.
        That is what makes the check-then-create safe here: asyncio will not
        preempt a coroutine except at an await point, so no second task can
        observe the gap. Adding an await inside this method would introduce a
        race in which two tasks each create a lock and neither excludes the
        other.
        """
        lock = self._host_locks.get(host)
        if lock is None:
            lock = asyncio.Lock()
            self._host_locks[host] = lock
        return lock

    async def _update_progress(self) -> None:
        """Advance the progress counter and notify the consumer.

        The callback is invoked OUTSIDE the lock and guarded against
        exceptions, following `DNSQueryEngine._update_progress`. The HTTP
        engine still calls it inside the lock and unguarded; that is the older
        shape and is not the one to copy — a consumer doing real work in the
        callback would otherwise serialise every completion in the run behind
        it, and a raising callback would kill the check.
        """
        await self._ensure_async_primitives()
        assert self._lock is not None
        async with self._lock:
            self.check_counter += 1
            completed = self.check_counter
            total = self.total_checks
            callback = self.progress_callback

        if callback is None:
            return
        try:
            callback(completed, total)
        except Exception:  # noqa: BLE001
            self.progress_errors += 1

    def _probe_config(
        self,
        target: SSLTarget,
        *,
        session: Optional[ssl.SSLSession] = None,
        drain: float = 0.0,
    ) -> ProbeConfig:
        return ProbeConfig(
            connect_timeout=self.connect_timeout,
            handshake_timeout=self.handshake_timeout,
            starttls_timeout=self.starttls_timeout,
            server_hostname=self.server_hostname,
            send_sni=self.send_sni,
            min_version=self.min_version,
            max_version=self.max_version,
            cipher_string=self.cipher_string,
            alpn_protocols=self.alpn_protocols,
            pinned_ip=target.pinned_ip,
            post_handshake_drain_s=drain,
            session=session,
            address_policy=self.address_policy,
        )

    async def _backoff_delay(self, host: str) -> None:
        """Sleep before re-probing a host that has been timing out (item 2).

        Only timeout-class failures count. A refused connection is fast,
        informative and entirely normal during a multi-port scan — most hosts
        have most of the scan ports closed — so backing off on it would make
        every scan crawl for no reason. A timeout is the signal that the path
        is filtered or the target is shedding load, and that is the case worth
        slowing down for.
        """
        if not self.backoff_on_timeout:
            return
        failures = self.failed_hosts.get(host, 0)
        if failures <= 0:
            return
        delay = self.retry_backoff_multiplier * (
            self.retry_backoff_base ** min(failures - 1, 6)
        )
        await asyncio.sleep(delay)

    def _record_outcome(self, host: str, status: HandshakeStatus) -> None:
        if status in _BACKOFF_STATUSES:
            self.failed_hosts[host] += 1
        elif status is HandshakeStatus.OK:
            self.failed_hosts.pop(host, None)

    # -- single target ----------------------------------------------------

    async def check_target(self, target: SSLTarget) -> SSLResult:
        """Check one host:port, including warm-up and timing samples.

        Concurrency is bounded here rather than by the caller so that every
        entry point — CLI, SaaS, a future monitoring loop — inherits the same
        limit without restating it.
        """
        await self._ensure_async_primitives()
        assert self.semaphore is not None

        if self.per_host_serial:
            async with self._host_lock(target.host):
                async with self.semaphore:
                    return await self._check_locked(target)
        async with self.semaphore:
            return await self._check_locked(target)

    async def _check_locked(self, target: SSLTarget) -> SSLResult:
        start_wall = time.time()
        start = time.perf_counter()

        await self._backoff_delay(target.host)

        # A single SSLContext is reused across every sample for this target.
        # That does NOT cause resumption: an OpenSSL client only resumes when a
        # session is explicitly handed to `wrap_bio(session=...)`, which the
        # timing samples never do. Verified — without an explicit session,
        # `session_reused` is False on every repeat. So all samples below are
        # full handshakes, which is the whole point of item 38.
        context = build_client_context(self._probe_config(target))

        # --- warm-up (item 4) ---------------------------------------------
        # Discarded. Its purpose is route cache, ARP, server-side accept path
        # and any first-connection cost on the target, none of which should
        # land in a percentile that is meant to describe steady state.
        for _ in range(self.warmup_handshakes):
            try:
                await probe_tls(
                    target.host,
                    target.port,
                    starttls=target.starttls,
                    config=self._probe_config(target),
                    context=context,
                )
            except Exception:  # noqa: BLE001 — a failed warm-up is not a result
                break

        # --- measured handshakes (item 38) --------------------------------
        samples: List[float] = []
        last: Optional[HandshakeResult] = None
        attempt = 1

        for index in range(self.handshake_samples):
            probe = await self._probe_with_retry(target, context)
            attempt = max(attempt, probe[1])
            handshake = probe[0]
            if index == 0:
                legacy = await self._probe_legacy_only(target, handshake)
                if legacy is not None:
                    context, handshake = legacy
            last = handshake
            if handshake.status is HandshakeStatus.OK and (
                handshake.handshake_ms is not None
            ):
                samples.append(handshake.handshake_ms)
            elif index == 0:
                # First sample failed: the endpoint is not measurable, and
                # repeating the same failure N times only multiplies the load
                # on a target that already is not answering.
                break

        assert last is not None
        self._record_outcome(target.host, last.status)

        result = self._build_result(target, last, samples, start_wall, start, attempt)

        # --- resumption probe (items 4, 47) -------------------------------
        if self.check_resumption and result.measured:
            result.resumption_supported = await self._probe_resumption(target, context)

        # --- chain of trust (roadmap discussion #45, SSL items 11-16) -----
        if self.verify_chain and result.certificate is not None:
            result.chain_audit = await self._verify_chain(target, result, last)

            # --- Full multi-store trust validation (0.6.2 item 22) --------
            # Reuses the same leaf/peer-chain data _verify_chain just used
            # — see multi_store.py's own docstring on why this doesn't
            # repeat AIA fetching per vendor store. Only meaningful
            # alongside verify_chain, since there's otherwise no leaf DER
            # to hand it (matching --verify-chain's own certificate-gate
            # above).
            if self.check_multi_store and last.leaf_der is not None:
                assert self._http_client is not None
                hostname = self.server_hostname or target.host
                result.multi_store_audit = await run_multi_store_trust_check(
                    last.leaf_der,
                    last.peer_chain_der,
                    client=self._http_client,
                    hostname=hostname,
                    now=self.as_of,
                )

        # --- live revocation check (roadmap discussion #45, items 17-18) --
        if self.check_revocation and result.certificate is not None:
            result.revocation_audit = await self._check_revocation(result, last)

        # --- protocol & cipher enumeration (0.6.1 items 1-3) --------------
        # Not gated on `result.certificate` — this runs its own independent
        # handshakes at each candidate version/cipher regardless of what the
        # primary probe above negotiated, so it stays meaningful even when
        # the primary probe failed outright (a target that cannot be reached
        # has every candidate reported as not tested).
        if self.enumerate_protocol:
            result.enumeration = await self._enumerate_protocol(target)

        # --- server cipher-suite preference order (0.6.1 item 21) ---------
        # Needs the same cipher probing items 1-3 already do, so it's gated
        # on both flags rather than being its own separate opt-in.
        if self.enumerate_protocol and self.enumerate_ciphers:
            base_config = self._probe_config(target)
            result.cipher_preference = await detect_cipher_preference(
                target.host,
                target.port,
                starttls=target.starttls,
                base_config=base_config,
            )

        # --- CT log identification & trust status (0.6.1 items 10, 12) ----
        if self.check_ct_logs and result.certificate is not None:
            result.ct_audit = await self._check_ct_logs(result)

        # --- CA/B Baseline Requirements linting (0.6.1 item 37) -----------
        # Synchronous — no `await`, matches parse_certificate's own call
        # a few lines up in _build_result, not the async pattern the
        # network-backed checks above use.
        if self.lint and last.leaf_der is not None:
            result.lint_audit = lint_certificate(last.leaf_der)

        # --- Multi-SAN audit against active subdomains (0.6.2 item 27) ----
        if self.audit_san and result.certificate is not None:
            result.san_audit = await audit_san_entries(
                result.certificate,
                port=target.port,
                starttls=target.starttls,
                max_entries=self.san_audit_max_entries,
                concurrency=self.san_audit_concurrency,
                timeout=self.san_audit_timeout,
            )

        # --- 0.6.3: the four checks below open their own connections. They go to
        # the address the handshake above used, with the SNI name it sent, so that
        # one result never describes two servers.
        address = target.pinned_ip or result.resolved_ip or target.host
        hostname = self.server_hostname or target.host
        link = ProbeLink(address=address, timeout=self.handshake_timeout)
        skip_reason = (
            f"not run: no answer from this target ({result.status.value})"
            if result.status in _BACKOFF_STATUSES
            else None
        )

        # --- TLS 1.3 0-RTT timing (0.6.2 item 11) --------------------------
        # openssl s_client's own -connect handles implicit TLS only; no
        # STARTTLS negotiation flag is threaded through here, matching the
        # same implicit-TLS-only scope the other openssl/CryptoLyzer-backed
        # checks above already have.
        if self.measure_zero_rtt and target.starttls is StartTLSProtocol.NONE:
            result.zero_rtt_timing = await measure_zero_rtt_timing(
                hostname,
                target.port,
                timeout=self.zero_rtt_timeout,
                address=address,
                send_sni=self.send_sni,
            )

        # --- IPv4/IPv6 certificate consistency (0.6.1 item 17) ------------
        # Not gated on target.pinned_ip — a pinned target has no families to
        # compare (see the engine constructor's docstring for this flag);
        # check_dual_stack_consistency does its own A/AAAA resolution
        # regardless of what the primary probe used, so this is independent
        # of whether the primary probe itself succeeded.
        if self.check_dual_stack and target.pinned_ip is None:
            result.dual_stack_audit = await check_dual_stack_consistency(
                target.host,
                target.port,
                starttls=target.starttls,
                base_config=self._probe_config(target),
            )

        # --- TLS deep introspection via CryptoLyzer (0.6.2 items 1-9) -----
        # Not gated on result.certificate — these probes run their own
        # independent connections via CryptoLyzer's own protocol stack,
        # same reasoning as enumerate_protocol above. Skipped for STARTTLS
        # targets: only L7ClientTls (implicit TLS) is wired in this pass
        # (see deep_introspection.py's own scope note) — attempting a raw
        # TLS handshake against a port expecting a STARTTLS negotiation
        # first would just fail with a confusing low-level error, not a
        # clear "not supported for this target" one.
        if self.deep_introspection and target.starttls is StartTLSProtocol.NONE:
            assert self._crypto_executor is not None
            result.deep_introspection = await probe_deep_introspection(
                hostname,
                target.port,
                executor=self._crypto_executor,
                link=link,
                skip_reason=skip_reason,
            )

        # --- Client simulation (0.6.2 item 23) -----------------------------
        # Same STARTTLS scope note as deep_introspection above — CryptoLyzer's
        # L7ClientHTTPS (required specifically for this probe; see
        # deep_introspection.py's own note on why) is implicit-TLS only too.
        if self.simulate_clients and target.starttls is StartTLSProtocol.NONE:
            assert self._crypto_executor is not None
            result.client_simulation = await probe_client_simulation(
                hostname,
                target.port,
                executor=self._crypto_executor,
                link=link,
                skip_reason=skip_reason,
            )

        # --- JARM server fingerprinting (0.6.2 item 24) --------------------
        # pyjarm has no STARTTLS support either, so the same scope note as
        # the two checks above applies here too. Natively async — no
        # crypto executor needed, unlike the CryptoLyzer-backed checks.
        if self.jarm and target.starttls is StartTLSProtocol.NONE:
            result.jarm = await probe_jarm(
                hostname, target.port, timeout=self.jarm_timeout, address=address
            )

        await self._apply_deprecated_tls(target, result)

        # --- SSL Labs-style grade (0.6.2 items 20-21) ---------------------
        # Last, deliberately: scores whatever chain_audit/revocation_audit/
        # enumeration/deep_introspection above already populated on this
        # same result. Synchronous — no await needed, same as lint above.
        if self.grade:
            result.grade = grade_certificate(result)

        # --- SPKI pin set generation (0.6.2 item 25) -----------------------
        # Synchronous, no await — same as grading and lint above.
        if self.generate_pin_set_output:
            result.pin_set = generate_pin_set(
                result, include_root=self.pin_set_include_root
            )

        # --- Server Side TLS profile compliance (0.6.2 item 21) -----------
        # Also scores whatever's already on `result`, same as grading above
        # — but needs the guidelines document, fetched once per engine run
        # (not per target) and cached on self._mozilla_guidelines, same
        # reasoning as self._ct_registry above.
        if self.check_mozilla_profiles:
            assert self._http_client is not None
            if not self._mozilla_guidelines_fetched:
                from net_benchmark.ssl_check.mozilla_profile import fetch_guidelines

                guidelines, guidelines_error = await fetch_guidelines(self._http_client)
                self._mozilla_guidelines = guidelines
                self._mozilla_guidelines_error = guidelines_error
                self._mozilla_guidelines_fetched = True
            result.mozilla_profile_audit = await run_mozilla_profile_checks(
                result,
                client=self._http_client,
                profiles=self.mozilla_profiles,
                guidelines=self._mozilla_guidelines,
            )
            if (
                self._mozilla_guidelines is None
                and self._mozilla_guidelines_error is not None
            ):
                result.mozilla_profile_audit.error = self._mozilla_guidelines_error

        await self._update_progress()
        return result

    async def _probe_legacy_only(
        self, target: SSLTarget, handshake: HandshakeResult
    ) -> Optional[Tuple[ssl.SSLContext, HandshakeResult]]:
        """--- 0.6.3: reach a server that speaks nothing newer than TLS 1.1.

        Python's default client offers TLS 1.2 and up, so such a server is a
        failed handshake, and neither the deprecated-version policy nor
        --allow-deprecated-tls ever sees it. After a failure that can mean this,
        offer TLS 1.0 and up once.

        Used only if TLS 1.0 or 1.1 was negotiated. With anything newer, the
        first handshake failed for another reason, and that is the result to
        report. A version range set by the caller is never widened.
        """
        if (
            handshake.status
            not in (HandshakeStatus.TLS_ERROR, HandshakeStatus.PEER_CLOSED)
            or self.min_version is not None
            or self.max_version is not None
        ):
            return None
        config = legacy_probe_config(self._probe_config(target))
        try:
            context = build_client_context(config)
        except (ssl.SSLError, ValueError):
            # The local OpenSSL cannot offer these versions.
            return None
        retry = await probe_tls(
            target.host,
            target.port,
            starttls=target.starttls,
            config=config,
            context=context,
        )
        if retry.status is HandshakeStatus.OK and retry.tls_version.is_deprecated:
            return context, retry
        return None

    async def _apply_deprecated_tls(self, target: SSLTarget, result: SSLResult) -> None:
        """--- 0.6.3: set `deprecated_tls_supported` from what already ran, or
        from one handshake of its own with `check_deprecated_tls`."""
        if not result.measured:
            return
        if result.tls_version_deprecated:
            result.deprecated_tls_supported = True
            return

        deep = result.deep_introspection
        if deep is not None and deep.versions is not None and deep.versions.versions:
            result.deprecated_tls_supported = any(
                version in ("TLS 1.0", "TLS 1.1") for version in deep.versions.versions
            )
        if result.deprecated_tls_supported is None and result.enumeration is not None:
            (
                result.deprecated_tls_supported,
                result.deprecated_tls_error,
            ) = result.enumeration.deprecated_tls_support()
        elif result.deprecated_tls_supported is None and self.check_deprecated_tls:
            (
                result.deprecated_tls_supported,
                result.deprecated_tls_error,
            ) = await probe_deprecated_tls(
                target.host,
                target.port,
                starttls=target.starttls,
                base_config=self._probe_config(target),
            )

    async def _check_ct_logs(self, result: SSLResult) -> CTAudit:
        assert self._http_client is not None
        assert result.certificate is not None
        if self._ct_registry is None:
            registry, error = await fetch_log_registry(
                self._http_client,
                url=self.ct_log_list_url,
                timeout=self.ct_log_list_timeout,
            )
            if registry is not None:
                self._ct_registry = registry
            # A fetch failure is not cached as a permanent "give up" -- the
            # next target's check will retry, since a transient network
            # blip on the first target shouldn't silently disable CT
            # checking for the rest of the scan.
        return await check_ct_logs_status(
            result.certificate.scts,
            client=self._http_client,
            registry=self._ct_registry,
            timeout=self.ct_log_list_timeout,
        )

    async def _enumerate_protocol(self, target: SSLTarget) -> EnumerationResult:
        base_config = self._probe_config(target)
        return await enumerate_protocol(
            target.host,
            target.port,
            starttls=target.starttls,
            base_config=base_config,
            include_ciphers=self.enumerate_ciphers,
        )

    async def _verify_chain(
        self,
        target: SSLTarget,
        result: SSLResult,
        handshake: HandshakeResult,
    ) -> ChainAudit:
        assert self._http_client is not None and self._trust_store is not None
        assert handshake.leaf_der is not None  # result.certificate implies this
        hostname = self.server_hostname or target.host
        return await build_chain_audit(
            handshake.leaf_der,
            handshake.peer_chain_der,
            client=self._http_client,
            hostname=hostname,
            now=self.as_of,
            store=self._trust_store,
            max_depth=self.max_chain_depth,
            fetch_timeout=self.chain_timeout,
            check_cross_sign=self.check_cross_sign,
        )

    async def _check_revocation(
        self,
        result: SSLResult,
        handshake: HandshakeResult,
    ) -> RevocationAudit:
        assert self._http_client is not None
        assert result.certificate is not None
        assert handshake.leaf_der is not None
        # Reuse chain_audit's fetched issuer when it's already there -- the
        # whole point of `chain.fetch_issuer_certificate` being a function
        # revocation.py calls rather than something it duplicates is so the
        # two checks never fetch the same certificate twice when both run.
        issuer = None
        if result.chain_audit is not None and result.chain_audit.links:
            issuer = result.chain_audit.links[0].raw
        return await check_revocation_status(
            handshake.leaf_der,
            result.certificate.revocation,
            client=self._http_client,
            issuer=issuer,
            # --- 0.6.3: no `now=self.as_of`. CRL and OCSP answers are judged by
            # the real clock, whatever --as-of says; see `check_revocation`.
            ocsp_timeout=self.ocsp_timeout,
            crl_timeout=self.crl_timeout,
        )

    async def _probe_with_retry(
        self,
        target: SSLTarget,
        context: ssl.SSLContext,
    ) -> Tuple[HandshakeResult, int]:
        """Probe with bounded retry, returning (result, attempts_used).

        Only timeout-class failures are retried. Retrying a refused connection
        or a TLS version rejection just repeats a deterministic answer, and a
        `STARTTLS_UNSUPPORTED` verdict is a finding about the target that will
        not change on the second try.
        """
        attempt = 1
        while True:
            handshake = await probe_tls(
                target.host,
                target.port,
                starttls=target.starttls,
                config=self._probe_config(target),
                context=context,
            )
            if handshake.status not in _BACKOFF_STATUSES:
                return handshake, attempt
            if attempt > self.max_retries:
                return handshake, attempt
            delay = self.retry_backoff_multiplier * (
                self.retry_backoff_base ** (attempt - 1)
            )
            await asyncio.sleep(delay)
            attempt += 1

    async def _probe_resumption(
        self,
        target: SSLTarget,
        context: ssl.SSLContext,
    ) -> Optional[bool]:
        """Capture a resumable session, then offer it back (items 4, 47).

        Owns BOTH handshakes rather than reusing a session from the timing
        samples. Those run with no post-handshake drain, so under TLS 1.3 the
        session they capture predates the NewSessionTicket and is not
        resumable — offering it back reports `session_reused=False` for a
        server that resumes perfectly well.

        That is not hypothetical: an earlier version of this method took the
        last timing sample's session and returned False for every TLS 1.3
        target. Owning the capture is what makes the drain impossible to
        forget, rather than a precondition stated in a docstring elsewhere.

        Returns None whenever either handshake fails to complete. A connection
        that did not finish has established nothing about resumption support,
        and False would assert the server refused to resume.
        """
        try:
            first = await probe_tls(
                target.host,
                target.port,
                starttls=target.starttls,
                config=self._probe_config(target, drain=self.resumption_drain_s),
                context=context,
            )
        except Exception:  # noqa: BLE001
            return None
        if first.status is not HandshakeStatus.OK or first.session is None:
            return None

        try:
            second = await probe_tls(
                target.host,
                target.port,
                starttls=target.starttls,
                config=self._probe_config(target, session=first.session),
                context=context,
            )
        except Exception:  # noqa: BLE001
            return None
        if second.status is not HandshakeStatus.OK:
            return None
        return bool(second.session_reused)

    # -- result assembly --------------------------------------------------

    def _build_result(
        self,
        target: SSLTarget,
        handshake: HandshakeResult,
        samples: List[float],
        start_wall: float,
        start_perf: float,
        attempt: int,
    ) -> SSLResult:
        result = SSLResult(
            host=target.host,
            port=target.port,
            starttls=target.starttls,
            status=handshake.status,
            start_time=start_wall,
            end_time=time.time(),
            resolved_ip=handshake.resolved_ip,
            ip_version=handshake.ip_version,
            error_message=handshake.error_message,
            attempt_number=attempt,
            measured=handshake.status is HandshakeStatus.OK,
            dns_ms=handshake.dns_ms,
            tcp_connect_ms=handshake.tcp_connect_ms,
            starttls_ms=handshake.starttls_ms,
            handshake_ms=handshake.handshake_ms,
            total_ms=(time.perf_counter() - start_perf) * 1000.0,
            tls_version=handshake.tls_version,
            tls_version_deprecated=handshake.tls_version.is_deprecated,
            cipher_name=handshake.cipher_name,
            cipher_protocol=handshake.cipher_protocol,
            cipher_bits=handshake.cipher_bits,
            cipher_id=handshake.cipher_id,
            alpn_protocol=handshake.alpn_protocol,
            session_reused=handshake.session_reused,
            session_id=handshake.session_id,
            handshake_bytes_sent=handshake.handshake_bytes_sent,
            handshake_bytes_received=handshake.handshake_bytes_received,
            starttls_bytes_sent=handshake.starttls_bytes_sent,
            starttls_bytes_received=handshake.starttls_bytes_received,
            peer_offered_no_certificate=handshake.peer_offered_no_certificate,
            chain_unavailable_reason=handshake.chain_unavailable_reason,
        )

        result.forward_secrecy = detect_forward_secrecy(
            handshake.tls_version, handshake.cipher_name
        )

        self._apply_samples(result, samples)
        self._apply_certificates(result, target, handshake)
        return result

    def _apply_samples(self, result: SSLResult, samples: List[float]) -> None:
        """Populate the handshake timing distribution (items 38, 57)."""
        result.handshake_samples_ms = list(samples)
        if not samples:
            return

        histogram = LatencyHistogram.from_values(samples)
        result.handshake_histogram = histogram
        result.handshake_min_ms = min(samples)
        result.handshake_mean_ms = histogram.mean

        if len(samples) < self.min_samples:
            # Item 57. Mean and min stay: both are exact at any sample count.
            # Percentiles do not, so they are left None rather than computed
            # from too few observations and printed indistinguishably from a
            # percentile over thousands.
            result.handshake_samples_refused = True
            return

        result.handshake_median_ms = histogram.quantile(0.50)
        result.handshake_p95_ms = histogram.quantile(0.95)
        result.handshake_p99_ms = histogram.quantile(0.99)

    def _apply_certificates(
        self,
        result: SSLResult,
        target: SSLTarget,
        handshake: HandshakeResult,
    ) -> None:
        """Parse the leaf and any observable chain onto the result.

        Every parse in this method is evaluated against `self.as_of`, not
        wall-clock time read independently per call — see item 55 and the
        as_of parameter docstring on __init__.
        """
        if handshake.leaf_der is not None:
            try:
                result.certificate = parse_certificate(
                    handshake.leaf_der, now=self.as_of
                )
            except ValueError as exc:
                result.error_message = (
                    f"{result.error_message + '; ' if result.error_message else ''}"
                    f"leaf certificate unparseable: {exc}"
                )

        if result.certificate is not None:
            hostname = self.server_hostname or target.host
            result.hostname_match = match_hostname(result.certificate, hostname)
            result.expiry_alert = expiry_alert(result.certificate.lifetime)

        chain = handshake.peer_chain_der
        if chain is None:
            result.chain_observed = False
            # chain_bytes stays None. Reporting 0 would say the server sent no
            # certificate bytes, which is a measurement it did not make.
            return

        result.chain_observed = True
        result.chain_length = len(chain)
        result.chain_bytes = sum(len(entry) for entry in chain)
        for der in chain:
            try:
                result.chain_certificates.append(parse_certificate(der, now=self.as_of))
            except ValueError:
                # A malformed intermediate is itself a finding; the position is
                # preserved by continuing rather than aborting the chain.
                continue

    # -- batch ------------------------------------------------------------

    async def check_targets(self, targets: Sequence[SSLTarget]) -> List[SSLResult]:
        """Check every target, bounded by the semaphore.

        The semaphore bounds the host x port **product**, not the host list.
        A 50-host scan across 7 ports is 350 connections; bounding by host
        would let 50 hosts x 7 ports run at once and turn the scanner into the
        thing being measured (item 2).
        """
        await self._ensure_async_primitives()
        self.total_checks = len(targets)
        self.check_counter = 0

        tasks = [asyncio.create_task(self.check_target(t)) for t in targets]
        gathered = await asyncio.gather(*tasks, return_exceptions=True)

        results: List[SSLResult] = []
        for target, outcome in zip(targets, gathered):
            if isinstance(outcome, BaseException):
                # An engine bug, not a target failure. Surfaced as a result
                # rather than swallowed so a partial scan is still usable and
                # the failure is attributable to a specific target.
                now = time.time()
                results.append(
                    SSLResult(
                        host=target.host,
                        port=target.port,
                        starttls=target.starttls,
                        status=HandshakeStatus.TCP_ERROR,
                        start_time=now,
                        end_time=now,
                        error_message=f"{type(outcome).__name__}: {outcome}",
                    )
                )
            else:
                results.append(outcome)
        return results

    def get_failed_hosts(self) -> Dict[str, int]:
        """Hosts with outstanding timeout-class failures, and their counts."""
        return dict(self.failed_hosts)


# ---------------------------------------------------------------------------
# Policy evaluation
# ---------------------------------------------------------------------------


@dataclass
class PolicyConfig:
    """Thresholds applied to decide `SSLResult.compliant` (item 50).

    Deliberately separate from `SSLCheckEngine`: the engine measures, this
    decides. Keeping them apart is what lets a stored raw result be re-judged
    under different policy without re-scanning, which the baseline store
    (foundation item 7) needs.
    """

    min_days_remaining: Optional[int] = None
    max_cert_lifetime_days: Optional[int] = None
    min_tls_version: Optional[TLSVersion] = None
    expected_issuer: Optional[str] = None
    expected_fingerprint: Optional[str] = None
    # 0.6.2 item 26. expected_cipher checks the primary handshake's own
    # negotiated cipher directly (SSLResult.cipher_name, item 33) — a
    # precise, single-handshake fact. expected_group has no stdlib
    # equivalent to check precisely against pre-Python 3.13 (SSLSocket has
    # no public API for the negotiated group before then), so it checks
    # negotiability instead: whether the expected group is among what
    # --deep-introspection's named_groups probe found the target willing
    # to negotiate at all, not necessarily what the primary handshake
    # itself picked. Both are None (not checked) unless the relevant data
    # is present — never a false failure for a check that did not run.
    expected_cipher: Optional[str] = None
    expected_group: Optional[str] = None
    require_hostname_match: bool = True
    require_forward_secrecy: bool = False
    reject_weak_key: bool = True
    reject_weak_signature: bool = True
    reject_deprecated_tls: bool = True
    require_revocation_source: bool = False
    # Only meaningful when the engine ran with `verify_chain=True` — see
    # `evaluate_policy`. Ignored (never flagged) when chain verification was
    # never attempted, since a check that did not run has not failed.
    require_valid_chain: bool = False
    # Only meaningful when the engine ran with `check_revocation=True`.
    # Default True (unlike require_valid_chain): an inconclusive check
    # (`revocation_audit.revoked is None` -- no responder reachable, no CRL
    # reachable) is never flagged by this, only a confirmed REVOKED is, so
    # there is no equivalent of an "unattempted check" false positive to
    # guard against by defaulting it off.
    reject_revoked: bool = True


# Ordering for --min-tls-version comparisons. UNKNOWN is absent on purpose:
# an unknown version cannot be ordered against a floor, and forcing it into
# the ordering would make it either always pass or always fail.
_TLS_ORDER: Dict[TLSVersion, int] = {
    TLSVersion.SSLV3: 0,
    TLSVersion.TLSV1_0: 1,
    TLSVersion.TLSV1_1: 2,
    TLSVersion.TLSV1_2: 3,
    TLSVersion.TLSV1_3: 4,
}


def evaluate_policy(result: SSLResult, policy: PolicyConfig) -> SSLResult:
    """Set `compliant` and `policy_failures` on `result`, in place.

    Leaves `compliant` as None when the endpoint was never measured. A target
    that did not answer has not failed policy — it has not been assessed, and
    reporting it as non-compliant would put an unreachable host and an expired
    certificate in the same bucket.
    """
    if not result.measured:
        return result

    failures: List[str] = []

    if policy.reject_deprecated_tls and result.tls_version_deprecated:
        failures.append(f"deprecated TLS version {result.tls_version.value}")

    if policy.min_tls_version is not None:
        floor = _TLS_ORDER.get(policy.min_tls_version)
        actual = _TLS_ORDER.get(result.tls_version)
        if floor is not None and actual is not None and actual < floor:
            failures.append(
                f"TLS {result.tls_version.value} below floor "
                f"{policy.min_tls_version.value}"
            )

    if policy.require_forward_secrecy and result.forward_secrecy is False:
        failures.append("no forward secrecy in negotiated cipher suite")

    if policy.require_hostname_match and result.hostname_match not in (
        HostnameMatch.MATCH,
        HostnameMatch.NOT_CHECKED,
    ):
        failures.append(f"hostname {result.hostname_match.value}")

    certificate = result.certificate
    if certificate is None:
        if result.peer_offered_no_certificate:
            failures.append("peer offered no certificate")
        result.policy_failures = failures
        result.compliant = not failures
        return result

    if policy.reject_weak_key and certificate.public_key.weak:
        failures.append(certificate.public_key.weak_reason or "weak public key")

    if policy.reject_weak_signature and certificate.signature_weak:
        failures.append(certificate.signature_weak_reason or "weak signature algorithm")

    lifetime = certificate.lifetime
    if lifetime is not None:
        if lifetime.expired:
            failures.append("certificate expired")
        if lifetime.not_yet_valid:
            failures.append("certificate not yet valid")
        if (
            policy.min_days_remaining is not None
            and lifetime.days_remaining < policy.min_days_remaining
        ):
            failures.append(
                f"{lifetime.days_remaining} days remaining, below "
                f"{policy.min_days_remaining}"
            )
        if (
            policy.max_cert_lifetime_days is not None
            and lifetime.lifetime_days > policy.max_cert_lifetime_days
        ):
            failures.append(
                f"certificate lifetime {lifetime.lifetime_days} days exceeds "
                f"{policy.max_cert_lifetime_days}"
            )

    if policy.expected_issuer is not None:
        haystack = (certificate.issuer_dn or "").lower()
        if policy.expected_issuer.lower() not in haystack:
            failures.append(
                f"issuer {certificate.issuer_cn or certificate.issuer_dn!r} does "
                f"not match expected {policy.expected_issuer!r}"
            )

    if policy.expected_fingerprint is not None and certificate.fingerprints:
        expected = policy.expected_fingerprint.strip().lower().replace(":", "")
        actual_values = {
            certificate.fingerprints.cert_sha256.lower(),
            certificate.fingerprints.spki_sha256.lower(),
            certificate.fingerprints.spki_sha256_b64,
        }
        if expected not in {v.lower() for v in actual_values}:
            failures.append("certificate fingerprint does not match expected value")

    if policy.expected_cipher is not None:
        if result.cipher_name is None:
            failures.append(
                f"expected cipher {policy.expected_cipher!r} but no cipher was negotiated"
            )
        elif result.cipher_name.upper() != policy.expected_cipher.upper():
            failures.append(
                f"negotiated cipher {result.cipher_name!r} does not match "
                f"expected {policy.expected_cipher!r}"
            )

    if policy.expected_group is not None:
        if (
            result.deep_introspection is None
            or result.deep_introspection.named_groups is None
            or not result.deep_introspection.named_groups.attempted
        ):
            failures.append(
                f"expected group {policy.expected_group!r} but group negotiability "
                "was not checked (requires --deep-introspection)"
            )
        elif policy.expected_group.upper() not in {
            g.upper() for g in result.deep_introspection.named_groups.groups
        }:
            failures.append(
                f"expected group {policy.expected_group!r} is not among the "
                "target's negotiable named groups"
            )

    if policy.require_revocation_source and not certificate.revocation.has_any_source:
        # Short-lived certificates are exempt under the CA/B Baseline
        # Requirements, so demanding a revocation source from one would report
        # a correctly issued modern certificate as a finding. That is exactly
        # the mistake item 30 exists to prevent.
        if not (lifetime is not None and lifetime.short_lived):
            failures.append("no OCSP or CRL revocation source in certificate")

    if (
        policy.require_valid_chain
        and result.chain_audit is not None
        and result.chain_audit.attempted
        and not result.chain_audit.verified
    ):
        failures.append(
            result.chain_audit.verification_error
            or "certificate chain did not validate"
        )

    if (
        policy.reject_revoked
        and result.revocation_audit is not None
        and result.revocation_audit.revoked is True
    ):
        reasons = []
        if result.revocation_audit.ocsp_status is OCSPStatus.REVOKED:
            reasons.append("OCSP")
        if result.revocation_audit.crl_status is CRLStatus.REVOKED:
            reasons.append("CRL")
        failures.append(f"certificate revoked (per {' and '.join(reasons)})")

    result.policy_failures = failures
    result.compliant = not failures
    return result


def iso_timestamp(epoch: float) -> str:
    """Render a wall-clock epoch for export."""
    return datetime.fromtimestamp(epoch).isoformat()


__all__ = [
    "DEFAULT_SCAN_PORTS",
    "PolicyConfig",
    "SSLCheckEngine",
    "SSLResult",
    "SSLTarget",
    "TargetManager",
    "detect_forward_secrecy",
    "evaluate_policy",
    "iso_timestamp",
    "parse_resolve_flags",
    "unused_resolve_flags",
]
