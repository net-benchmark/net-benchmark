"""DNS-over-TLS connection sharing, tested against a local TLS server.

The server runs in its own thread with its own event loop, for two reasons:
it has to outlive a single asyncio.run() so engine reuse across loops can be
tested, and a client-side stall must not also stall the server and hide a
hang. Every name gets its own address and TTL, so an answer that reaches the
wrong query is detected rather than looking like a success.

The same server also speaks minimal DNS-over-HTTPS, for the tests on reusing
one engine across event loops.
"""

import asyncio
import datetime
import functools
import ipaddress
import random
import socket
import ssl
import struct
import threading
import time
from pathlib import Path
from typing import (
    Any,
    Callable,
    Coroutine,
    Dict,
    Iterator,
    List,
    Optional,
    Set,
    Tuple,
    TypeVar,
)

import dns.message
import dns.rrset
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from net_benchmark.dns_benchmark.core import (
    DNSQueryEngine,
    DNSQueryResult,
    QueryProtocol,
    QueryStatus,
)

T = TypeVar("T")

NAMES = [f"host-{i}.test" for i in range(50)]


def expected_answer(domain: str) -> Tuple[List[str], int]:
    """The (answers, ttl) pair the server gives for `domain`, unique per name."""
    label = domain.split(".")[0]
    number = int(label.split("-")[1]) if label.startswith("host-") else 999
    return [f"10.0.{number // 250}.{number % 250 + 1}"], 1000 + number


def make_response(query: dns.message.Message) -> bytes:
    name = query.question[0].name
    answers, ttl = expected_answer(name.to_text(omit_final_dot=True))
    response = dns.message.make_response(query)
    response.answer.append(dns.rrset.from_text(name, ttl, "IN", "A", *answers))
    return response.to_wire()


class DotServer:
    """A DoT server whose faults are set as plain attributes by each test."""

    def __init__(self, certfile: Path, keyfile: Path) -> None:
        self._ssl = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl.load_cert_chain(certfile, keyfile)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._server: Optional[asyncio.base_events.Server] = None
        self._tasks: Set["asyncio.Task[None]"] = set()
        self.port = 0

        self.connections = 0  # TLS connections accepted in total
        self.open_connections = 0  # of those, not yet closed by the client
        self.queries: List[str] = []

        self.delay: Callable[[str], float] = lambda name: random.uniform(0.010, 0.050)
        self.unanswered: Set[str] = set()
        self.reverse_batch = 0  # hold this many queries, answer them backwards
        self.close_first_after = 0  # drop connection 1 after this many queries
        self.mute_first = False  # connection 1 reads but never answers
        self.decoy = False  # precede each answer with one to another question

    def start(self) -> None:
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._listen(), self._loop).result(10)

    async def _listen(self) -> None:
        self._server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0, ssl=self._ssl
        )
        self.port = self._server.sockets[0].getsockname()[1]

    def stop(self) -> None:
        asyncio.run_coroutine_threadsafe(self._shutdown(), self._loop).result(10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(10)
        self._loop.close()

    async def _shutdown(self) -> None:
        assert self._server is not None
        self._server.close()
        tasks = asyncio.all_tasks() - {asyncio.current_task()}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        self.open_connections += 1
        number = self.connections
        received = 0
        held: List[dns.message.Message] = []
        try:
            while True:
                (length,) = struct.unpack("!H", await reader.readexactly(2))
                query = dns.message.from_wire(await reader.readexactly(length))
                name = query.question[0].name.to_text(omit_final_dot=True)
                self.queries.append(name)
                received += 1
                if number == 1 and received == self.close_first_after:
                    return
                if name in self.unanswered or (number == 1 and self.mute_first):
                    continue
                if self.reverse_batch:
                    held.append(query)
                    if len(held) == self.reverse_batch:
                        for item in reversed(held):
                            self._send(writer, make_response(item))
                        held.clear()
                    continue
                task = asyncio.ensure_future(self._answer(writer, query, name))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self.open_connections -= 1
            writer.close()

    async def _answer(
        self, writer: asyncio.StreamWriter, query: dns.message.Message, name: str
    ) -> None:
        await asyncio.sleep(self.delay(name))
        if self.decoy:
            other = dns.message.make_query("host-49.test", "A", id=query.id)
            self._send(writer, make_response(other))
        self._send(writer, make_response(query))

    @staticmethod
    def _send(writer: asyncio.StreamWriter, wire: bytes) -> None:
        if not writer.is_closing():
            writer.write(struct.pack("!H", len(wire)) + wire)

    def wait_all_closed(self, timeout: float = 3.0) -> bool:
        """The server learns about a close a moment after the client does it."""
        deadline = time.monotonic() + timeout
        while self.open_connections and time.monotonic() < deadline:
            time.sleep(0.01)
        return self.open_connections == 0


class DohServer(DotServer):
    """Just enough HTTP/1.1 with keep-alive to answer DoH POST requests."""

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.connections += 1
        self.open_connections += 1
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).lower()
                length = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
                query = dns.message.from_wire(await reader.readexactly(length))
                await asyncio.sleep(0.01)
                body = make_response(query)
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"content-type: application/dns-message\r\n"
                    b"content-length: %d\r\n\r\n" % len(body) + body
                )
        except (asyncio.IncompleteReadError, OSError):
            pass
        finally:
            self.open_connections -= 1
            writer.close()


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local DoT test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    usage = {
        field: field in ("digital_signature", "key_cert_sign")
        for field in (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        )
    }
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(**usage), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("dot-tls")
    certfile, keyfile = folder / "cert.pem", folder / "key.pem"
    certfile.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return certfile, keyfile


@pytest.fixture
def server(
    certificate: Tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> Iterator[DotServer]:
    certfile, keyfile = certificate
    # The engine keeps its real verification settings; only the trust store
    # it loads is pointed at the test certificate.
    monkeypatch.setenv("SSL_CERT_FILE", str(certfile))
    dot_server = DotServer(certfile, keyfile)
    dot_server.start()
    yield dot_server
    dot_server.stop()


@pytest.fixture
def doh_server(
    certificate: Tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> Iterator[DohServer]:
    certfile, keyfile = certificate
    monkeypatch.setenv("SSL_CERT_FILE", str(certfile))
    http_server = DohServer(certfile, keyfile)
    http_server.start()
    yield http_server
    http_server.stop()


def make_engine(port: int, **kwargs: Any) -> DNSQueryEngine:
    """An engine whose run_benchmark() reaches the test port instead of 853."""
    engine = DNSQueryEngine(**{"timeout": 5.0, "max_retries": 0, **kwargs})
    engine.query_single_dot = functools.partial(  # type: ignore[method-assign]
        engine.query_single_dot, port=port
    )
    return engine


async def benchmark(
    engine: DNSQueryEngine, domains: List[str], **kwargs: Any
) -> List[DNSQueryResult]:
    return await engine.run_benchmark(
        resolvers=[{"ip": "127.0.0.1", "name": "local"}],
        domains=domains,
        protocol=QueryProtocol.DOT,
        **kwargs,
    )


def run(coroutine: Coroutine[Any, Any, T], limit: float = 30.0) -> T:
    """asyncio.run() with a limit, so a hang is a failure and not a stuck CI."""
    return asyncio.run(asyncio.wait_for(coroutine, limit))


def failed(results: List[DNSQueryResult]) -> List[DNSQueryResult]:
    return [r for r in results if r.status != QueryStatus.SUCCESS]


def wrong(results: List[DNSQueryResult]) -> List[DNSQueryResult]:
    return [
        r
        for r in results
        if r.status == QueryStatus.SUCCESS
        and (r.answers, r.ttl) != expected_answer(r.domain)
    ]


# ---------------------------------------------------------------------------
# Correct answers, one connection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("concurrency", [1, 2, 5, 20, 100])
def test_parallel_queries_share_one_connection(
    server: DotServer, concurrency: int
) -> None:
    engine = make_engine(server.port, max_concurrent_queries=concurrency)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES, iterations=4, warmup_fast=True)
        await engine.close()
        assert asyncio.all_tasks() - {asyncio.current_task()} == set()
        return results

    # Tasks of the wrapper itself would count as leftovers, so no wait_for here.
    results = asyncio.run(scenario())

    assert len(results) == 200
    assert {
        "failed": len(failed(results)),
        "wrong answers": len(wrong(results)),
        "connections": server.connections,
    } == {"failed": 0, "wrong answers": 0, "connections": 1}
    assert server.wait_all_closed()


def test_answers_in_reverse_order_reach_the_right_query(server: DotServer) -> None:
    server.reverse_batch = 25
    engine = make_engine(server.port, max_concurrent_queries=25)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES)
        await engine.close()
        return results

    results = run(scenario())
    assert failed(results) == []
    assert wrong(results) == []
    assert server.connections == 1


def test_same_id_with_another_question_is_ignored(server: DotServer) -> None:
    server.decoy = True
    engine = make_engine(server.port, max_concurrent_queries=5)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES[:20])
        await engine.close()
        return results

    results = run(scenario())
    assert failed(results) == []
    assert wrong(results) == []


# ---------------------------------------------------------------------------
# Timeouts
# ---------------------------------------------------------------------------


def test_unanswered_query_times_out_alone(server: DotServer) -> None:
    server.unanswered = {"host-7.test"}
    engine = make_engine(server.port, max_concurrent_queries=20, timeout=0.5)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES)
        await engine.close()
        return results

    results = run(scenario())
    assert [(r.domain, r.status) for r in failed(results)] == [
        ("host-7.test", QueryStatus.TIMEOUT)
    ]
    assert wrong(results) == []
    assert server.connections == 1
    assert engine.get_failed_resolvers() == {"127.0.0.1": 1}


def test_late_answer_is_dropped(server: DotServer) -> None:
    """The late answer arrives while other queries are waiting on the connection."""
    server.delay = lambda name: 0.6 if name == "host-7.test" else 0.05
    engine = make_engine(server.port, max_concurrent_queries=2, timeout=0.3)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES)  # keeps running past 0.6 s
        await engine.close()
        return results

    results = run(scenario())
    assert [r.domain for r in failed(results)] == ["host-7.test"]
    assert wrong(results) == []
    assert server.connections == 1


def test_silent_connection_is_replaced(server: DotServer) -> None:
    """A path that dropped silently gives no error, only timeouts."""
    server.mute_first = True
    engine = make_engine(
        server.port, max_concurrent_queries=10, timeout=0.4, max_retries=1
    )

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES[:10])
        await engine.close()
        return results

    results = run(scenario())
    assert failed(results) == []
    assert wrong(results) == []
    assert server.connections == 2
    assert server.wait_all_closed()


def test_replacing_a_silent_connection_spares_its_other_queries(
    server: DotServer,
) -> None:
    server.unanswered = {"host-1.test"}
    server.delay = lambda name: 0.3 if name == "host-2.test" else 0.01
    engine = make_engine(server.port, timeout=0.4)

    async def scenario() -> List[DNSQueryResult]:
        def query(domain: str) -> "asyncio.Task[DNSQueryResult]":
            return asyncio.ensure_future(
                engine.query_single_dot("127.0.0.1", "local", domain)
            )

        first = query("host-1.test")
        await asyncio.sleep(0.25)
        second = query("host-2.test")  # still waiting when the first times out
        await first
        third = query("host-3.test")
        results = [await first, await second, await third]
        await engine.close()
        return results

    results = run(scenario())
    assert [r.status for r in results] == [
        QueryStatus.TIMEOUT,
        QueryStatus.SUCCESS,
        QueryStatus.SUCCESS,
    ]
    assert wrong(results) == []
    assert server.connections == 2
    assert server.wait_all_closed()


# ---------------------------------------------------------------------------
# Connection failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("retries", [0, 2])
def test_server_closing_mid_run_recovers(server: DotServer, retries: int) -> None:
    server.close_first_after = 60
    engine = make_engine(
        server.port, max_concurrent_queries=20, max_retries=retries, timeout=2.0
    )

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES, iterations=4)
        await engine.close()
        return results

    results = run(scenario())
    assert len(results) == 200
    assert wrong(results) == []
    assert server.connections == 2
    assert server.wait_all_closed()
    if retries:
        assert failed(results) == []
    else:
        # Only what was in flight on the dead connection is lost, and it
        # fails at once instead of waiting for the timeout.
        assert 1 <= len(failed(results)) <= 20
        assert {r.status for r in failed(results)} == {QueryStatus.UNKNOWN_ERROR}
        assert max(r.latency_ms for r in failed(results)) < 1000


def test_failed_connection_attempt_is_shared() -> None:
    """Queries waiting for one connection must not each repeat its timeout."""
    with socket.create_server(("127.0.0.1", 0), backlog=128) as blackhole:
        port = blackhole.getsockname()[1]  # accepts TCP, never answers TLS
        engine = make_engine(port, max_concurrent_queries=20, timeout=0.3)

        async def scenario() -> List[DNSQueryResult]:
            results = await benchmark(engine, NAMES[:20])
            await engine.close()
            return results

        started = time.monotonic()
        results = run(scenario())
        elapsed = time.monotonic() - started

    assert {r.status for r in results} == {QueryStatus.TIMEOUT}
    assert elapsed < 2.0  # 20 x 0.3 s if every query tried in turn


def test_close_does_not_wait_for_an_unresponsive_server(
    certificate: Tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    """asyncio alone waits 30 s for the peer's half of the TLS shutdown."""
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate[0]))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    finished = threading.Event()

    with socket.create_server(("127.0.0.1", 0)) as listener:

        def handshake_then_nothing() -> None:
            connection, _ = listener.accept()
            with context.wrap_socket(connection, server_side=True):
                finished.wait(30)

        thread = threading.Thread(target=handshake_then_nothing, daemon=True)
        thread.start()
        engine = make_engine(listener.getsockname()[1], timeout=0.3)

        async def scenario() -> List[DNSQueryResult]:
            results = await benchmark(engine, NAMES[:3])
            await engine.close()
            return results

        started = time.monotonic()
        results = run(scenario())
        elapsed = time.monotonic() - started
        finished.set()
        thread.join(5)

    assert {r.status for r in results} == {QueryStatus.TIMEOUT}
    assert elapsed < 5.0


def test_cancelled_run_leaves_nothing_open(server: DotServer) -> None:
    server.unanswered = set(NAMES)
    engine = make_engine(server.port, max_concurrent_queries=20)

    async def scenario() -> None:
        task = asyncio.ensure_future(benchmark(engine, NAMES))
        await asyncio.sleep(0.3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await engine.close()
        assert asyncio.all_tasks() - {asyncio.current_task()} == set()

    asyncio.run(scenario())
    assert server.connections == 1
    assert server.wait_all_closed()


# ---------------------------------------------------------------------------
# Latency
# ---------------------------------------------------------------------------


def test_waiting_for_the_handshake_is_not_latency(
    server: DotServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the query that opens the connection reports the handshake."""
    real_open = asyncio.open_connection

    async def slow_open(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.5)
        return await real_open(*args, **kwargs)

    monkeypatch.setattr(asyncio, "open_connection", slow_open)
    engine = make_engine(server.port, max_concurrent_queries=20)

    async def scenario() -> List[DNSQueryResult]:
        results = await benchmark(engine, NAMES[:20])
        await engine.close()
        return results

    results = run(scenario())
    assert failed(results) == []
    slow = [r for r in results if r.latency_ms >= 500]
    assert len(slow) == 1
    assert server.connections == 1


# ---------------------------------------------------------------------------
# Engine reuse across event loops
# ---------------------------------------------------------------------------


def test_engine_works_in_two_asyncio_runs(server: DotServer) -> None:
    """dns monitoring calls asyncio.run() once per check on a single engine.

    More queries than max_concurrent_queries, because an uncontended
    asyncio.Semaphore never binds to a loop and would hide the problem.
    """
    engine = make_engine(server.port, max_concurrent_queries=5)

    for check in (1, 2):
        results = run(benchmark(engine, NAMES))
        assert failed(results) == []
        assert wrong(results) == []
        assert server.connections == check
        # asyncio.run() ends the loop, so its connection must end with it.
        assert server.wait_all_closed()

    asyncio.run(engine.close())


def test_close_from_another_loop_after_an_unclean_one(server: DotServer) -> None:
    """A loop closed without cancelling its tasks cannot clean up after itself."""
    engine = make_engine(server.port, max_concurrent_queries=5)
    loop = asyncio.new_event_loop()
    results = loop.run_until_complete(benchmark(engine, NAMES[:10]))
    loop.close()
    assert failed(results) == []
    assert server.open_connections == 1

    asyncio.run(engine.close())
    assert server.wait_all_closed()

    states: Dict[str, int] = {"failed": len(failed(run(benchmark(engine, NAMES))))}
    assert states == {"failed": 0}


async def doh_benchmark(
    engine: DNSQueryEngine, server: DohServer, domains: List[str]
) -> List[DNSQueryResult]:
    return await engine.run_benchmark(
        resolvers=[{"ip": "127.0.0.1", "name": "local"}],
        domains=domains,
        protocol=QueryProtocol.DOH,
        doh_urls={"127.0.0.1": f"https://127.0.0.1:{server.port}/dns-query"},
    )


def test_doh_works_in_several_asyncio_runs(doh_server: DohServer) -> None:
    """Retries are off: they would hide the queries lost to the old loop."""
    engine = make_engine(doh_server.port, max_concurrent_queries=5)

    for _check in range(3):
        before = doh_server.connections
        results = run(doh_benchmark(engine, doh_server, NAMES[:20]))
        assert failed(results) == []
        assert wrong(results) == []
        # Only this run's connections may be open, none from earlier loops.
        opened = doh_server.connections - before
        deadline = time.monotonic() + 3.0
        while doh_server.open_connections > opened and time.monotonic() < deadline:
            time.sleep(0.01)
        assert doh_server.open_connections <= opened

    asyncio.run(engine.close())
    assert doh_server.wait_all_closed()


def test_doh_connection_is_still_reused_within_one_run(doh_server: DohServer) -> None:
    engine = make_engine(doh_server.port, max_concurrent_queries=1)

    async def scenario() -> List[DNSQueryResult]:
        first = await doh_benchmark(engine, doh_server, NAMES[:5])
        second = await doh_benchmark(engine, doh_server, NAMES[:5])
        await engine.close()
        return first + second

    assert failed(run(scenario())) == []
    assert doh_server.connections == 1
    assert doh_server.wait_all_closed()
