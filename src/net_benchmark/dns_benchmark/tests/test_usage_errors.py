"""--- 0.6.3: a mistake in the options of a dns command exits 2, before any query.

These cases printed an error and exited 0, crashed with exit 1, never ended, or
ran and measured something else, so a misconfigured CI job passed.
"""

import time
from unittest.mock import AsyncMock

import pytest
from click.testing import CliRunner

from net_benchmark.dns_benchmark.cli import dns
from net_benchmark.dns_benchmark.core import (
    DNSQueryResult,
    DomainManager,
    QueryStatus,
    ResolverManager,
)

BENCH = ["benchmark", "--resolvers", "1.1.1.1", "--domains", "a.com"]
TOP = ["top", "--domains", "a.com"]
COMPARE = ["compare", "1.1.1.1", "8.8.8.8", "--domains", "a.com"]
MONITORING = ["monitoring", "--resolvers", "1.1.1.1", "--domains", "a.com"]
ALL = [BENCH, TOP, COMPARE, MONITORING]
IDS = ["benchmark", "top", "compare", "monitoring"]
ENGINE = "net_benchmark.dns_benchmark.cli.DNSQueryEngine.run_benchmark"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """An own working directory with the input files the cases below name."""
    monkeypatch.chdir(tmp_path)
    files = {
        "comments.txt": "# staging\n\n   \n  # indented\n",
        "empty.json": '{"resolvers": []}',
        "list.json": '[{"name": "a", "ip": "1.1.1.1"}]',
        "no_ip.json": '{"resolvers": [{"name": "a"}]}',
        "broken.json": "{",
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    return tmp_path


@pytest.fixture
def refused(folder, monkeypatch):
    """Assert that a command exits 2 with `message`, queries and writes nothing."""
    run = AsyncMock(side_effect=AssertionError("a query was about to be sent"))
    monkeypatch.setattr(ENGINE, run)

    def check(args, message):
        before = sorted(p.name for p in folder.iterdir())
        result = CliRunner().invoke(dns, args)
        assert result.exit_code == 2, result.output
        assert f"Error: {message}" in result.output
        run.assert_not_called()
        assert sorted(p.name for p in folder.iterdir()) == before

    return check


def with_option(command, option, value):
    """`command` with `option` set to `value`, replacing it if present."""
    args = list(command)
    if option in args:
        args[args.index(option) + 1] = value
        return args
    return [*args, option, value]


@pytest.mark.parametrize("command", ALL, ids=IDS)
@pytest.mark.parametrize(
    "domains, message",
    [
        ("missing.txt", "'missing.txt' is neither an existing file nor a domain name"),
        ("lists/prod", "'lists/prod' is neither an existing file nor a domain name"),
        ("comments.txt", "No domains found in 'comments.txt'"),
        (",", "No domains found in ','"),
        (" ", "Domain input cannot be empty"),
    ],
)
def test_domains(refused, command, domains, message):
    refused(
        with_option(command, "--domains", domains), f"Could not load domains: {message}"
    )


@pytest.mark.parametrize("command", [TOP, COMPARE, MONITORING], ids=IDS[1:])
def test_empty_domains_value_does_not_mean_the_sample_domains(refused, command):
    refused(with_option(command, "--domains", ""), "Could not load domains")


@pytest.mark.parametrize("command", [BENCH, MONITORING], ids=["benchmark", "mon"])
@pytest.mark.parametrize(
    "resolvers, message",
    [
        ("missing.json", "Could not load resolvers: Invalid resolver input"),
        ("empty.json", "Could not load resolvers: No resolvers found"),
        ("list.json", 'Could not load resolvers: list.json must hold {"resolvers"'),
        ("no_ip.json", "Could not load resolvers: Resolver without 'name' and 'ip'"),
        ("broken.json", "Could not load resolvers"),
        (",", "Could not load resolvers: No resolvers found in ','"),
        (" ", "Could not load resolvers: Resolver input cannot be empty"),
        ("Cloudflare,Gogle", "Unknown resolver 'Gogle'"),
        ("1.1.1.1:53,8.8.8.8", "Unknown resolver '1.1.1.1:53'"),
    ],
)
def test_resolvers(refused, command, resolvers, message):
    refused(with_option(command, "--resolvers", resolvers), message)


@pytest.mark.parametrize(
    "args, message",
    [
        (["benchmark"], "Either provide --resolvers and --domains"),
        (["benchmark", "--resolvers", "1.1.1.1"], "Either provide --resolvers and"),
        (["monitoring"], "Either provide --resolvers or use --use-defaults"),
        ([*BENCH, "--formats", "json"], "Invalid format 'json'"),
        ([*BENCH, "--output", "comments.txt"], "Could not create the --output folder"),
        ([*MONITORING, "--output", "no/x.log"], "Cannot write --output"),
        ([*TOP, "--output", "no/x.json"], "--output 'no/x.json' must be a file"),
        ([*COMPARE, "--output", "."], "--output '.' must be a file"),
        ([*TOP, "--category", "nope"], "No resolvers found for category 'nope'"),
        (["compare", "1.1.1.1"], "Need at least 2 valid resolvers to compare"),
        (["compare", "Cloudflare", "Google", "Quad8"], "Unknown resolver 'Quad8'"),
        (["compare", "1.1.1.1", "1.1.1.999"], "Unknown resolver '1.1.1.999'"),
        (["list-resolvers", "--category", "nope"], "No resolvers found for category"),
        (["list-domains", "--category", "nope"], "No domains found for category"),
        (["generate-config", "--category", "nope"], "No resolvers or domains found"),
        (["generate-config", "--output", "no/x.yaml"], "Cannot write --output"),
    ],
)
def test_other_mistakes(refused, args, message):
    refused(args, message)


@pytest.mark.parametrize("command", ["benchmark", "monitoring"])
@pytest.mark.parametrize(
    "options, named",
    [
        (["--resolvers", "1.1.1.1"], "--resolvers"),
        (["--domains", "a.com"], "--domains"),
        (["--domains", ""], "--domains"),
        (
            ["--resolvers", "1.1.1.1", "--domains", "a.com"],
            "--resolvers and --domains",
        ),
    ],
)
def test_own_lists_with_use_defaults(refused, command, options, named):
    """The built-in lists were queried and the given ones ignored."""
    refused(
        [command, "--use-defaults", *options],
        f"{named} cannot be used with --use-defaults",
    )


@pytest.mark.parametrize("command", ALL[:3], ids=IDS[:3])
@pytest.mark.parametrize(
    "value, message",
    [("A,AAAAA", "Unknown record type 'AAAAA'"), (" , ", "No record type")],
)
def test_record_types(refused, command, value, message):
    refused([*command, "--record-types", value], message)


@pytest.mark.parametrize("command", ALL, ids=IDS)
def test_doh_url_without_doh(refused, command):
    args = [*command, "--doh-url", "https://dns.example/dns-query"]
    refused(args, "--doh-url requires --doh.")
    refused([*args, "--dot"], "--doh-url requires --doh.")


@pytest.mark.parametrize(
    "command, option, value",
    [
        *[(c, "--timeout", v) for c in ALL[:3] for v in ("0", "-1")],
        *[(c, "--max-concurrent", v) for c in ALL[:3] for v in ("0", "-1")],
        *[(c, "--iterations", "0") for c in (BENCH, COMPARE)],
        (BENCH, "--retries", "-1"),
        (TOP, "--limit", "0"),
        (MONITORING, "--interval", "-1"),
        (MONITORING, "--duration", "-1"),
        (["list-domains"], "--count", "0"),
    ],
)
def test_numbers_out_of_range(refused, command, option, value):
    refused([*command, option, value], f"Invalid value for '{option}'")


def test_valid_input_still_runs(folder, monkeypatch):
    now = time.time()
    answer = DNSQueryResult(
        resolver_ip="1.1.1.1",
        resolver_name="Cloudflare",
        domain="a.com",
        record_type="A",
        start_time=now,
        end_time=now + 0.01,
        latency_ms=10.0,
        status=QueryStatus.SUCCESS,
        answers=["192.0.2.1"],
        ttl=60,
    )
    run = AsyncMock(return_value=[answer])
    monkeypatch.setattr(ENGINE, run)
    args = with_option(BENCH, "--resolvers", "Cloudflare,2606:4700:4700::1111")
    args += ["--record-types", "a, AAAA,", "--formats", "csv", "--quiet"]
    result = CliRunner().invoke(dns, args)
    assert result.exit_code == 0, result.output
    assert run.await_args.kwargs["record_types"] == ["A", "AAAA"]


def test_dot_accepts_a_host_name(folder, monkeypatch):
    """DoT connects by name, so only plain DNS needs an IP address."""
    run = AsyncMock(side_effect=KeyboardInterrupt)
    monkeypatch.setattr(ENGINE, run)
    args = with_option(BENCH, "--resolvers", "dns.example,1.1.1.1")
    assert CliRunner().invoke(dns, [*args, "--dot"]).exit_code == 0
    assert run.await_args.kwargs["resolvers"][0]["ip"] == "dns.example"


# Code that imports the managers gets a ValueError, not an empty list.
@pytest.mark.parametrize("value", [",", " ", "comments.txt"])
def test_parse_domains_input_without_domain(folder, value):
    with pytest.raises(ValueError):
        DomainManager.parse_domains_input(value)


@pytest.mark.parametrize("value", [",", " ", "empty.json", "list.json", "no_ip.json"])
def test_parse_resolvers_input_without_resolver(folder, value):
    with pytest.raises(ValueError):
        ResolverManager.parse_resolvers_input(value)
