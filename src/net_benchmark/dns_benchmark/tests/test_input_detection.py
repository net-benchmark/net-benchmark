"""--domains and --resolvers take a file path or an inline list."""

import errno
from pathlib import Path

import pytest

from net_benchmark.dns_benchmark.core import DomainManager, ResolverManager


def test_long_inline_domain_list_is_not_a_path() -> None:
    """Longer than a file name may be, which pathlib reports as an error."""
    names = [f"host-{i}.example.com" for i in range(200)]
    assert DomainManager.parse_domains_input(",".join(names)) == names


def test_long_inline_resolver_list_is_not_a_path() -> None:
    ips = [f"10.0.0.{i}" for i in range(1, 101)]
    result = ResolverManager.parse_resolvers_input(",".join(ips))
    assert [r["ip"] for r in result] == ips


def test_other_path_errors_are_still_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only "name too long" means "not a file"; the rest is a real problem."""

    def denied(self: Path) -> bool:
        raise PermissionError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(Path, "is_file", denied)
    with pytest.raises(PermissionError):
        DomainManager.parse_domains_input("google.com,github.com")
