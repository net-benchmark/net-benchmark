"""Draft release: what a first run creates, and what a second run refuses.

``gh`` is a stub that keeps the releases in memory. It answers at once, where
GitHub can take a moment to list a new release, and it does not run the ``--jq``
filter. The rehearsal of the release jobs covers the real command.
"""

import hashlib
import json
from pathlib import Path
from typing import Any

import draft_release as draft
import pytest

TAG = "v1.2.3"
WHEEL = "net_benchmark-1.2.3-py3-none-any.whl"
SDIST = "net_benchmark-1.2.3.tar.gz"
SBOM = "net-benchmark-1.2.3.cdx.json"
SUMMED = [WHEEL, SDIST, SBOM, "LICENCES.md"]
ALL = [*SUMMED, "SHA256SUMS"]


def asset(name: str, content: bytes, state: str = "uploaded") -> dict[str, Any]:
    digest = f"sha256:{hashlib.sha256(content).hexdigest()}"
    return {"name": name, "state": state, "digest": digest}


class GitHub:
    """The releases of one repository, changed only through gh commands."""

    def __init__(self, folder: Path) -> None:
        self.releases: list[dict[str, Any]] = []
        self.writes: list[str] = []
        self.dist = folder / "dist"
        self.licences = folder / "licences"
        self.dist.mkdir()
        self.licences.mkdir()
        for name in (WHEEL, SDIST):
            (self.dist / name).write_bytes(name.encode())
        for name in (SBOM, "LICENCES.md"):
            (self.licences / name).write_bytes(name.encode())

    def gh(self, *args: str) -> str:
        if args[0] == "api":
            return "\n".join(json.dumps(release) for release in self.releases)
        command, tag = args[1:3]
        self.writes.append(command)
        assert "--clobber" not in args
        files = [Path(a) for a in args[3:] if Path(a).is_file()]
        assets = [asset(path.name, path.read_bytes()) for path in files]
        if command == "create":
            draft_flag = "--draft" in args
            self.releases.append(
                {"tag_name": tag, "draft": draft_flag, "assets": assets}
            )
        else:
            self.release["assets"] += assets
        return ""

    @property
    def release(self) -> dict[str, Any]:
        assert len(self.releases) == 1
        return self.releases[0]

    @property
    def names(self) -> list[str]:
        return [item["name"] for item in self.release["assets"]]

    def run(self, tag: str = TAG) -> int:
        folders = ["--dist", str(self.dist), "--licences", str(self.licences)]
        return draft.main(["--tag", tag, *folders])


@pytest.fixture
def github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> GitHub:
    stub = GitHub(tmp_path)
    monkeypatch.setattr(draft, "gh", stub.gh)
    return stub


def refuses(github: GitHub, capsys: pytest.CaptureFixture[str], message: str) -> None:
    """The run stops with this message and writes nothing."""
    before = json.dumps(github.releases)
    github.writes.clear()
    assert github.run() == 1
    assert message in capsys.readouterr().err
    assert github.writes == []
    assert json.dumps(github.releases) == before


def test_first_run_creates_one_draft_with_every_file(github: GitHub) -> None:
    assert github.run() == 0
    assert github.release["draft"] is True
    assert github.release["tag_name"] == TAG
    assert sorted(github.names) == sorted(ALL)


def test_checksums_cover_every_other_file(github: GitHub) -> None:
    github.run()
    lines = (github.dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert lines == [
        f"{hashlib.sha256(name.encode()).hexdigest()}  {name}" for name in SUMMED
    ]


def test_second_run_changes_nothing(github: GitHub) -> None:
    github.run()
    github.writes.clear()
    assert github.run() == 0
    assert github.writes == []


def test_second_run_after_signing_changes_nothing(github: GitHub) -> None:
    github.run()
    github.release["assets"].append(asset("SHA256SUMS.asc", b"signature"))
    github.writes.clear()
    assert github.run() == 0
    assert github.writes == []


def test_cut_off_upload_is_completed(github: GitHub) -> None:
    github.run()
    del github.release["assets"][2:]
    github.writes.clear()
    assert github.run() == 0
    assert github.writes == ["upload"]
    assert sorted(github.names) == sorted(ALL)


@pytest.mark.parametrize("signed", [False, True])
def test_rebuilt_file_is_refused(
    github: GitHub, capsys: pytest.CaptureFixture[str], signed: bool
) -> None:
    github.run()
    if signed:
        github.release["assets"].append(asset("SHA256SUMS.asc", b"signature"))
    (github.dist / WHEEL).write_bytes(b"rebuilt")
    refuses(github, capsys, f"different files: {WHEEL}, SHA256SUMS")


def test_half_uploaded_file_is_refused(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    github.run()
    github.release["assets"][0]["state"] = "starter"
    refuses(github, capsys, f"different files: {WHEEL}")


def test_file_without_a_digest_is_refused(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    github.run()
    github.release["assets"][0]["digest"] = None
    refuses(github, capsys, f"different files: {WHEEL}")


def test_nothing_is_added_to_a_signed_draft(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    github.run()
    github.release["assets"][0] = asset("SHA256SUMS.asc", b"signature")
    refuses(github, capsys, f"already signed but lacks: {WHEEL}")


def test_nothing_is_added_to_a_published_release(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    github.run()
    github.release["draft"] = False
    del github.release["assets"][0]
    refuses(github, capsys, f"already published but lacks: {WHEEL}")


def test_two_releases_for_the_tag_are_refused(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    github.run()
    github.releases.append(dict(github.release))
    refuses(github, capsys, "2 releases exist for v1.2.3")


def test_release_of_another_tag_is_ignored(github: GitHub) -> None:
    github.releases.append({"tag_name": "v1.2.2", "draft": True, "assets": []})
    assert github.run() == 0
    assert [release["tag_name"] for release in github.releases] == ["v1.2.2", TAG]
    assert github.releases[0]["assets"] == []


def test_files_of_another_version_are_refused(
    github: GitHub, capsys: pytest.CaptureFixture[str]
) -> None:
    (github.dist / SDIST).rename(github.dist / "net_benchmark-1.2.2.tar.gz")
    refuses(github, capsys, "expected one net_benchmark-1.2.3.tar.gz")


def test_rehearsal_tag_takes_the_version_after_the_v(github: GitHub) -> None:
    assert github.run("rehearsal-v1.2.3") == 0
    assert github.release["tag_name"] == "rehearsal-v1.2.3"


def test_gh_failure_is_reported(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    stub = GitHub(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    assert stub.run() == 1
    assert "gh api failed" in capsys.readouterr().err
