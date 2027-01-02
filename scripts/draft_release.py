#!/usr/bin/env python3
"""Create the draft GitHub Release for a tag, once.

Run by .github/workflows/pypi.yml after PyPI accepted the files. Writes
SHA256SUMS over the wheel, the sdist, the SBOM and LICENCES.md, then creates a
DRAFT release holding all five. The signature is not made here: the signing key
never enters CI, so the maintainer adds SHA256SUMS.asc to the draft and publishes
it.

A second run for the same tag never creates a second release and never replaces
or deletes a file:

- same files already there: nothing to do
- unsigned draft with files missing (an upload was cut off): adds only those
- anything else (a file differs, several releases for the tag, or files missing
  from a signed or published release): stops and changes nothing

Needs the ``gh`` CLI with GH_TOKEN and GH_REPO set. Drafts are visible only to a
token that can write the repository contents.

Exit codes: 0 the release holds exactly these files, 1 stopped.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

CHECKSUMS = "SHA256SUMS"
SIGNATURE = "SHA256SUMS.asc"


class ReleaseError(Exception):
    """The release cannot be created or completed safely."""


def gh(*args: str) -> str:
    """Run the gh CLI and return its output."""
    try:
        return subprocess.run(
            ["gh", *args], check=True, stdout=subprocess.PIPE, text=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ReleaseError(f"gh {args[0]} failed: {exc}") from exc


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def only(folder: Path, pattern: str) -> Path:
    """The one file that matches; none or several is an error."""
    found = sorted(folder.glob(pattern))
    if len(found) != 1:
        names = ", ".join(path.name for path in found) or "none"
        raise ReleaseError(f"expected one {pattern} in {folder}, found: {names}")
    return found[0]


def collect(tag: str, dist: Path, licences: Path) -> list[Path]:
    """Write SHA256SUMS and return every file the release must hold."""
    # The rehearsal uses a tag such as "rehearsal-v0.6.2", which starts no workflow.
    version = tag.rpartition("v")[2]
    files = [
        only(dist, f"net_benchmark-{version}-*.whl"),
        only(dist, f"net_benchmark-{version}.tar.gz"),
        only(licences, f"net-benchmark-{version}.cdx.json"),
        only(licences, "LICENCES.md"),
    ]
    checksums = dist / CHECKSUMS
    checksums.write_text(
        "".join(f"{sha256(path)}  {path.name}\n" for path in files), encoding="utf-8"
    )
    return [*files, checksums]


def find_release(tag: str) -> Optional[dict[str, Any]]:
    """The release for the tag, draft or published. The tag endpoint skips drafts."""
    lines = gh(
        "api",
        "--paginate",
        "repos/{owner}/{repo}/releases?per_page=100",
        "--jq",
        ".[] | {tag_name, draft, assets: [.assets[] | {name, state, digest}]} "
        "| tojson",
    ).splitlines()
    found = [r for r in map(json.loads, lines) if r["tag_name"] == tag]
    if len(found) > 1:
        raise ReleaseError(f"{len(found)} releases exist for {tag}: keep one")
    return found[0] if found else None


def missing_files(release: dict[str, Any], files: Sequence[Path]) -> list[Path]:
    """Files the release lacks. Raises if one differs or none may be added."""
    assets = {asset["name"]: asset for asset in release["assets"]}
    differ = [
        path.name
        for path in files
        if path.name in assets
        and (
            assets[path.name]["state"] != "uploaded"
            or assets[path.name]["digest"] != f"sha256:{sha256(path)}"
        )
    ]
    if differ:
        raise ReleaseError(
            f"the release already holds different files: {', '.join(differ)}"
        )
    missing = [path for path in files if path.name not in assets]
    if missing and (SIGNATURE in assets or not release["draft"]):
        state = "signed" if release["draft"] else "published"
        names = ", ".join(path.name for path in missing)
        raise ReleaseError(f"the release is already {state} but lacks: {names}")
    return missing


def run(tag: str, dist: Path, licences: Path) -> None:
    files = collect(tag, dist, licences)
    release = find_release(tag)
    if release is None:
        notes = "Changes: see CHANGELOG.md."
        create = ["release", "create", tag, "--draft", "--title", tag, "--notes", notes]
        gh(*create, *map(str, files))
        print(f"Draft release {tag} created with {len(files)} files")
        return
    missing = missing_files(release, files)
    if missing:
        # Without --clobber, gh refuses to replace a file.
        gh("release", "upload", tag, *map(str, missing))
        print(f"Added to the draft: {', '.join(path.name for path in missing)}")
    else:
        print(f"Release {tag} already holds these files: nothing to do")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Create the draft release for a tag.")
    parser.add_argument("--tag", required=True)
    parser.add_argument("--dist", type=Path, required=True)
    parser.add_argument("--licences", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        run(args.tag, args.dist, args.licences)
    except ReleaseError as exc:
        print(f"Error: {exc}. Nothing was replaced.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
