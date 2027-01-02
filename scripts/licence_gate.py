#!/usr/bin/env python3
"""CycloneDX SBOM and licence gate for net-benchmark's dependencies.

Resolves the base install and every extra except ``dev`` in a throwaway virtual
environment, reads the licence of each installed package, and writes:

- ``net-benchmark-<version>.cdx.json``: a CycloneDX SBOM
- ``LICENCES.md``: every package, its licence and what pulled it in

What is checked is the licence each package DECLARES in its metadata. The binary
libraries bundled inside wheels are not inspected: a wheel can carry a compiled
library whose licence differs from the one the package declares.

The result covers the Python version and platform the script runs on. CI runs it
on every supported Python version, because pip picks different releases on each.

How a licence is read, in order:

1. ``License-Expression`` (PEP 639). It is authoritative: nothing else is read.
2. Otherwise the ``License`` field and the licence classifiers together. Neither
   says how several licences relate, so every one of them must be permitted.
   "BSD" and "Apache" name a family, not a licence: the exact one is taken from
   the package's own licence text, and an unidentified one is a violation.

Anything that cannot be read is a violation, never an "unknown". Exceptions live
in ``licence_exceptions.toml`` next to this file.

Usage: ``make licences`` or ``python scripts/licence_gate.py --output-dir DIR``.
Needs ``packaging`` and ``pip`` in the interpreter that runs it; neither ends up
in the SBOM. Both files are also written when the gate fails.

Exit codes: 0 every licence is permitted, 1 at least one is not, 2 the check
itself did not complete.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import tomllib
import uuid
import venv
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence
from urllib.parse import quote

try:
    from packaging.licenses import (
        InvalidLicenseExpression,
        canonicalize_license_expression,
    )
    from packaging.requirements import InvalidRequirement, Requirement
    from packaging.utils import NormalizedName, canonicalize_name
except ImportError:
    print("Error: this script needs 'packaging>=24.2'", file=sys.stderr)
    raise SystemExit(2) from None

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXCEPTIONS_FILE = Path(__file__).resolve().parent / "licence_exceptions.toml"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "build" / "licences"

# Developer tools, never installed by a user.
EXCLUDED_EXTRAS = frozenset({"dev"})
BASE = "base"

# SPDX has no identifier for a public domain dedication.
PUBLIC_DOMAIN = "LicenseRef-Public-Domain"

# ROADMAP.md, "Dependency policy" item 1. Changing this set is a policy change.
PERMITTED = (
    "MIT",
    "MIT-0",
    "MIT-CMU",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Apache-2.0",
    "MPL-2.0",
    "MPL-1.1",
    "PSF-2.0",
    "Zlib",
    "CC0-1.0",
    PUBLIC_DOMAIN,
)
_PERMITTED_KEYS = frozenset(licence.casefold() for licence in PERMITTED)

# Names of a licence family. The member is identified from the licence text.
BSD_FAMILY = "BSD"
APACHE_FAMILY = "Apache"
FAMILIES = {
    BSD_FAMILY: ("BSD-2-Clause", "BSD-3-Clause", "BSD-4-Clause", "0BSD"),
    APACHE_FAMILY: ("Apache-1.0", "Apache-1.1", "Apache-2.0"),
}

# Values of the free-form License field that are not SPDX expressions. Compared
# case-insensitively, whole value only: "BSD-like" must not match "BSD".
FIELD_ALIASES = {
    "mit license": "MIT",
    "the mit license": "MIT",
    "apache 2.0": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache": APACHE_FAMILY,
    "apache license": APACHE_FAMILY,
    "apache software license": APACHE_FAMILY,
    "bsd": BSD_FAMILY,
    "bsd license": BSD_FAMILY,
    "bsd 2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "isc license": "ISC",
    "mpl 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "psf": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "public domain": PUBLIC_DOMAIN,
}

# Trove classifiers without the leading "License :: ". One that is not listed
# is a violation, so a copyleft classifier needs no entry here.
CLASSIFIERS = {
    "OSI Approved :: MIT License": "MIT",
    "OSI Approved :: MIT No Attribution License (MIT-0)": "MIT-0",
    "OSI Approved :: BSD License": BSD_FAMILY,
    "OSI Approved :: Apache Software License": APACHE_FAMILY,
    "OSI Approved :: ISC License (ISCL)": "ISC",
    "OSI Approved :: Mozilla Public License 1.1 (MPL 1.1)": "MPL-1.1",
    "OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "OSI Approved :: zlib/libpng License": "Zlib",
    "CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
    "Public Domain": PUBLIC_DOMAIN,
}

NOT_DECLARED = "none declared"

_LICENCE_FILE = re.compile(r"licen[cs]e|copying", re.IGNORECASE)


class GateError(Exception):
    """The check could not be completed. Not a licence violation."""


# --- Licence expressions ----------------------------------------------------


@dataclass(frozen=True)
class Verdict:
    """Outcome of evaluating an SPDX expression against the permitted set."""

    permitted: bool
    used: str = ""
    refused: tuple[str, ...] = ()


def is_permitted(licence: str) -> bool:
    return licence.casefold() in _PERMITTED_KEYS


def evaluate(expression: str) -> Verdict:
    """Evaluate a canonical SPDX expression.

    OR passes if one side is permitted, and the first permitted side is the one
    used. AND needs every part. "X WITH exception" is a licence of its own, so
    it passes only if that whole text is permitted.
    """
    tokens = re.findall(r"[()]|[^\s()]+", expression)
    position = 0

    def peek() -> str:
        return tokens[position] if position < len(tokens) else ""

    def take() -> str:
        nonlocal position
        token = peek()
        position += 1
        return token

    def parse_or() -> Verdict:
        options = [parse_and()]
        while peek() == "OR":
            take()
            options.append(parse_and())
        for option in options:
            if option.permitted:
                return option
        return Verdict(False, refused=tuple(r for o in options for r in o.refused))

    def parse_and() -> Verdict:
        parts = [parse_licence()]
        while peek() == "AND":
            take()
            parts.append(parse_licence())
        refused = tuple(r for part in parts for r in part.refused)
        if refused:
            return Verdict(False, refused=refused)
        return Verdict(True, used=" AND ".join(part.used for part in parts))

    def parse_licence() -> Verdict:
        token = take()
        if token == "(":
            inner = parse_or()
            if take() != ")":
                raise GateError(f"unbalanced licence expression: {expression!r}")
            return inner
        if token in ("", ")", "AND", "OR", "WITH"):
            raise GateError(f"malformed licence expression: {expression!r}")
        if peek() == "WITH":
            take()
            token = f"{token} WITH {take()}"
        if is_permitted(token):
            return Verdict(True, used=token)
        return Verdict(False, refused=(token,))

    verdict = parse_or()
    if position != len(tokens):
        raise GateError(f"malformed licence expression: {expression!r}")
    return verdict


def to_spdx(text: str) -> Optional[str]:
    """Return the canonical SPDX expression, or None if the text is not one."""
    try:
        return str(canonicalize_license_expression(text))
    except InvalidLicenseExpression:
        return None


# --- Reading what a package declares ----------------------------------------


@dataclass(frozen=True)
class Declaration:
    """What a package declares, and how it was read.

    ``raw`` is the declaration as found; an exception is matched against it.
    ``expression`` is its SPDX form, or None when it could not be read, in which
    case ``problem`` says why.
    """

    raw: str
    source: str
    expression: Optional[str] = None
    problem: str = ""


def identify_text(text: str) -> dict[str, str]:
    """Identify BSD and Apache licence text: family name -> SPDX identifier.

    A text that also mentions the GNU licences is left unidentified: it may only
    quote a BSD licence for a part of the package.
    """
    flat = " ".join(text.casefold().split())
    found: dict[str, str] = {}
    if "general public license" in flat:
        return found
    if "redistribution and use in source and binary forms" in flat:
        if "all advertising materials mentioning" in flat:
            found[BSD_FAMILY] = "BSD-4-Clause"
        elif "endorse or promote products" in flat:
            found[BSD_FAMILY] = "BSD-3-Clause"
        else:
            found[BSD_FAMILY] = "BSD-2-Clause"
    if "apache license version 2.0, january 2004" in flat:
        found[APACHE_FAMILY] = "Apache-2.0"
    return found


def licence_texts(dist: importlib.metadata.Distribution) -> list[str]:
    """Texts of the licence files a package ships in its metadata folder."""
    texts = []
    for entry in dist.files or []:
        if entry.parts[0].endswith(".dist-info") and _LICENCE_FILE.search(entry.name):
            path = Path(str(entry.locate()))
            try:
                texts.append(path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                raise GateError(f"cannot read {path}: {exc}") from exc
    return texts


def _header(dist: importlib.metadata.Distribution, name: str) -> str:
    """One metadata header, "" when absent."""
    # get_all, not get: the 3.11 type of PackageMetadata has no get.
    values = dist.metadata.get_all(name) or [""]
    return str(values[0]).strip()


def _read_field(value: str) -> Optional[list[str]]:
    """Map a one-line License field to expressions and families."""
    spdx = to_spdx(value)
    if spdx is not None:
        return [spdx]
    # "Apache License, Version 2.0" has a comma of its own: whole value first.
    whole = FIELD_ALIASES.get(value.casefold())
    if whole is not None:
        return [whole]
    names = []
    for part in (p.strip() for p in value.split(",")):
        name = to_spdx(part) or FIELD_ALIASES.get(part.casefold())
        if name is None:
            return None
        names.append(name)
    return names


def read_declaration(dist: importlib.metadata.Distribution) -> Declaration:
    """Read the licence a package declares. See the module docstring."""
    declared = _header(dist, "License-Expression")
    if declared:
        expression = to_spdx(declared)
        problem = "" if expression else "License-Expression is not valid SPDX"
        return Declaration(declared, "License-Expression", expression, problem)

    value = _header(dist, "License")
    if value.casefold() == "unknown":
        # Written by old setuptools versions when no licence was given.
        value = ""
    prefix = "License :: "
    classifiers = [
        classifier.removeprefix(prefix)
        for classifier in dist.metadata.get_all("Classifier") or []
        if classifier.startswith(prefix)
    ]
    if not value and not classifiers:
        return Declaration(NOT_DECLARED, "-", problem="no licence declared")

    raw: list[str] = []
    sources: list[str] = []
    names: list[str] = []
    unread: list[str] = []
    texts: list[str] = []

    if "\n" in value:
        # The whole licence text in a metadata field. It can identify a family,
        # but it is not a licence name; the digest ties an exception to it.
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
        raw.append(f"licence text (sha256 {digest})")
        sources.append("License field (full text)")
        texts.append(value)
        names.extend(identify_text(value) if not classifiers else [])
        if not names and not classifiers:
            unread.append("the text in the License field was not identified")
    elif value:
        raw.append(value)
        sources.append("License field")
        mapped = _read_field(value)
        if mapped is None:
            unread.append(f"License field {value!r} is not a known licence")
        else:
            names.extend(mapped)

    if classifiers:
        raw.extend(f"classifier {classifier}" for classifier in classifiers)
        sources.append("classifier")
        for classifier in classifiers:
            name = CLASSIFIERS.get(classifier)
            if name is None:
                unread.append(f"classifier {classifier!r} is not a permitted licence")
            else:
                names.append(name)

    exact = {n for name in names for n in re.findall(r"[^\s()]+", name)}
    resolved: list[str] = []
    for name in names:
        if name not in FAMILIES:
            resolved.append(name)
        elif not exact.intersection(FAMILIES[name]):
            texts = texts or licence_texts(dist)
            members = {identify_text(text).get(name) for text in texts} - {None}
            if members:
                resolved.extend(sorted(str(member) for member in members))
                sources.append("licence text")
            else:
                unread.append(f"{name!r} does not say which {name} licence it is")

    # Drop repeats: a classifier often restates part of the License field.
    parts: list[str] = []
    for name in resolved:
        if not any(name in re.findall(r"[^\s()]+", part) for part in parts):
            parts.append(name)
    joined = " AND ".join(
        f"({part})" if len(parts) > 1 and " OR " in part else part for part in parts
    )
    return Declaration(
        raw="; ".join(raw),
        source=", ".join(dict.fromkeys(sources)),
        expression=None if unread else joined,
        problem="; ".join(unread),
    )


# --- Project, exceptions and the resolved environment -----------------------


@dataclass(frozen=True)
class Project:
    """The parts of pyproject.toml the gate needs."""

    name: str
    version: str
    licence: str
    groups: dict[str, list[str]]  # "base" or extra name -> requirements


def load_project(pyproject: Path) -> Project:
    """Read the base requirements and every extra that is not excluded."""
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
        licence = data["license"]
        groups = {BASE: list(data["dependencies"])}
        for extra, requirements in data.get("optional-dependencies", {}).items():
            if extra not in EXCLUDED_EXTRAS:
                groups[extra] = list(requirements)
        return Project(
            name=data["name"],
            version=data["version"],
            licence=licence if isinstance(licence, str) else licence["text"],
            groups=groups,
        )
    except (OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        raise GateError(f"cannot read {pyproject}: {exc!r}") from exc


@dataclass(frozen=True)
class LicenceException:
    """One reviewed exception, valid only for the exact declaration it names."""

    package: str
    licence: str
    reason: str
    evidence: str


def load_exceptions(path: Path) -> list[LicenceException]:
    """Read the exceptions file. Every entry needs all four fields."""
    try:
        entries = tomllib.loads(path.read_text(encoding="utf-8")).get("exception", [])
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise GateError(f"cannot read {path}: {exc}") from exc
    keys = ("package", "licence", "reason", "evidence")
    exceptions = []
    for number, entry in enumerate(entries, start=1):
        if set(entry) != set(keys) or not all(
            isinstance(entry[key], str) and entry[key].strip() for key in keys
        ):
            raise GateError(
                f"{path.name}: exception {number} needs exactly {', '.join(keys)}, "
                "all filled in"
            )
        exceptions.append(LicenceException(**{key: entry[key] for key in keys}))
    return exceptions


def resolve(project: Project, environment: Path) -> list[Path]:
    """Install every group into a new environment; return its package folders.

    The environment is created without pip, and this interpreter's pip installs
    into it from outside, so only the resolved dependencies are ever in it. The
    project itself is not installed: its requirements are.
    """
    # Symlinks as "python -m venv" uses: a copied interpreter cannot find its
    # libraries on some macOS and standalone builds.
    venv.create(environment, with_pip=False, symlinks=os.name != "nt")
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    python = str(scripts / "python")
    requirements = environment / "requirements.txt"
    requirements.write_text(
        "\n".join(r for group in project.groups.values() for r in group) + "\n",
        encoding="utf-8",
    )
    pip = [sys.executable, "-m", "pip", "--python", python, "--no-input"]
    install = ["install", "--quiet", "--disable-pip-version-check", "--no-compile"]
    query = (
        "import json, sysconfig; "
        "print(json.dumps([sysconfig.get_path(p) for p in ('purelib', 'platlib')]))"
    )
    try:
        subprocess.run([*pip, *install, "-r", str(requirements)], check=True)
        output = subprocess.run(
            [python, "-I", "-c", query], check=True, capture_output=True, text=True
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise GateError(f"could not resolve the dependencies: {exc}") from exc
    return [Path(path) for path in dict.fromkeys(json.loads(output))]


# --- Packages and what pulled them in ---------------------------------------


@dataclass
class Package:
    """One installed package with its licence verdict."""

    name: str
    version: str
    declaration: Declaration
    verdict: Verdict
    exception: Optional[LicenceException] = None
    paths: dict[str, str] = field(default_factory=dict)  # group -> path
    requires: set[NormalizedName] = field(default_factory=set)

    @property
    def passes(self) -> bool:
        return self.verdict.permitted or self.exception is not None

    @property
    def pulled_in_by(self) -> list[str]:
        """The base install alone if it is enough, else the extras."""
        return [BASE] if BASE in self.paths else list(self.paths)

    @property
    def purl(self) -> str:
        return make_purl(self.name, self.version)


def make_purl(name: str, version: str) -> str:
    return f"pkg:pypi/{canonicalize_name(name)}@{quote(version, safe='')}"


def _active(requires: Iterable[str], extras: Iterable[str]) -> list[Requirement]:
    """Requirements that apply here with the given extras."""
    active = []
    for text in requires:
        try:
            requirement = Requirement(text)
        except InvalidRequirement as exc:
            raise GateError(f"cannot read requirement {text!r}: {exc}") from exc
        marker = requirement.marker
        if marker is None or any(
            marker.evaluate({"extra": extra}) for extra in ("", *extras)
        ):
            active.append(requirement)
    return active


def inspect_packages(
    project: Project,
    folders: Sequence[Path],
    exceptions: Sequence[LicenceException],
) -> list[Package]:
    """Read every installed package, its licence and the paths that lead to it."""
    dists: dict[NormalizedName, importlib.metadata.Distribution] = {}
    packages: dict[NormalizedName, Package] = {}
    for dist in importlib.metadata.distributions(path=[str(f) for f in folders]):
        name = dist.metadata["Name"]
        key = canonicalize_name(name)
        declaration = read_declaration(dist)
        if declaration.expression is None:
            verdict = Verdict(False)
        else:
            verdict = evaluate(declaration.expression)
        package = Package(name, dist.version, declaration, verdict)
        if not verdict.permitted:
            for item in exceptions:
                same = canonicalize_name(item.package) == key
                if same and item.licence == declaration.raw:
                    package.exception = item
        dists[key] = dist
        packages[key] = package

    for group, requirements in project.groups.items():
        origin = project.name if group == BASE else f"{project.name}[{group}]"
        queue: deque[tuple[Requirement, str, Optional[NormalizedName]]] = deque(
            (requirement, origin, None) for requirement in _active(requirements, ())
        )
        # A package is visited again when it is reached with other extras, which
        # can add requirements. Breadth first, so the first path is the shortest.
        seen: set[tuple[str, frozenset[str]]] = set()
        while queue:
            requirement, path, parent = queue.popleft()
            key = canonicalize_name(requirement.name)
            if key not in packages:
                raise GateError(f"{path} needs {requirement}, which is not installed")
            package = packages[key]
            if parent is not None:
                packages[parent].requires.add(key)
            state = (key, frozenset(requirement.extras))
            if state in seen:
                continue
            seen.add(state)
            path = f"{path} -> {package.name}"
            package.paths.setdefault(group, path)
            for child in _active(dists[key].requires or [], requirement.extras):
                queue.append((child, path, key))

    orphans = sorted(p.name for p in packages.values() if not p.paths)
    if orphans:
        raise GateError(f"installed, but nothing requires: {', '.join(orphans)}")
    return [packages[key] for key in sorted(packages)]


def describe_violation(package: Package) -> str:
    """The package, its licence and every path that pulled it in."""
    reason = package.declaration.problem or "not permitted: " + ", ".join(
        dict.fromkeys(package.verdict.refused)
    )
    lines = [
        f"{package.name} {package.version}",
        f"  licence: {package.declaration.raw}",
        f"  reason:  {reason}",
    ]
    lines += [f"  path:    {package.paths[group]}" for group in package.pulled_in_by]
    return "\n".join(lines)


# --- Output -----------------------------------------------------------------


def _cdx_licences(declaration: Declaration) -> list[dict[str, Any]]:
    """CycloneDX ``licenses`` for a component, marked as declared."""
    declared = {"acknowledgement": "declared"}
    expression = declaration.expression
    if expression is None:
        if declaration.raw == NOT_DECLARED:
            return []
        return [{"license": {"name": declaration.raw, **declared}}]
    if expression.casefold() == PUBLIC_DOMAIN.casefold():
        return [{"license": {"name": "Public Domain", **declared}}]
    if " " in expression or expression.startswith("LicenseRef-"):
        return [{"expression": expression, **declared}]
    return [{"license": {"id": expression, **declared}}]


def build_sbom(
    project: Project, packages: Sequence[Package], now: datetime
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 document."""
    root = make_purl(project.name, project.version)
    refs = {canonicalize_name(p.name): p.purl for p in packages}
    direct = {
        refs[canonicalize_name(requirement.name)]
        for requirements in project.groups.values()
        for requirement in _active(requirements, ())
    }
    components = []
    for package in packages:
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": package.purl,
            "name": package.name,
            "version": package.version,
            "scope": "required" if BASE in package.paths else "optional",
            "purl": package.purl,
            "properties": [
                {"name": "net-benchmark:pulled-in-by", "value": group}
                for group in package.pulled_in_by
            ],
        }
        licences = _cdx_licences(package.declaration)
        if licences:
            component["licenses"] = licences
        components.append(component)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now.isoformat(timespec="seconds"),
            "component": {
                "type": "application",
                "bom-ref": root,
                "name": project.name,
                "version": project.version,
                "purl": root,
                "licenses": [{"license": {"id": project.licence}}],
            },
            "properties": [
                {
                    "name": "net-benchmark:python",
                    "value": platform.python_version(),
                },
                {"name": "net-benchmark:platform", "value": platform.platform()},
            ],
        },
        "components": components,
        "dependencies": [{"ref": root, "dependsOn": sorted(direct)}]
        + [
            {"ref": p.purl, "dependsOn": sorted(refs[key] for key in p.requires)}
            for p in packages
        ],
    }


def _readable(licence: str) -> str:
    return licence.replace(PUBLIC_DOMAIN, "public domain")


def render_licences(
    project: Project, packages: Sequence[Package], now: datetime
) -> str:
    """Render LICENCES.md."""

    def cell(text: str) -> str:
        return text.replace("|", "\\|")

    extras = ", ".join(f"`{group}`" for group in project.groups if group != BASE)
    lines = [
        f"# Third-party licences: {project.name} {project.version}",
        "",
        "Generated by `scripts/licence_gate.py` (`make licences`). Do not edit.",
        "",
        f"- Covers: the base install and the extras {extras}",
        f"- Resolved: {now:%Y-%m-%d}, Python {platform.python_version()}, "
        f"{platform.system()} {platform.machine()}",
        f"- Packages: {len(packages)}",
        "",
        "**What is checked:** the licence each package declares in its metadata. "
        "The binary libraries bundled inside wheels are not checked, and their "
        "licences can differ. Another Python version, platform or date can "
        "resolve to other packages.",
        "",
        "**Permitted:** " + ", ".join(_readable(licence) for licence in PERMITTED),
        "",
    ]
    violations = [package for package in packages if not package.passes]
    if violations:
        lines += ["## Not permitted", "", "This set of packages fails the gate.", ""]
        lines += ["```text", *map(describe_violation, violations), "```", ""]

    lines += [
        "## Packages",
        "",
        'Where a package offers a choice (`OR`), "Licence used" is the one '
        "net-benchmark relies on.",
        "",
        "| Package | Version | Licence declared | Licence used | Read from "
        "| Pulled in by |",
        "|---|---|---|---|---|---|",
    ]
    for package in packages:
        declaration = package.declaration
        if package.verdict.permitted:
            used = _readable(package.verdict.used)
        else:
            used = "exception, see below" if package.exception else "NOT PERMITTED"
        row = (
            package.name,
            package.version,
            _readable(declaration.expression or declaration.raw),
            used,
            declaration.source,
            ", ".join(package.pulled_in_by),
        )
        lines.append("| " + " | ".join(cell(text) for text in row) + " |")

    lines += ["", "## Exceptions", ""]
    excepted = [(p.name, p.exception) for p in packages if p.exception]
    for name, item in excepted:
        lines.append(
            f"- **{name}**, declared as `{item.licence}`. {item.reason} "
            f"Evidence: {item.evidence}"
        )
    if not excepted:
        lines.append("None.")
    return "\n".join(lines) + "\n"


# --- Entry point ------------------------------------------------------------


def run(
    project: Project,
    folders: Sequence[Path],
    exceptions: Sequence[LicenceException],
    output_dir: Path,
) -> int:
    """Check an installed environment, write both files, return the exit code."""
    packages = inspect_packages(project, folders, exceptions)
    now = datetime.now(timezone.utc)
    sbom_path = output_dir / f"{project.name}-{project.version}.cdx.json"
    licences_path = output_dir / "LICENCES.md"
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        sbom = json.dumps(build_sbom(project, packages, now), indent=2)
        sbom_path.write_text(sbom + "\n", encoding="utf-8")
        licences_path.write_text(
            render_licences(project, packages, now), encoding="utf-8"
        )
    except OSError as exc:
        raise GateError(f"cannot write to {output_dir}: {exc}") from exc
    print(f"SBOM:     {sbom_path}\nLicences: {licences_path}")

    applied = {package.exception for package in packages}
    for item in exceptions:
        if item not in applied:
            print(f"Note: the exception for {item.package} was not needed")

    violations = [package for package in packages if not package.passes]
    if violations:
        print(
            f"\n{len(violations)} of {len(packages)} packages break the licence "
            "policy:\n",
            file=sys.stderr,
        )
        print("\n\n".join(map(describe_violation, violations)), file=sys.stderr)
        return 1
    print(f"{len(packages)} packages, all permitted")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Write a CycloneDX SBOM and LICENCES.md, and fail on any "
        "dependency whose declared licence is not permitted."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="folder for both files (default: build/licences)",
    )
    args = parser.parse_args(argv)
    try:
        project = load_project(PROJECT_ROOT / "pyproject.toml")
        exceptions = load_exceptions(EXCEPTIONS_FILE)
        print(f"Resolving {', '.join(project.groups)} in a clean environment...")
        with tempfile.TemporaryDirectory(prefix="licence-gate-") as folder:
            folders = resolve(project, Path(folder) / "env")
            return run(project, folders, exceptions, args.output_dir)
    except GateError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
