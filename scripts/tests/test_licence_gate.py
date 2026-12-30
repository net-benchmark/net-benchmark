"""Licence gate: what passes, what fails, and what the report says.

Packages are stubs: real ``.dist-info`` folders with hand-written metadata, read
through ``importlib.metadata`` as in a real run. Nothing is downloaded, so these
tests say nothing about what the packages on PyPI declare today; the CI workflow
runs the script on the real tree.
"""

import json
from pathlib import Path
from typing import Any, Optional

import licence_gate as gate
import pytest

BSD_3_TEXT = """Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
Neither the name of the copyright holder nor the names of its contributors may
be used to endorse or promote products derived from this software."""
BSD_2_TEXT = BSD_3_TEXT.split("Neither", maxsplit=1)[0]
BSD_4_TEXT = BSD_3_TEXT + "\nAll advertising materials mentioning features of this"


class Site:
    """A folder of stub packages, checked as if it were the environment."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder / "site"
        self.output = folder / "out"
        self.folder.mkdir()

    def add(
        self,
        name: str,
        *headers: str,
        requires: tuple[str, ...] = (),
        text: Optional[str] = None,
    ) -> None:
        info = self.folder / f"{name.replace('-', '_')}-1.0.dist-info"
        info.mkdir()
        lines = ["Metadata-Version: 2.4", f"Name: {name}", "Version: 1.0", *headers]
        lines += [f"Requires-Dist: {requirement}" for requirement in requires]
        (info / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")
        record = [f"{info.name}/METADATA,,"]
        if text is not None:
            (info / "licenses").mkdir()
            (info / "licenses" / "LICENSE").write_text(text, encoding="utf-8")
            record.append(f"{info.name}/licenses/LICENSE,,")
        (info / "RECORD").write_text("\n".join(record) + "\n", encoding="utf-8")

    def run(
        self,
        *base: str,
        exceptions: tuple[gate.LicenceException, ...] = (),
        **extras: list[str],
    ) -> int:
        project = gate.Project("tool", "9.9", "MIT", {"base": list(base), **extras})
        return gate.run(project, [self.folder], exceptions, self.output)

    def row(self, name: str) -> list[str]:
        """The LICENCES.md row of a package, as cells."""
        report = (self.output / "LICENCES.md").read_text(encoding="utf-8")
        (row,) = [ln for ln in report.splitlines() if ln.startswith(f"| {name} |")]
        return [cell.strip() for cell in row.strip("|").split("|")]

    def sbom(self) -> dict[str, Any]:
        path = self.output / "tool-9.9.cdx.json"
        document: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        return document


@pytest.fixture
def site(tmp_path: Path) -> Site:
    return Site(tmp_path)


# --- The five cases the policy names ----------------------------------------


def test_permitted_licence_passes(site: Site) -> None:
    site.add("good", "License-Expression: MIT")
    assert site.run("good") == 0
    assert site.row("good") == [
        "good",
        "1.0",
        "MIT",
        "MIT",
        "License-Expression",
        "base",
    ]


def test_copyleft_fails_and_names_package_licence_and_path(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.add("middle", "License-Expression: MIT", requires=("bad>=1",))
    site.add("bad", "License-Expression: AGPL-3.0-only")
    assert site.run(pdf=["middle"]) == 1
    err = capsys.readouterr().err
    assert "1 of 2 packages" in err
    assert "bad 1.0" in err
    assert "licence: AGPL-3.0-only" in err
    assert "path:    tool[pdf] -> middle -> bad" in err
    # Both files are still written, and the report does not hide the failure.
    assert site.row("bad")[3] == "NOT PERMITTED"
    assert len(site.sbom()["components"]) == 2


def test_or_passes_through_the_permitted_side_and_records_it(site: Site) -> None:
    declared = "GPL-2.0-or-later OR LGPL-2.1-or-later OR MPL-1.1"
    site.add("pyphen", f"License-Expression: {declared}")
    assert site.run("pyphen") == 0
    assert site.row("pyphen")[2:4] == [declared, "MPL-1.1"]


def test_and_needs_every_part(site: Site, capsys: pytest.CaptureFixture[str]) -> None:
    site.add("both", "License-Expression: MPL-2.0 AND MIT")
    site.add("half", "License-Expression: MIT AND LGPL-3.0-only")
    assert site.run("both", "half") == 1
    assert site.row("both")[3] == "MPL-2.0 AND MIT"
    err = capsys.readouterr().err
    assert "reason:  not permitted: LGPL-3.0-only\n" in err
    assert "both" not in err


@pytest.mark.parametrize("headers", [(), ("License: UNKNOWN",)])
def test_missing_licence_fails(
    site: Site, capsys: pytest.CaptureFixture[str], headers: tuple[str, ...]
) -> None:
    site.add("silent", *headers)
    assert site.run("silent") == 1
    err = capsys.readouterr().err
    assert "licence: none declared" in err
    assert "reason:  no licence declared" in err


# --- Expressions ------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "used"),
    [
        # AND binds tighter than OR.
        ("GPL-3.0-only AND MIT OR ISC", "ISC"),
        ("MIT OR GPL-3.0-only AND ISC", "MIT"),
        ("(GPL-3.0-only OR MIT) AND ISC", "MIT AND ISC"),
        ("GPL-3.0-only AND (MIT OR ISC)", None),
        ("GPL-3.0-only OR LGPL-3.0-only", None),
        # An exception makes it a different licence, which is not on the list.
        ("Apache-2.0 WITH LLVM-exception", None),
        ("LicenseRef-Proprietary", None),
        ("LicenseRef-Public-Domain", "LicenseRef-Public-Domain"),
    ],
)
def test_evaluate(expression: str, used: Optional[str]) -> None:
    verdict = gate.evaluate(expression)
    assert verdict.permitted is (used is not None)
    assert verdict.used == (used or "")
    assert bool(verdict.refused) is (used is None)


@pytest.mark.parametrize("expression", ["MIT OR", "(MIT", "MIT)", "", "MIT ISC"])
def test_evaluate_refuses_a_malformed_expression(expression: str) -> None:
    with pytest.raises(gate.GateError):
        gate.evaluate(expression)


# --- Packages without a License-Expression ----------------------------------

OSI = "Classifier: License :: OSI Approved ::"


@pytest.mark.parametrize(
    ("headers", "text", "expected"),
    [
        (["License: MIT"], None, "MIT"),
        (["License: MIT License", f"{OSI} MIT License"], None, "MIT"),
        ([f"{OSI} MIT License"], None, "MIT"),
        (["License: MPL-2.0 AND MIT"], None, "MPL-2.0 AND MIT"),
        (["License: Apache License, Version 2.0"], None, "Apache-2.0"),
        (["License: Apache 2.0", f"{OSI} Apache Software License"], None, "Apache-2.0"),
        (
            [f"{OSI} Python Software Foundation License"],
            None,
            "PSF-2.0",
        ),
        (
            ["License: Public Domain", "Classifier: License :: Public Domain"],
            None,
            "public domain",
        ),
        # "BSD" names a family: the exact licence comes from the field or text.
        (["License: BSD-3-Clause", f"{OSI} BSD License"], None, "BSD-3-Clause"),
        ([f"{OSI} BSD License"], BSD_3_TEXT, "BSD-3-Clause"),
        (["License: BSD"], BSD_2_TEXT, "BSD-2-Clause"),
        (
            ["License: BSD, Public Domain", f"{OSI} BSD License"],
            BSD_2_TEXT,
            "BSD-2-Clause AND public domain",
        ),
    ],
)
def test_field_and_classifiers_are_read(
    site: Site, headers: list[str], text: Optional[str], expected: str
) -> None:
    site.add("pkg", *headers, text=text)
    assert site.run("pkg") == 0
    assert site.row("pkg")[2] == expected


@pytest.mark.parametrize(
    ("headers", "text", "reason"),
    [
        ([f"{OSI} BSD License"], None, "does not say which BSD licence"),
        ([f"{OSI} BSD License"], "All rights reserved.", "does not say which BSD"),
        ([f"{OSI} BSD License"], BSD_4_TEXT, "not permitted: BSD-4-Clause"),
        (
            [f"{OSI} BSD License"],
            "GNU General Public License. Parts: " + BSD_3_TEXT,
            "does not say which BSD",
        ),
        ([f"{OSI} Apache Software License"], None, "does not say which Apache"),
        (["License: BSD-like"], BSD_3_TEXT, "'BSD-like' is not a known licence"),
        (["License: MIT, GPL"], None, "'MIT, GPL' is not a known licence"),
        (["License: See LICENSE", f"{OSI} MIT License"], None, "'See LICENSE'"),
        ([OSI.removesuffix(" ::")], None, "'OSI Approved' is not a permitted"),
        # A permitted licence beside a copyleft one: how they relate is unknown.
        (
            [f"{OSI} MIT License", f"{OSI} GNU General Public License v3 (GPLv3)"],
            None,
            "(GPLv3)' is not a permitted licence",
        ),
        (["License-Expression: BSD"], BSD_3_TEXT, "not valid SPDX"),
    ],
)
def test_unclear_declaration_fails(
    site: Site,
    capsys: pytest.CaptureFixture[str],
    headers: list[str],
    text: Optional[str],
    reason: str,
) -> None:
    site.add("pkg", *headers, text=text)
    assert site.run("pkg") == 1
    assert reason in capsys.readouterr().err


def test_full_text_in_the_license_field(site: Site) -> None:
    """As in cycler and contourpy: the text identifies the BSD variant."""
    folded = BSD_3_TEXT.replace("\n", "\n        ")
    site.add("text-only", f"License: {folded}")
    site.add("with-classifier", f"License: {folded}", f"{OSI} BSD License")
    site.add("unknown-text", "License: You may not\n        use this.")
    assert site.run("text-only", "with-classifier", "unknown-text") == 1
    assert site.row("text-only")[3] == "BSD-3-Clause"
    assert site.row("with-classifier")[3] == "BSD-3-Clause"
    assert site.row("unknown-text")[3] == "NOT PERMITTED"


# --- What pulled a package in -----------------------------------------------


def test_extras_and_markers_decide_what_pulls_a_package_in(site: Site) -> None:
    mit = "License-Expression: MIT"
    needs = ("h2; extra == 'http2'", "absent; python_version < '3'", "Shared_Lib")
    site.add("client", mit, requires=needs)
    site.add("h2", mit)
    site.add("shared-lib", mit)
    site.add("web", mit, requires=("client[http2]", "shared.lib"))
    assert site.run("client", websocket=["web"]) == 0
    assert site.row("client")[5] == "base"
    assert site.row("shared-lib")[5] == "base"
    assert site.row("h2")[5] == "websocket"

    sbom = site.sbom()
    scopes = {c["name"]: c["scope"] for c in sbom["components"]}
    assert scopes == {
        "client": "required",
        "h2": "optional",
        "shared-lib": "required",
        "web": "optional",
    }
    edges = {d["ref"]: d["dependsOn"] for d in sbom["dependencies"]}
    assert edges["pkg:pypi/tool@9.9"] == ["pkg:pypi/client@1.0", "pkg:pypi/web@1.0"]
    assert edges["pkg:pypi/web@1.0"] == [
        "pkg:pypi/client@1.0",
        "pkg:pypi/shared-lib@1.0",
    ]


def test_a_package_reached_again_with_an_extra_adds_its_requirements(
    site: Site,
) -> None:
    mit = "License-Expression: MIT"
    site.add("client", mit, requires=("h2; extra == 'http2'",))
    site.add("web", mit, requires=("client[http2]",))
    site.add("h2", "License-Expression: GPL-3.0-only")
    assert site.run("client", "web") == 1
    assert site.row("h2")[5] == "base"


def test_a_dependency_cycle_ends(site: Site) -> None:
    site.add("a", "License-Expression: MIT", requires=("b",))
    site.add("b", "License-Expression: MIT", requires=("a",))
    assert site.run("a") == 0


def test_incomplete_environment_is_not_a_pass(site: Site) -> None:
    site.add("a", "License-Expression: MIT", requires=("gone",))
    with pytest.raises(gate.GateError, match="gone, which is not installed"):
        site.run("a")


def test_package_nothing_requires_is_not_ignored(site: Site) -> None:
    site.add("a", "License-Expression: MIT")
    site.add("stray", "License-Expression: MIT")
    with pytest.raises(gate.GateError, match="nothing requires: stray"):
        site.run("a")


# --- SBOM -------------------------------------------------------------------


def test_sbom_licences(site: Site) -> None:
    site.add("one", "License-Expression: MIT")
    site.add("two", "License-Expression: MIT AND ISC")
    site.add("public", "License: Public Domain")
    site.add("none")
    assert site.run("one", "two", "public", "none") == 1
    sbom = site.sbom()
    assert (sbom["bomFormat"], sbom["specVersion"]) == ("CycloneDX", "1.6")
    declared = {"acknowledgement": "declared"}
    licences = {c["name"]: c.get("licenses") for c in sbom["components"]}
    assert licences == {
        "one": [{"license": {"id": "MIT", **declared}}],
        "two": [{"expression": "MIT AND ISC", **declared}],
        "public": [{"license": {"name": "Public Domain", **declared}}],
        "none": None,
    }


# --- Exceptions -------------------------------------------------------------


def exception(package: str, licence: str) -> gate.LicenceException:
    return gate.LicenceException(package, licence, "Reviewed.", "https://example.org")


def test_exception_applies_and_is_reported(site: Site) -> None:
    site.add("Odd_Name", "License: Dual License")
    assert (
        site.run("odd-name", exceptions=(exception("odd-name", "Dual License"),)) == 0
    )
    assert site.row("Odd_Name")[3] == "exception, see below"
    report = (site.output / "LICENCES.md").read_text(encoding="utf-8")
    assert "**Odd_Name**, declared as `Dual License`. Reviewed. Evidence:" in report


def test_exception_lapses_when_the_declaration_changes(
    site: Site, capsys: pytest.CaptureFixture[str]
) -> None:
    site.add("odd", "License-Expression: GPL-3.0-only")
    assert site.run("odd", exceptions=(exception("odd", "Dual License"),)) == 1
    assert "exception for odd was not needed" in capsys.readouterr().out


@pytest.mark.parametrize(
    "body",
    [
        'package = "a"\nlicence = "b"\nreason = "c"',
        'package = "a"\nlicence = "b"\nreason = "c"\nevidence = " "',
        'package = "a"\nlicence = "b"\nreason = "c"\nevidence = "d"\nlicense = "e"',
    ],
)
def test_exception_needs_all_four_fields(tmp_path: Path, body: str) -> None:
    path = tmp_path / "exceptions.toml"
    path.write_text(f"[[exception]]\n{body}\n", encoding="utf-8")
    with pytest.raises(gate.GateError, match="needs exactly"):
        gate.load_exceptions(path)


# --- Entry point ------------------------------------------------------------


def test_every_extra_but_dev_is_covered() -> None:
    project = gate.load_project(gate.PROJECT_ROOT / "pyproject.toml")
    assert {"base", "pdf", "websocket", "lint", "crypto"} <= set(project.groups)
    assert "dev" not in project.groups


def test_failed_resolve_exits_2_not_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    def fail(project: gate.Project, environment: Path) -> list[Path]:
        raise gate.GateError("no network")

    monkeypatch.setattr(gate, "resolve", fail)
    assert gate.main(["--output-dir", str(tmp_path / "out")]) == 2
    assert "Error: no network" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
