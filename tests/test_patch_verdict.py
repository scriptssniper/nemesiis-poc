"""Patch-verdict tests, concentrated on the .NET 3.5 branch.

The 3.5 fixed revision is **per Windows version** -- the same build is fixed on one
OS and still vulnerable on another. An earlier implementation scored every host
against the lowest value (.8990), so it reported PATCHED on Server 2019/2022/2025
and Windows 11 hosts where those builds are in fact below their OS's fix. That is
under-reporting vulnerability, the dangerous direction for a security tool.

Found by reading the per-KB fixed-build table in the MSRC advisory after an intel
pass; these tests exist so it cannot come back.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import engine


@pytest.mark.parametrize("version,os_build,want", [
    # Server 2016 / Win10 1607 -- fix is .8990
    ((2, 0, 50727, 8990), 14393, "PATCHED"),
    ((2, 0, 50727, 8989), 14393, "UNPATCHED"),
    # Server 2019 / Win10 1809 -- fix is .9077, so .8990 is NOT enough
    ((2, 0, 50727, 8990), 17763, "UNPATCHED"),
    ((2, 0, 50727, 9077), 17763, "PATCHED"),
    # Server 2022 / 2025, Windows 11 -- fix is .9192, so .9077 is NOT enough
    ((2, 0, 50727, 9077), 20348, "UNPATCHED"),
    ((2, 0, 50727, 9077), 26100, "UNPATCHED"),
    ((2, 0, 50727, 9192), 20348, "PATCHED"),
    # unknown OS -> strictest threshold, never assume patched
    ((2, 0, 50727, 9077), None, "UNPATCHED"),
    ((2, 0, 50727, 9192), None, "PATCHED"),
])
def test_35_threshold_is_os_dependent(version, os_build, want):
    got, branch, _ = engine.patch_verdict(version, os_build)
    assert got == want, f"{version} on OS build {os_build}: got {got}, want {want}"
    assert branch == "3.5"


@pytest.mark.parametrize("version,want", [
    ((4, 7, 4152, 0), "PATCHED"), ((4, 7, 4151, 9), "UNPATCHED"),
    ((4, 8, 4813, 0), "PATCHED"), ((4, 8, 4812, 0), "UNPATCHED"),
    ((4, 8, 9366, 0), "PATCHED"), ((4, 8, 9365, 0), "UNPATCHED"),
    ((4, 8, 10011, 0), "PATCHED"), ((4, 8, 10010, 0), "UNPATCHED"),
])
def test_4x_thresholds_unchanged(version, want):
    got, _, _ = engine.patch_verdict(version, 20348)
    assert got == want


def test_unknown_version_is_unknown_not_patched():
    got, _, note = engine.patch_verdict(None, 20348)
    assert got == "UNKNOWN"
    assert "could not read" in note


def test_note_states_which_threshold_was_applied():
    """An operator must be able to see WHY a verdict was reached."""
    _, _, note = engine.patch_verdict((2, 0, 50727, 9077), 20348)
    assert "2.0.50727.9192" in note and "20348" in note


def test_patch_command_reads_the_35_dll_too():
    """The 3.5 fix ships in v2.0.50727; reading only v4.0.30319 assesses the wrong
    file on a host whose exposure is the 3.5 pipeline."""
    assert "v2.0.50727" in engine.PATCH_CMD
    assert "v4.0.30319" in engine.PATCH_CMD
    assert "OSBUILD" in engine.PATCH_CMD


def test_patch_command_needs_no_quoting():
    """Quote-free on purpose. An earlier revision used single quotes and a
    foreach(){...} block; on a live host that produced a 500 on the read-back and no
    output. The command is embedded in the injected payload, so quoting layers
    compose badly. Paths here have no spaces, so none is needed."""
    assert "'" not in engine.PATCH_CMD, "single quotes in PATCH_CMD -- verify on a live host"
    assert "{" not in engine.PATCH_CMD and "}" not in engine.PATCH_CMD


def test_patch_command_is_not_wrapped_by_the_spawn():
    """It carries its own parentheses, so wrapping makes cmd read them as grouping."""
    assert "&" not in engine.PATCH_CMD


def test_os_build_is_parsed_from_the_command_output():
    """OSBUILD is a bare token with the build number on the next line -- no quotes,
    because quoting broke the command on a live host."""
    out = ("OSBUILD\r\n20348\r\n4.8.4813.0\r\n2.0.50727.9192\r\n")
    m = engine._OSBUILD_RE.search(out)
    assert m and int(m.group(1)) == 20348
    versions = engine.versions_in(out)
    assert (4, 8, 4813, 0) in versions
    assert (2, 0, 50727, 9192) in versions


def test_os_build_parser_ignores_a_bare_number_without_the_token():
    """Otherwise a version string could be mistaken for the OS build."""
    assert engine._OSBUILD_RE.search("4.8.4813.0\r\n") is None
