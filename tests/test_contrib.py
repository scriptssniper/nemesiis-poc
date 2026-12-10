"""Tests for --contrib-carriers parsing.

The parsing is separated from the network path so it can be exercised here: a
malformed extraction would emit carrier names that do not exist, and each one
would look entirely plausible in a PR -- which is exactly how a corpus gets
poisoned.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import carriers, engine

REAL = "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f"


def test_parses_a_real_name():
    found, new = engine.contrib_parse(REAL + "\r\n")
    assert found == [REAL]
    assert new == []                       # already in the corpus


def test_identifies_names_outside_the_corpus():
    novel = "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.2.9200.16384_none_aabbccdd11223344"
    found, new = engine.contrib_parse(novel)
    assert found == [novel]
    assert new == [novel]                  # this is the Server 2012 gap shape


def test_ignores_noise():
    text = ("Volume in drive C has no label\n"
            " Directory of C:\\Windows\\WinSxS\n"
            "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f\n"
            "some_other_dir\n"
            "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_b33ab571f4144d23\n"
            "1 File(s) 0 bytes\n")
    found, _ = engine.contrib_parse(text)
    assert len(found) == 2
    assert all("aspnet_webadmin" in n for n in found)


def test_rejects_malformed_names():
    # wrong hash length, wrong public-key token, missing arch -> all ignored
    for bad in [
        "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af0524",
        "x86_netfx4-aspnet_webadmin_deadbeefdeadbeef_4.0.9664.16426_none_1d363a66af05244f",
        "netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",
    ]:
        found, _ = engine.contrib_parse(bad)
        assert found == [], f"should have been rejected: {bad}"


def test_deduplicates_and_sorts():
    text = REAL + "\n" + REAL + "\n"
    found, _ = engine.contrib_parse(text)
    assert found == [REAL]


def test_parses_the_whole_shipped_corpus_cleanly():
    """Every carrier we ship must round-trip through the parser."""
    found, new = engine.contrib_parse("\n".join(carriers.WINSXS_DIRS))
    assert len(found) == len(carriers.WINSXS_DIRS)
    assert new == []
