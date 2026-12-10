"""Corpus integrity: the data file must load to exactly the expected shape."""
import pytest

from nemesiis import carriers


def test_corpus_size_and_arch_split():
    assert len(carriers.WINSXS_DIRS) == 61
    assert len(carriers.by_arch("x86")) == 31
    assert len(carriers.by_arch("amd64")) == 27
    assert len(carriers.by_arch("arm64")) == 3


def test_no_duplicates():
    assert len(set(carriers.WINSXS_DIRS)) == len(carriers.WINSXS_DIRS)


def test_families():
    assert len(carriers.by_family("netfx4")) == 50
    assert len(carriers.by_family("netfx")) == 11


def test_every_name_has_provenance():
    allowed = {"live-validated", "host-harvested", "public-corpus", "derived", "unknown"}
    for n in carriers.WINSXS_DIRS:
        assert carriers.PROVENANCE[n] in allowed, n


def test_names_are_wellformed():
    for n in carriers.WINSXS_DIRS:
        assert carriers.arch_of(n) in carriers.ARCHES
        assert carriers.family_of(n) in ("netfx", "netfx4")
        assert carriers.version_of(n)


def test_load_accepts_an_external_file(tmp_path):
    """--winsxs-file: the corpus-growth loop must work without editing the package."""
    f = tmp_path / "mine.txt"
    f.write_text("# harvested\n"
                 "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.2.9200.16384_none_aabbccdd11223344"
                 "   # x86 netfx- 6.2.9200.16384 [host-harvested]\n")
    names, prov, _ = carriers.load(str(f))
    assert len(names) == 1
    assert prov[names[0]] == "host-harvested"


def test_load_rejects_an_empty_file(tmp_path):
    """An empty corpus would make every scan a vacuous negative -- refuse it."""
    f = tmp_path / "empty.txt"
    f.write_text("# only comments\n")
    with pytest.raises(ValueError):
        carriers.load(str(f))


def test_load_rejects_a_missing_file():
    with pytest.raises(OSError):
        carriers.load("/nonexistent/carriers.txt")
