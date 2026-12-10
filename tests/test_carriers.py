"""Corpus integrity: the data file must load to exactly the expected shape."""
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
