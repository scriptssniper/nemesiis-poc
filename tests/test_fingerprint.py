"""Header classification for --fingerprint.

The purpose of a fingerprint is to decide *where to spend requests*, not whether a
host is vulnerable. These tests pin the routing decisions that actually change
behaviour, and one property that must never break: **a fingerprint may not override
a marker.** A positive stays positive whatever the banner says.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis.engine import _classify


def h(*lines):
    return b"HTTP/1.1 200 OK\r\n" + b"".join(l + b"\r\n" for l in lines) + b"\r\n"


def test_httpapi_means_no_iis_site():
    """http.sys answering with no IIS site bound -> nothing for a carrier to reach."""
    c = _classify(h(b"Server: Microsoft-HTTPAPI/2.0"))
    assert c["verdict"] == "SKIP-HTTPAPI"
    assert c["iis_token"] == ""


def test_exchange_headers_identify_owa():
    c = _classify(h(b"Server: Microsoft-IIS/10.0", b"X-FEServer: LAB-MBX-01"))
    assert c["verdict"] == "OWA"
    assert "x-feserver" in c["exchange"]


def test_edge_markers_are_flagged_not_treated_as_origin():
    """A negative behind a CDN says nothing about the origin server."""
    c = _classify(h(b"Server: cloudflare", b"CF-RAY: 8a1b2c"))
    assert c["verdict"] == "BEHIND-EDGE"
    assert "cf-ray" in c["edge"]


def test_iis_generation_and_family():
    c = _classify(h(b"Server: Microsoft-IIS/8.5", b"X-AspNet-Version: 4.0.30319"))
    assert c["verdict"] == "IIS"
    assert c["iis_token"] == "8.5"
    assert c["family"] == "netfx4-"
    assert c["coverage"]["held"] is True


def test_aspnet_cookie_proves_aspnet_without_version_header():
    """Hardened hosts strip X-AspNet-Version; the session cookie still proves ASP.NET."""
    c = _classify(h(b"Server: Microsoft-IIS/10.0",
                    b"Set-Cookie: ASP.NET_SessionId=abc; path=/"))
    assert c["aspnet_cookie"] is True
    assert "ASP.NET" in c["family"]


def test_plain_web_server_is_other():
    c = _classify(h(b"Server: nginx/1.24.0"))
    assert c["verdict"] == "OTHER"
    assert c["iis_token"] == ""


def test_classification_is_independent_of_the_marker():
    """Routing must not depend on, and must not alter, a positive result.

    fingerprint() sets 'marker' separately from the classification, so a hit on a host
    whose banner says nginx (proxied origin) is still a hit.
    """
    c = _classify(h(b"Server: nginx/1.24.0"))
    assert "marker" not in c, "classification must not carry or compute the marker"
