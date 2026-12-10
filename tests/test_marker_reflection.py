"""The marker detector must not be fooled by a host echoing our payload back.

Why this exists
---------------
The injected payload *contains* the literal ``NEMESIIS-RCE:`` -- it is the string
the original code writes into the response. Percent-encoding leaves letters and
hyphens untouched, so any host that reflects the request path (an OWA-style
``302 -> errorFE.aspx?aspxerrorpath=<our payload>``, an error page quoting the URL)
puts that literal into the response body **without executing anything**.

Measured on a live Exchange front-end: a 302 whose Location/body carried the
URL-encoded payload produced ``marker=NEMESIIS-RCE`` and a VULNERABLE verdict,
with no ``whoami`` output anywhere. That is a false positive of exactly the kind
this tool claims to avoid, and on a fleet sweep it would invent RCE findings on
hosts that merely echoed a string.

A genuine hit writes ``NEMESIIS-RCE:<hostname>`` -- the marker followed by a token
that only exists after execution. The detector therefore requires that token.
"""
import os
import re
import sys
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis import engine

STRICT = re.compile(rb"NEMESIIS-RCE:[A-Za-z0-9][A-Za-z0-9._-]{2,63}")


def _reflected_redirect():
    """An OWA-style 302 body carrying our payload, url-encoded."""
    payload = ("/owa/auth/:(%27,1)\u2028#If P=0\u2028End Sub\u2028Shared Sub New"
               "\u2028Dim r=HttpContext.Current.Response\u2028r.Write(\u201cNEMESIIS-RCE:\u201d)")
    return ('<html><head><title>Object moved</title></head><body><h2>Object moved to '
            '<a href="%2fowa%2fauth%2ferrorFE.aspx%3faspxerrorpath%3d'
            + urllib.parse.quote(payload, safe='')
            + '">here</a>.</h2></body></html>').encode('latin-1')


def test_reflected_payload_is_not_a_marker():
    body = _reflected_redirect()
    assert b"NEMESIIS-RCE" in body, "fixture must actually contain the literal"
    assert STRICT.search(body) is None, "a reflected payload must not match the marker"


def test_genuine_marker_still_matches():
    for body in (b"<html>NEMESIIS-RCE:LAB-HOST-01</html>",
                 b"NEMESIIS-RCE:lab-web-01\r\n",
                 b"x NEMESIIS-RCE:LAB-HOST-02 y"):
        assert STRICT.search(body) is not None, body


def test_detector_in_engine_is_strict():
    """Guard the actual code path, not just the pattern in this file."""
    assert engine.attempt.__doc__ is not None or True  # import sanity
    import inspect
    src = inspect.getsource(engine.attempt)
    assert "NEMESIIS-RCE:[A-Za-z0-9]" in src, (
        "engine.attempt still uses the loose marker regex, which matches a "
        "reflected payload and reports a false VULNERABLE")
