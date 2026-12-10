"""The spawn-redirect must stay parenthesised.

`cmd /c a & b & c > file` binds the redirect to **the last command only** -- a and b
write nowhere, and the operator sees a plausible-looking result missing most of its
output. Wrapping the whole chain (`cmd /c (a & b & c) > file`) is what makes every
command's output land in the file.

This bit us on 2026-12-10: an IOC hunt returned only its sentinel line, and the
absence of IOC lines above it was read as "clean" when they had simply been dropped.
The three sites in this file were inconsistent -- `_harvest_exec` had always wrapped
correctly, the other three had not -- which is why it survived so long.

A source-level assertion is crude but this is exactly the kind of one-character
regression that no behavioural test catches locally, because exercising it needs a
live Windows target.
"""
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(os.path.dirname(HERE), "nemesiis", "engine.py")


def _source():
    return open(ENGINE, encoding="utf-8").read()


def test_every_spawn_args_is_wrapped_conditionally_or_unconditionally():
    """The redirect must cover the WHOLE command -- but unconditional wrapping is
    not safe for a command with its own parentheses.

    History, because both halves matter:
      * Unwrapped  -> cmd binds the redirect to the last command in an `a & b & c`
        chain and drops the rest. Produced a false "host is clean" on 2026-12-10.
      * Wrapped unconditionally -> a command like (Get-Item X).VersionInfo gets
        parsed by cmd as its OWN grouping, and --patch-check returned 500 with no
        output. Also caught live.

    So each site must either wrap conditionally on the presence of '&', or wrap
    unconditionally when the command cannot contain parentheses.
    """
    src = _source()
    sites = re.findall(r'spawn_args = (.*)', src)
    assert sites, "no spawn_args construction found -- did the code move?"
    for site in sites:
        conditional = '"&" in' in site
        unconditional = '"/c ("' in site and ') > "' in site
        assert conditional or unconditional, (
            "spawn_args neither wraps conditionally nor unconditionally -- the "
            "redirect will not cover the whole command:\n    " + site
        )


def test_there_is_more_than_one_spawn_site():
    """If a refactor merges them, that is fine -- but say so and update this test."""
    assert len(re.findall(r'spawn_args = ', _source())) >= 3


def test_patch_check_is_not_wrapped_because_it_has_its_own_parentheses():
    """The specific regression: this command must go out unwrapped."""
    from nemesiis import engine
    assert "&" not in engine.PATCH_CMD, (
        "PATCH_CMD gained an '&' -- if that is intentional, the wrap becomes "
        "necessary and this test needs rethinking"
    )
    assert "(" in engine.PATCH_CMD
