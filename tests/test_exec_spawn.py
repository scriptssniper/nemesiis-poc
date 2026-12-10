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


def test_every_spawn_args_wraps_the_command_in_parentheses():
    src = _source()
    sites = re.findall(r'spawn_args = (.*)', src)
    assert sites, "no spawn_args construction found -- did the code move?"
    for s in sites:
        assert '"/c ("' in s and ') > "' in s, (
            "spawn_args is not parenthesised, so cmd will bind the redirect to the "
            "last command only and drop the rest:\n    " + s
        )


def test_there_is_more_than_one_spawn_site():
    """If a refactor merges them, that is fine -- but say so and update this test."""
    assert len(re.findall(r'spawn_args = ', _source())) >= 3
