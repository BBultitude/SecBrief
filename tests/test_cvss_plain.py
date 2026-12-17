"""TASK-057: a CVSS vector read out in plain words (v2, v3.x and v4.0)."""

import pytest

from secbrief.web.cvss import cvss_plain

V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        (
            V31,
            "Attack: over the network, low complexity, no login needed, no user action. "
            "Impact: confidentiality high, integrity high, availability high.",
        ),
        (
            "CVSS:3.0/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
            "Attack: on the local machine, high complexity, a basic account, user action needed. "
            "Impact: confidentiality low, integrity none, availability none.",
        ),
        (
            "CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:N",
            "Attack: from the same network, low complexity, a privileged account, no user action. "
            "Impact: confidentiality high, integrity high, availability none. "
            "The impact can reach beyond the vulnerable component.",
        ),
        (
            "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H/E:F/RL:O/RC:C",  # temporal part ignored
            "Attack: with physical access, low complexity, no login needed, no user action. "
            "Impact: confidentiality none, integrity none, availability high.",
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            "Attack: over the network, low complexity, no special conditions, no login needed, "
            "no user action. Impact: confidentiality high, integrity high, availability high.",
        ),
        (
            "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:A/VC:L/VI:L/VA:N/SC:H/SI:N/SA:L/E:A",
            "Attack: over the network, low complexity, special conditions needed, a basic "
            "account, the user must act. Impact: confidentiality low, integrity low, "
            "availability none. Other systems: confidentiality high, integrity none, "
            "availability low.",
        ),
        (
            "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "Attack: over the network, low complexity, no login needed. "
            "Impact: confidentiality partial, integrity partial, availability partial.",
        ),
        (
            "(AV:L/AC:M/Au:S/C:C/I:N/A:N)",
            "Attack: on the local machine, medium complexity, a single login. "
            "Impact: confidentiality complete, integrity none, availability none.",
        ),
    ],
)
def test_vectors_are_read_out_in_plain_words(vector: str, expected: str) -> None:
    assert cvss_plain(vector) == expected


@pytest.mark.parametrize(
    "vector",
    [
        None,
        "",
        "not a vector",
        "CVSS:3.1/AV:N/AC:L",  # missing metrics
        "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unknown value
        "CVSS:9.9/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unknown version
        "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # a repeated metric
        "<script>alert(1)</script>",
    ],
)
def test_anything_unreadable_gives_nothing(vector: str | None) -> None:
    assert cvss_plain(vector) is None
