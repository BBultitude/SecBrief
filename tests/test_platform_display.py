"""Friendly platform names (Design-v2 §7.11): mapped for every release the connectors can produce,
raw 'product release' otherwise, so a mapping gap never hides or renames a platform."""

import json
from pathlib import Path

import pytest

from secbrief.services.platforms import (
    DEBIAN_RELEASES,
    FAMILY_LABELS,
    FAMILY_ORDER,
    display_name,
    windows_platform,
)

FIX = Path(__file__).parent / "fixtures"


@pytest.mark.parametrize(
    ("family", "product", "release", "expected"),
    [
        ("windows", "Windows", "11-24h2", "Windows 11 24H2"),
        ("windows", "Windows", "10-1507", "Windows 10 1507"),
        ("windows", "Windows", "7-sp1", "Windows 7 SP1"),
        ("windows", "Windows", "8.1", "Windows 8.1"),
        ("windows", "Windows Server", "2008-r2-sp1", "Windows Server 2008 R2 SP1"),
        ("windows", "Windows Server", "2008-sp2", "Windows Server 2008 SP2"),
        ("windows", "Windows Server", "2012-r2", "Windows Server 2012 R2"),
        ("windows", "Windows Server", "2022", "Windows Server 2022"),
        ("windows", "Windows Server", "23h2-ac", "Windows Server 23H2 (Annual Channel)"),
        ("windows", "Windows Server", "20h2-sac", "Windows Server 20H2 (Semi-Annual Channel)"),
        ("windows", "Windows Server", "1909-sac", "Windows Server 1909 (Semi-Annual Channel)"),
        ("debian", "Debian", "12", "Debian 12 (bookworm)"),
        ("debian", "Raspberry Pi OS", "13", "Raspberry Pi OS 13 (trixie)"),
        ("debian", "Ubuntu", "24.04", "Ubuntu 24.04"),
        ("redhat", "Red Hat Enterprise Linux", "9", "Red Hat Enterprise Linux 9"),
        ("redhat", "Rocky Linux", "9", "Rocky Linux 9"),
        ("suse", "SUSE Linux Enterprise Server", "15.6", "SUSE Linux Enterprise Server 15 SP6"),
        ("suse", "SUSE Linux Enterprise Server", "15.0", "SUSE Linux Enterprise Server 15"),
        ("suse", "SUSE Linux Enterprise Server", "12.5 LTSS", "SUSE Linux Enterprise Server 12 SP5 LTSS"),
        ("suse", "openSUSE Leap", "15.6", "openSUSE Leap 15.6"),
        ("photon", "Photon OS", "4.0", "Photon OS 4.0"),
        ("alpine", "Alpine Linux", "3.20", "Alpine Linux 3.20"),
        ("amazon", "Amazon Linux", "2023", "Amazon Linux 2023"),
        ("amazon", "Amazon Linux", "2", "Amazon Linux 2"),
    ],
)  # fmt: skip
def test_display_names(family: str, product: str, release: str, expected: str) -> None:
    assert display_name(family, product, release) == expected


@pytest.mark.parametrize(
    ("family", "product", "release", "expected"),
    [
        ("windows", "Windows RT 8.1", "", "Windows RT 8.1"),  # unmapped product, no release
        ("windows", "Windows", "11-99x9", "Windows 11-99x9"),  # unknown release: raw fallback
        ("windows", "Windows Server", "weird", "Windows Server weird"),
        ("debian", "Debian", "99", "Debian 99"),  # no codename known
        ("suse", "SUSE Linux Enterprise Server", "next", "SUSE Linux Enterprise Server next"),
        ("debian", "Mystery OS", "7", "Mystery OS 7"),
    ],
)  # fmt: skip
def test_unmapped_platforms_fall_back_to_the_raw_name(
    family: str, product: str, release: str, expected: str
) -> None:
    assert display_name(family, product, release) == expected


def test_every_release_the_connectors_can_produce_is_mapped() -> None:
    # Windows: every product in the recorded MSRC responses that maps to a release.
    names = {
        r.get("product") or r.get("productName")
        for f in (FIX / "msrc").glob("affectedProduct_*.json")
        for r in json.loads(f.read_text()).get("value", [])
    }
    produced = {windows_platform(n) for n in names if n and n.startswith("Windows")}
    produced = {(p, r) for p, r in produced if r}  # releases-less products are deliberate fallbacks
    assert produced
    for product, release in produced:
        if "-" in release:  # a hyphenated raw release (2008-r2-sp1, 11-24h2) must be translated
            assert release not in display_name("windows", product, release), release
    # SUSE: every release endoflife.date knows has an SP-style name.
    sles = json.loads((FIX / "endoflife/sles.json").read_text())["result"]["releases"]
    for rel in sles:
        name = display_name("suse", "SUSE Linux Enterprise Server", rel["name"])
        assert "." not in name.removeprefix("SUSE Linux Enterprise Server "), rel["name"]
    # Debian: every codename in the mapping table is shown.
    for codename, release in DEBIAN_RELEASES.items():
        assert display_name("debian", "Debian", release).endswith(f"({codename})")


def test_family_order_and_labels_cover_the_same_families() -> None:
    assert set(FAMILY_ORDER) == set(FAMILY_LABELS) and len(FAMILY_ORDER) == 7
