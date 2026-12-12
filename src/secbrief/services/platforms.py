"""Platform -> lifecycle mapping (Design-v1 §6.4). Keys are the canonical `platform.product`
names that connectors must use; values are endoflife.date product slugs. Unmapped platforms simply
have no lifecycle (no banner); the raw vendor product name is always displayed alongside."""

import re

# (platform.family, platform.product) -> endoflife.date product slug (also the `lifecycle.product`)
PRODUCT_SLUGS: dict[tuple[str, str], str] = {
    ("windows", "Windows"): "windows",
    ("windows", "Windows Server"): "windows-server",
    ("debian", "Debian"): "debian",
    ("debian", "Ubuntu"): "ubuntu",
    ("debian", "Raspberry Pi OS"): "debian",  # release = its Debian base release
    ("redhat", "Red Hat Enterprise Linux"): "rhel",
    ("redhat", "Rocky Linux"): "rocky-linux",
    ("redhat", "AlmaLinux"): "almalinux",
    ("redhat", "Oracle Linux"): "oracle-linux",
    ("suse", "SUSE Linux Enterprise Server"): "sles",
    ("suse", "openSUSE Leap"): "opensuse",
    ("photon", "Photon OS"): "photon",
    ("alpine", "Alpine Linux"): "alpine-linux",
    ("amazon", "Amazon Linux"): "amazon-linux",
}
SLUGS = frozenset(PRODUCT_SLUGS.values())
APPLIANCE_BASE_FAMILIES = frozenset({"debian", "redhat", "suse", "photon", "alpine", "amazon"})

EOL_TEXT = (
    "This OS no longer receives security updates. "
    "Upgrading is recommended over remediating individual CVEs."
)
APPLIANCE_TEXT = (
    "If this OS underpins a vendor appliance, apply the vendor's appliance update; "
    "do not patch base OS packages directly."
)


def lifecycle_key(family: str, product: str, release: str) -> tuple[str, str] | None:
    """(lifecycle.product, lifecycle.release) for a platform, or None when it is not mapped."""
    slug = PRODUCT_SLUGS.get((family, product))
    return (slug, release.strip()) if slug and release.strip() else None


def lifecycle_candidates(family: str, product: str, release: str) -> list[tuple[str, str]]:
    """Lifecycle rows to try, best first. Vendors name Windows client versions without an edition
    ("Windows 11 Version 24H2") but endoflife.date has Enterprise/Education (-e) and Home/Pro (-w)
    rows with different dates. The later (-e) date is preferred so a still-supported edition is
    never reported as end of life."""
    key = lifecycle_key(family, product, release)
    if key is None:
        return []
    if (family, product) == ("windows", "Windows"):
        return [key, (key[0], key[1] + "-e"), (key[0], key[1] + "-w")]
    return [key]


_WIN_CLIENT = re.compile(r"^Windows (10|11) version (\w+)", re.I)
_WIN_SERVER = re.compile(
    r"^Windows Server (2008 R2|2008|2012 R2|2012|2016|2019|2022|2025)(, 23H2 Edition)?\b", re.I
)
_WIN_SERVER_SAC = re.compile(r"^Windows Server, version (\w+)", re.I)
_SERVER_RELEASE = {"2008": "2008-sp2", "2008 r2": "2008-r2-sp1"}  # MSRC only lists these SPs


def windows_platform(name: str) -> tuple[str, str]:
    """MSRC product name -> (platform.product, platform.release) using endoflife.date release
    names. Architecture and 'Server Core' variants share a platform. Unrecognised products keep
    their raw name with an empty release (shown, but no lifecycle claim)."""
    if m := _WIN_CLIENT.match(name):
        return "Windows", f"{m[1]}-{m[2].lower()}"
    if name.startswith("Windows 10 for "):
        return "Windows", "10-1507"
    if name.startswith("Windows 8.1 "):
        return "Windows", "8.1"
    if name.startswith("Windows 7 "):
        return "Windows", "7-sp1"
    if m := _WIN_SERVER_SAC.match(name):
        return "Windows Server", f"{m[1].lower()}-sac"
    if m := _WIN_SERVER.match(name):
        if m[2]:
            return "Windows Server", "23h2-ac"
        key = m[1].lower()
        return "Windows Server", _SERVER_RELEASE.get(key, key.replace(" ", "-"))
    return name, ""


def is_appliance_base(family: str) -> bool:
    return family in APPLIANCE_BASE_FAMILIES
