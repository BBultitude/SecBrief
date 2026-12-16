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

# Distro codename -> endoflife.date release name. An unknown codename is kept as the release
# (shown, no lifecycle claim) rather than dropped; tests check every entry against endoflife data.
DEBIAN_RELEASES = {
    "buzz": "1.1",
    "rex": "1.2",
    "bo": "1.3",
    "hamm": "2.0",
    "slink": "2.1",
    "potato": "2.2",
    "woody": "3.0",
    "sarge": "3.1",
    "etch": "4",
    "lenny": "5",
    "squeeze": "6",
    "wheezy": "7",
    "jessie": "8",
    "stretch": "9",
    "buster": "10",
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
}  # forky (testing) is not in endoflife.date yet, so it has no lifecycle
UBUNTU_RELEASES = {
    "warty": "4.10",
    "hoary": "5.04",
    "breezy": "5.10",
    "dapper": "6.06",
    "edgy": "6.10",
    "feisty": "7.04",
    "gutsy": "7.10",
    "hardy": "8.04",
    "intrepid": "8.10",
    "jaunty": "9.04",
    "karmic": "9.10",
    "lucid": "10.04",
    "maverick": "10.10",
    "natty": "11.04",
    "oneiric": "11.10",
    "precise": "12.04",
    "quantal": "12.10",
    "raring": "13.04",
    "saucy": "13.10",
    "trusty": "14.04",
    "utopic": "14.10",
    "vivid": "15.04",
    "wily": "15.10",
    "xenial": "16.04",
    "yakkety": "16.10",
    "zesty": "17.04",
    "artful": "17.10",
    "bionic": "18.04",
    "cosmic": "18.10",
    "disco": "19.04",
    "eoan": "19.10",
    "focal": "20.04",
    "groovy": "20.10",
    "hirsute": "21.04",
    "impish": "21.10",
    "jammy": "22.04",
    "kinetic": "22.10",
    "lunar": "23.04",
    "mantic": "23.10",
    "noble": "24.04",
    "oracular": "24.10",
    "plucky": "25.04",
    "questing": "25.10",
    "resolute": "26.04",
    "stonking": "26.10",
}

# Rebuilds of RHEL: the major releases each distro offers (checked against endoflife.date in the
# tests) and where it publishes its own errata. Rebuild errata are not imported (Design-v1 §6.4).
REBUILD_RELEASES = {
    "Rocky Linux": frozenset({"8", "9", "10"}),
    "AlmaLinux": frozenset({"8", "9", "10"}),
    "Oracle Linux": frozenset({"6", "7", "8", "9", "10"}),
}
REBUILD_ERRATA = {
    "Rocky Linux": "https://errata.rockylinux.org/",
    "AlmaLinux": "https://errata.almalinux.org/",
    "Oracle Linux": "https://linux.oracle.com/errata/",
}
RHEL_STREAMS_TEXT = (
    "Red Hat's layered and extended-support streams (EUS, AUS, E4S, TUS, SAP Solutions) and "
    "layered products (OpenShift, JBoss) are not listed here; see Red Hat's CVE page."
)

_SLES = re.compile(r"^SUSE Linux Enterprise Server (\d+)(?: SP(\d+))?(-LTSS)?$")
_SLES_DOT = re.compile(r"^SUSE Linux Enterprise Server (\d+\.\d+)$")
_LEAP = re.compile(r"^openSUSE Leap (\d+\.\d+)$")
SLES, LEAP = "SUSE Linux Enterprise Server", "openSUSE Leap"
SUSE_SCOPE_TEXT = (
    "Only SUSE Linux Enterprise Server and openSUSE Leap are listed; SUSE's other products "
    "(SLES for SAP, Micro, HPC, Desktop, Manager...), special variants (ESPOS, BCL, TERADATA, ...) "
    "and Tumbleweed are not. LTSS appears as its own row; see SUSE's CVE page for the rest."
)
ALPINE_NOTE_TEXT = (
    "Alpine's security database lists fixed versions only: a release with no row here is not "
    "confirmed unaffected."
)
AMAZON_NOTE_TEXT = (
    "Amazon Linux security advisories list fixed packages only: a release with no row here is "
    "not confirmed unaffected."
)


def suse_platform(name: str) -> tuple[str, str] | None:
    """SUSE product name -> (platform.product, release) in endoflife.date naming, or None for
    products that are not listed (other SUSE products and variants). LTSS is its own row."""
    if m := _SLES_DOT.match(name):
        return SLES, m[1]
    if m := _SLES.match(name):
        return SLES, f"{m[1]}.{m[2] or 0}" + (" LTSS" if m[3] else "")
    if m := _LEAP.match(name):
        return LEAP, m[1]
    return None


EOL_TEXT = (
    "This OS no longer receives security updates. "
    "Upgrading is recommended over remediating individual CVEs."
)
# Products whose EOL notice mentions a paid extended-support programme (Design-v3 §7.4, N3-15).
EXTENDED_SUPPORT = {"Ubuntu": "Ubuntu Pro (ESM)", "SUSE Linux Enterprise Server": "SUSE LTSS"}
APPLIANCE_TEXT = (
    "If this OS underpins a vendor appliance, apply the vendor's appliance update; "
    "do not patch base OS packages directly."
)
RASPBERRY_PI_TEXT = (
    "Raspberry Pi OS is mapped to its Debian base release. "
    "Raspberry Pi-specific packages may not be tracked by the Debian Security Tracker."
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


FAMILY_ORDER = ("windows", "debian", "redhat", "suse", "photon", "alpine", "amazon")
FAMILY_LABELS = {
    "windows": "Windows",
    "debian": "Debian family",
    "redhat": "Red Hat family",
    "suse": "SUSE",
    "photon": "Photon OS",
    "alpine": "Alpine Linux",
    "amazon": "Amazon Linux",
}
_DEBIAN_CODENAMES = {v: k for k, v in DEBIAN_RELEASES.items()}
_WIN_CLIENT_REL = re.compile(r"^(10|11)-(\d{4}|\d{2}h[12])$")
_WIN_OLD_REL = re.compile(r"^(\d(?:\.\d)?)(?:-sp(\d))?$")
_WIN_SERVER_REL = re.compile(r"^(\d{4}|\d{2}h[12])(-r2)?(?:-sp(\d))?(-sac|-ac)?$")
_SUSE_REL = re.compile(r"^(\d+)\.(\d+)( LTSS)?$")
_CHANNEL = {"-sac": " (Semi-Annual Channel)", "-ac": " (Annual Channel)"}


def display_name(family: str, product: str, release: str) -> str:
    """Friendly label for a platform. Unmapped releases fall back to the raw 'product release'
    (the raw name is always shown too), so a mapping gap can never hide or rename a platform."""
    raw = f"{product} {release}".strip()
    if not release:
        return raw
    if (family, product) == ("windows", "Windows"):
        if m := _WIN_CLIENT_REL.match(release):
            return f"Windows {m[1]} {m[2].upper()}"
        if m := _WIN_OLD_REL.match(release):
            return f"Windows {m[1]}" + (f" SP{m[2]}" if m[2] else "")
    elif (family, product) == ("windows", "Windows Server"):
        if m := _WIN_SERVER_REL.match(release):
            return (
                f"Windows Server {m[1].upper()}" + (" R2" if m[2] else "")
                + (f" SP{m[3]}" if m[3] else "") + _CHANNEL.get(m[4] or "", "")
            )  # fmt: skip
    elif product == "SUSE Linux Enterprise Server" and (m := _SUSE_REL.match(release)):
        return f"{product} {m[1]}" + (f" SP{m[2]}" if m[2] != "0" else "") + (m[3] or "")
    elif product in ("Debian", "Raspberry Pi OS") and release in _DEBIAN_CODENAMES:
        return f"{raw} ({_DEBIAN_CODENAMES[release]})"
    return raw
