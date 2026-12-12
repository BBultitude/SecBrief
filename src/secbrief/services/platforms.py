"""Platform -> lifecycle mapping (Design-v1 §6.4). Keys are the canonical `platform.product`
names that connectors must use; values are endoflife.date product slugs. Unmapped platforms simply
have no lifecycle (no banner); the raw vendor product name is always displayed alongside."""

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


def is_appliance_base(family: str) -> bool:
    return family in APPLIANCE_BASE_FAMILIES
