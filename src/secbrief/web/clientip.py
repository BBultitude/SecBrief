"""Client IP derivation. A forwarding header is honoured only from TRUSTED_PROXIES."""

from collections.abc import Mapping
from ipaddress import IPv4Address, IPv6Address, ip_address

from secbrief.config import Network, Settings

Address = IPv4Address | IPv6Address


def _parse(value: str) -> Address | None:
    try:
        addr = ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def _trusted(addr: Address, proxies: tuple[Network, ...]) -> bool:
    return any(addr in net for net in proxies)


def client_ip(peer: str | None, headers: Mapping[str, str], settings: Settings) -> str:
    """`peer` is the socket address. `headers` must support case-insensitive `.get`."""
    peer_addr = _parse(peer or "")
    if peer_addr is None or not settings.client_ip_header:
        return peer or "unknown"
    if not _trusted(peer_addr, settings.trusted_proxies):
        return str(peer_addr)
    raw = headers.get(settings.client_ip_header, "")
    # Right-most entry not belonging to a trusted proxy: earlier entries are client-supplied.
    for part in reversed(raw.split(",")) if raw else ():
        addr = _parse(part)
        if addr is None:
            return str(peer_addr)  # malformed header: do not trust any of it
        if not _trusted(addr, settings.trusted_proxies):
            return str(addr)
    return str(peer_addr)
