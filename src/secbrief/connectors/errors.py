class UpstreamError(Exception):
    """An upstream request failed (network error, timeout, bad status)."""


class HostNotAllowed(UpstreamError):
    """URL scheme or host is outside the connector's allow-list (SSRF guard)."""


class SourceBusy(UpstreamError):
    """The source's global request budget is exhausted; serve cached data instead."""


class CveNotFound(Exception):
    """The CVE is not in the CVE List. An expected answer, not an upstream failure."""
