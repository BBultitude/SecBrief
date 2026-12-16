"""Sources status page, its JSON API, and the About / attribution page (FR-13, FR-14)."""

import asyncio
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from secbrief.services import sources

router = APIRouter()

NVD_NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
NVD_COPY = (
    "SecBrief keeps a local copy of the NVD CVE list (identifiers, descriptions, dates, status and "
    "scores), refreshed every few hours, to search it on this device."
)
CVE_TRADEMARK = "CVE® is a registered trademark of The MITRE Corporation."
DISCLAIMER = (
    "SecBrief aggregates vendor-published information. "
    "Always confirm against the linked vendor source before acting."
)
# (name, what SecBrief uses it for, the provider's own terms/licence or home page)
ABOUT_SOURCES: tuple[tuple[str, str, str, str], ...] = (
    (
        "CVE.org (CVE Program)",
        "Canonical CVE records: description, CNA, CVSS, references",
        "Terms of use",
        "https://www.cve.org/Legal/TermsOfUse",
    ),
    (
        "NVD (NIST)",
        "NVD CVSS scores and CWE ids; the local copy of the NVD CVE list that search reads",
        "Terms of use",
        "https://nvd.nist.gov/developers/terms-of-use",
    ),
    (
        "Microsoft MSRC",
        "Windows affected products, KBs, mitigations, workarounds, FAQ",
        "Security Update Guide",
        "https://msrc.microsoft.com/update-guide",
    ),
    (
        "CISA KEV",
        "Known Exploited Vulnerabilities catalogue",
        "Catalogue",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ),
    (
        "FIRST EPSS",
        "Exploit Prediction Scoring System scores",
        "About EPSS",
        "https://www.first.org/epss/",
    ),
    (
        "endoflife.date",
        "Operating system lifecycle dates",
        "API documentation",
        "https://endoflife.date/docs/api",
    ),
    (
        "Debian Security Tracker",
        "Debian and Raspberry Pi OS status and fixed versions",
        "Security Tracker",
        "https://security-tracker.debian.org/tracker/",
    ),
    (
        "Ubuntu Security",
        "Ubuntu status and fixed versions",
        "Ubuntu CVE tracker",
        "https://ubuntu.com/security/cves",
    ),
    (
        "Red Hat Security Data",
        "RHEL status, advisories and fixed packages",
        "Security data",
        "https://access.redhat.com/security/data",
    ),
    (
        "SUSE Security",
        "SLES and openSUSE Leap status and fixes (CSAF VEX)",
        "SUSE security",
        "https://www.suse.com/support/security/",
    ),
    (
        "VMware Photon OS",
        "Photon OS status and fixed versions (OpenVEX)",
        "Security advisories",
        "https://github.com/vmware/photon/wiki/Security-Advisories",
    ),
    (
        "Alpine Linux",
        "Alpine security database (fixed versions)",
        "secdb",
        "https://secdb.alpinelinux.org/",
    ),
    (
        "Amazon Linux",
        "Amazon Linux security advisories (ALAS)",
        "Security Center",
        "https://alas.aws.amazon.com/",
    ),
)


@router.get("/sources", response_class=HTMLResponse)
async def sources_page(request: Request) -> Response:
    now = datetime.now(UTC)
    minutes = request.app.state.settings.news_poll_minutes
    rows = await asyncio.to_thread(sources.collect, request.app.state.engine, minutes, now)
    ctx = {
        "now": now,
        "per_cve": [r for r in rows if r.kind == "source"],
        "datasets": [r for r in rows if r.kind == "dataset"],
        "feeds": [r for r in rows if r.kind == "feed"],
        "attention": sum(r.needs_attention for r in rows),
    }
    return request.app.state.templates.TemplateResponse(request, "sources.html", ctx)  # type: ignore[no-any-return]


@router.get("/api/v1/sources/status")
async def sources_status(request: Request) -> dict[str, Any]:
    now = datetime.now(UTC)
    minutes = request.app.state.settings.news_poll_minutes
    rows = await asyncio.to_thread(sources.collect, request.app.state.engine, minutes, now)
    return sources.as_json(rows, now)


@router.get("/about", response_class=HTMLResponse)
def about(request: Request) -> Response:
    ctx = {
        "sources": ABOUT_SOURCES,
        "nvd_notice": NVD_NOTICE,
        "nvd_copy": NVD_COPY,
        "cve_trademark": CVE_TRADEMARK,
        "disclaimer": DISCLAIMER,
    }
    return request.app.state.templates.TemplateResponse(request, "about.html", ctx)  # type: ignore[no-any-return]
