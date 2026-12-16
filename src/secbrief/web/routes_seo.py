"""`/robots.txt` and `/sitemap.xml`, driven by `SECBRIEF_PUBLIC_URL`.

Without it the site asks to be left out of search engines.
"""

from html import escape  # escapes the XML special characters too; xml.sax would trip Bandit B406

from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse, Response

from secbrief.web.routes_exploited import latest_kev

router = APIRouter()
PAGES = ("/", "/news", "/exploited", "/weekly", "/about")
SITEMAP_CVES = 500  # newest KEV additions; the protocol allows 50,000 URLs


@router.get("/robots.txt", response_class=PlainTextResponse)
def robots(request: Request) -> PlainTextResponse:
    base = request.app.state.settings.public_url
    if not base:
        return PlainTextResponse("User-agent: *\nDisallow: /\n")
    # /search and ?wait= make upstream calls; the JSON API and the redirect are not worth indexing.
    return PlainTextResponse(
        "User-agent: *\nDisallow: /search\nDisallow: /lookup\nDisallow: /api/\n"
        "Disallow: /watchlist\n"
        "Disallow: /*?wait=\n"
        f"\nSitemap: {base}/sitemap.xml\n"
    )


@router.get("/sitemap.xml")
async def sitemap(request: Request) -> Response:
    base = request.app.state.settings.public_url
    paths = list(PAGES)
    if base:
        paths += [f"/cve/{r['cve_id']}" for r in (await latest_kev(request, SITEMAP_CVES))["rows"]]
    urls = "".join(f"<url><loc>{escape(base + p)}</loc></url>" for p in paths) if base else ""
    ns = "http://www.sitemaps.org/schemas/sitemap/0.9"
    body = f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="{ns}">{urls}</urlset>\n'
    return Response(body, media_type="application/xml")
