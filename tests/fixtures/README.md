# Recorded upstream responses

Real responses recorded 2026-12-12 (CVE.org CVE Services API and NVD API 2.0), unmodified except
`nvd/CVE-2026-120011.json`, which is a single record taken from a multi-record NVD query (counts adjusted).

| Case | CVE |
|---|---|
| Rich record, NVD-analysed | CVE-2021-44228 |
| NVD "Awaiting Analysis" (CNA score only) | CVE-2026-120011 |
| Rejected | CVE-2016-1000014 |
| Not in the CVE List | CVE-2099-99999 |
| CNA `affected[]`, free-text version ranges, CISA-ADP container (GitHub_M), recorded 2026-12-17 | CVE-2026-140097 |
| CNA `affected[]`, version `0` with a `lessThan` list and `defaultStatus` (JetBrains), recorded 2026-12-17 | CVE-2026-136858 |

## KEV and EPSS (recorded 2026-12-12)

- `kev/sample.json`: real CISA KEV catalogue, trimmed to a handful of entries (header fields real, `count` adjusted).
- `epss/sample.csv`: first lines of the real EPSS bulk file (uncompressed; tests gzip it). 
- `epss/CVE-*.json`: real FIRST EPSS API responses (one known CVE, one unknown).

## endoflife.date (recorded 2026-12-12)

`endoflife/*.json`: unmodified responses from `https://endoflife.date/api/v1/products/{slug}` for every product the platform mapping uses.

## NVD keyword search (recorded 2026-12-12, no key)

`nvd/keyword_*.json`: real responses from `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=...&resultsPerPage=200`.
- `keyword_meraki.json`: complete (15 results, ordered oldest first by `published`).
- `keyword_apache_first.json` (`startIndex=0`) and `keyword_apache_tail.json` (`startIndex=4474`, the newest 200 of 4,674): trimmed to 4 records each; `resultsPerPage` adjusted, `totalResults` and `startIndex` are real.
- `keyword_none.json`: a keyword with no matches (`totalResults: 0`).

