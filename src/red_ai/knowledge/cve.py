"""CVE lookup and analysis via NVD API."""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class CVELookup:
    """CVE lookup via NIST NVD API."""

    @property
    def name(self) -> str:
        return "cve_lookup"

    @property
    def description(self) -> str:
        return (
            "Look up CVE details from the NIST National Vulnerability Database. "
            "Search by CVE ID or keyword. Returns CVSS scores, description, and references."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier (e.g., CVE-2024-1234)",
                },
                "keyword": {
                    "type": "string",
                    "description": "Search keyword (e.g., 'Apache Log4j')",
                },
                "max_results": {
                    "type": "integer",
                    "description": "Maximum results to return",
                    "default": 10,
                },
            },
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Look up CVE details from NVD."""
        cve_id: str | None = kwargs.get("cve_id")
        keyword: str | None = kwargs.get("keyword")
        max_results: int = kwargs.get("max_results", 10)

        if cve_id:
            return await self._get_cve(cve_id)
        elif keyword:
            return await self._search_cves(keyword, max_results)
        else:
            return {"error": "Provide cve_id or keyword"}

    async def _get_cve(self, cve_id: str) -> dict[str, Any]:
        """Get details for a specific CVE."""
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(
                    NVD_API_URL,
                    params={"cveId": cve_id},
                )
                response.raise_for_status()
                data = response.json()

            vulns = data.get("vulnerabilities", [])
            if not vulns:
                return {"error": f"CVE {cve_id} not found"}

            return {"cve": self._parse_cve(vulns[0].get("cve", {}))}

        except Exception as e:
            return {"error": f"NVD API error: {e}"}

    async def _search_cves(self, keyword: str, max_results: int) -> dict[str, Any]:
        """Search CVEs by keyword."""
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(
                    NVD_API_URL,
                    params={
                        "keywordSearch": keyword,
                        "resultsPerPage": min(max_results, 50),
                    },
                )
                response.raise_for_status()
                data = response.json()

            vulns = data.get("vulnerabilities", [])
            results = [self._parse_cve(v.get("cve", {})) for v in vulns]

            return {
                "results": results,
                "total": data.get("totalResults", len(results)),
            }

        except Exception as e:
            return {"error": f"NVD API error: {e}"}

    def _parse_cve(self, cve: dict[str, Any]) -> dict[str, Any]:
        """Parse a CVE entry from NVD API response."""
        # Extract CVSS score
        metrics = cve.get("metrics", {})
        cvss_v31 = metrics.get("cvssMetricV31", [{}])
        cvss_data = cvss_v31[0].get("cvssData", {}) if cvss_v31 else {}

        # Extract descriptions (English)
        descriptions = cve.get("descriptions", [])
        description = ""
        for desc in descriptions:
            if desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        # Extract references
        references = [
            {"url": ref.get("url", ""), "source": ref.get("source", "")}
            for ref in cve.get("references", [])
        ]

        return {
            "id": cve.get("id", ""),
            "description": description,
            "published": cve.get("published", ""),
            "last_modified": cve.get("lastModified", ""),
            "cvss": {
                "version": cvss_data.get("version", ""),
                "score": cvss_data.get("baseScore", 0),
                "severity": cvss_data.get("baseSeverity", ""),
                "vector": cvss_data.get("vectorString", ""),
            },
            "references": references[:10],
        }
