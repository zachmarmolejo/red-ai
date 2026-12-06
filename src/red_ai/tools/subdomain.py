"""Subdomain enumeration tool."""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

CRT_SH_URL = "https://crt.sh/"


class SubdomainTool:
    """Subdomain discovery via certificate transparency logs and DNS."""

    @property
    def name(self) -> str:
        return "subdomain_enum"

    @property
    def description(self) -> str:
        return (
            "Enumerate subdomains for a given domain using certificate transparency "
            "logs (crt.sh). Returns a deduplicated list of discovered subdomains."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "The target domain (e.g., example.com)",
                },
            },
            "required": ["domain"],
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Enumerate subdomains via crt.sh certificate transparency logs."""
        domain: str = kwargs["domain"]
        subdomains: set[str] = set()

        # Query crt.sh
        try:
            ct_results = await self._query_crt_sh(domain)
            subdomains.update(ct_results)
        except Exception as e:
            logger.warning("crt.sh query failed: %s", e)

        sorted_subs = sorted(subdomains)
        return {
            "domain": domain,
            "subdomains": sorted_subs,
            "count": len(sorted_subs),
            "sources": ["crt.sh"],
        }

    async def _query_crt_sh(self, domain: str) -> set[str]:
        """Query crt.sh for certificate transparency records."""
        subdomains: set[str] = set()

        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                CRT_SH_URL,
                params={"q": f"%.{domain}", "output": "json"},
            )
            response.raise_for_status()

            entries = response.json()
            for entry in entries:
                name_value = entry.get("name_value", "")
                # crt.sh can return multiple names separated by newlines
                for name in name_value.split("\n"):
                    name = name.strip().lower()
                    if name and name.endswith(f".{domain}") or name == domain:
                        # Strip wildcard prefix
                        if name.startswith("*."):
                            name = name[2:]
                        subdomains.add(name)

        return subdomains
