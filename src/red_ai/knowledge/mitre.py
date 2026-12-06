"""MITRE ATT&CK technique lookup and mapping."""

from __future__ import annotations

import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

ATTACK_API_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


class MITRELookup:
    """MITRE ATT&CK technique lookup.

    Loads the ATT&CK Enterprise matrix and provides technique search,
    details, and procedure examples.
    """

    def __init__(self) -> None:
        self._techniques: dict[str, dict[str, Any]] | None = None

    @property
    def name(self) -> str:
        return "mitre_lookup"

    @property
    def description(self) -> str:
        return (
            "Look up MITRE ATT&CK techniques by ID or keyword. Returns technique "
            "details including tactics, description, detection guidance, and procedure examples."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "technique_id": {
                    "type": "string",
                    "description": "ATT&CK technique ID (e.g., T1059, T1059.001)",
                },
                "keyword": {
                    "type": "string",
                    "description": "Search keyword (e.g., 'credential dumping', 'lateral movement')",
                },
                "tactic": {
                    "type": "string",
                    "description": "Filter by tactic (e.g., 'initial-access', 'execution')",
                },
            },
        }

    async def _load_techniques(self) -> None:
        """Load ATT&CK Enterprise techniques from the MITRE CTI repository."""
        if self._techniques is not None:
            return

        self._techniques = {}
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(ATTACK_API_URL)
                response.raise_for_status()
                data = response.json()

            for obj in data.get("objects", []):
                if obj.get("type") != "attack-pattern":
                    continue

                external_refs = obj.get("external_references", [])
                technique_id = ""
                url = ""
                for ref in external_refs:
                    if ref.get("source_name") == "mitre-attack":
                        technique_id = ref.get("external_id", "")
                        url = ref.get("url", "")
                        break

                if not technique_id:
                    continue

                # Extract tactics from kill chain phases
                tactics = [
                    phase.get("phase_name", "")
                    for phase in obj.get("kill_chain_phases", [])
                    if phase.get("kill_chain_name") == "mitre-attack"
                ]

                self._techniques[technique_id] = {
                    "id": technique_id,
                    "name": obj.get("name", ""),
                    "description": obj.get("description", ""),
                    "tactics": tactics,
                    "url": url,
                    "platforms": obj.get("x_mitre_platforms", []),
                    "detection": obj.get("x_mitre_detection", ""),
                    "deprecated": obj.get("x_mitre_deprecated", False),
                    "revoked": obj.get("revoked", False),
                }

        except Exception as e:
            logger.error("Failed to load MITRE ATT&CK data: %s", e)
            self._techniques = {}

    async def execute(self, **kwargs: Any) -> Any:
        """Look up MITRE ATT&CK techniques."""
        await self._load_techniques()
        assert self._techniques is not None

        technique_id: str | None = kwargs.get("technique_id")
        keyword: str | None = kwargs.get("keyword")
        tactic: str | None = kwargs.get("tactic")

        if technique_id:
            return self._get_technique(technique_id)
        elif keyword:
            return self._search(keyword, tactic)
        elif tactic:
            return self._by_tactic(tactic)
        else:
            return {"error": "Provide technique_id, keyword, or tactic"}

    def _get_technique(self, technique_id: str) -> dict[str, Any]:
        """Get a specific technique by ID."""
        assert self._techniques is not None
        technique = self._techniques.get(technique_id.upper())
        if technique is None:
            return {"error": f"Technique {technique_id} not found"}
        return {"technique": technique}

    def _search(self, keyword: str, tactic: str | None = None) -> dict[str, Any]:
        """Search techniques by keyword."""
        assert self._techniques is not None
        keyword_lower = keyword.lower()
        results = []

        for tech in self._techniques.values():
            if tech.get("deprecated") or tech.get("revoked"):
                continue
            if tactic and tactic not in tech.get("tactics", []):
                continue

            name = tech.get("name", "").lower()
            desc = tech.get("description", "").lower()

            if keyword_lower in name or keyword_lower in desc:
                results.append(
                    {
                        "id": tech["id"],
                        "name": tech["name"],
                        "tactics": tech["tactics"],
                        "url": tech["url"],
                    }
                )

        return {"results": results[:25], "total": len(results)}

    def _by_tactic(self, tactic: str) -> dict[str, Any]:
        """Get all techniques for a tactic."""
        assert self._techniques is not None
        results = []

        for tech in self._techniques.values():
            if tech.get("deprecated") or tech.get("revoked"):
                continue
            if tactic in tech.get("tactics", []):
                results.append(
                    {
                        "id": tech["id"],
                        "name": tech["name"],
                        "tactics": tech["tactics"],
                    }
                )

        return {"tactic": tactic, "techniques": results, "count": len(results)}
