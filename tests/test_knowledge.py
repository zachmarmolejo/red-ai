"""Tests for knowledge base modules."""

from __future__ import annotations

import pytest

from red_ai.knowledge.ttps import map_services_to_ttps, map_technologies_to_ttps


class TestTTPMapping:
    """Tests for TTP mapping from recon data."""

    def test_map_ssh_service(self) -> None:
        results = map_services_to_ttps(["ssh"])
        ids = [r["id"] for r in results]
        assert "T1021.004" in ids  # Remote Services: SSH
        assert "T1110" in ids  # Brute Force

    def test_map_http_service(self) -> None:
        results = map_services_to_ttps(["http"])
        ids = [r["id"] for r in results]
        assert "T1190" in ids  # Exploit Public-Facing Application

    def test_map_multiple_services(self) -> None:
        results = map_services_to_ttps(["ssh", "http", "smb"])
        ids = [r["id"] for r in results]
        assert "T1021.004" in ids  # SSH
        assert "T1190" in ids  # HTTP
        assert "T1021.002" in ids  # SMB

    def test_deduplication(self) -> None:
        """Services that map to the same technique should be deduplicated."""
        results = map_services_to_ttps(["http", "https"])
        # T1190 appears for both but should only be listed once
        ids = [r["id"] for r in results]
        assert ids.count("T1190") == 1

    def test_unknown_service(self) -> None:
        results = map_services_to_ttps(["unknown_service_xyz"])
        assert len(results) == 0

    def test_map_wordpress(self) -> None:
        results = map_technologies_to_ttps(["WordPress"])
        ids = [r["id"] for r in results]
        assert "T1190" in ids

    def test_source_tracking(self) -> None:
        results = map_services_to_ttps(["ssh"])
        for r in results:
            assert r["source_service"] == "ssh"

    def test_technology_source_tracking(self) -> None:
        results = map_technologies_to_ttps(["WordPress"])
        for r in results:
            assert r["source_technology"] == "WordPress"


class TestCVELookup:
    """Tests for CVE lookup (structure only, no network calls)."""

    def test_cve_tool_interface(self) -> None:
        from red_ai.knowledge.cve import CVELookup

        lookup = CVELookup()
        assert lookup.name == "cve_lookup"
        assert "CVE" in lookup.description
        params = lookup.parameters
        assert "cve_id" in params["properties"]
        assert "keyword" in params["properties"]


class TestMITRELookup:
    """Tests for MITRE lookup (structure only, no network calls)."""

    def test_mitre_tool_interface(self) -> None:
        from red_ai.knowledge.mitre import MITRELookup

        lookup = MITRELookup()
        assert lookup.name == "mitre_lookup"
        assert "MITRE" in lookup.description
        params = lookup.parameters
        assert "technique_id" in params["properties"]
        assert "keyword" in params["properties"]

    @pytest.mark.asyncio
    async def test_missing_params(self) -> None:
        from red_ai.knowledge.mitre import MITRELookup

        lookup = MITRELookup()
        # Manually set techniques to avoid network call
        lookup._techniques = {}
        result = await lookup.execute()
        assert "error" in result
