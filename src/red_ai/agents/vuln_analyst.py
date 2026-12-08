"""Vulnerability analysis agent."""

from __future__ import annotations

from typing import TYPE_CHECKING

from red_ai.agents.base import Agent

if TYPE_CHECKING:
    from red_ai.providers.base import ToolDefinition


class VulnAnalystAgent(Agent):
    """Agent that analyzes scan results for vulnerabilities.

    Takes scan output (nmap, nuclei, etc.), correlates with CVE data,
    and produces a structured vulnerability report with severity
    ratings and remediation recommendations.
    """

    prompt_file = "vuln_analysis.md"

    def get_tools(self) -> list[ToolDefinition]:
        """Return vulnerability-analysis-specific tools."""
        tool_names = ["cve_lookup", "mitre_lookup", "nuclei_scan"]
        definitions = []
        for name in tool_names:
            defn = self.tool_registry.get_definition(name)
            if defn is not None:
                definitions.append(defn)
        return definitions
