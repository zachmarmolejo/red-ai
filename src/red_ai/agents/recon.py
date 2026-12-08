"""Recon synthesis agent."""

from __future__ import annotations

from typing import TYPE_CHECKING

from red_ai.agents.base import Agent

if TYPE_CHECKING:
    from red_ai.providers.base import ToolDefinition


class ReconAgent(Agent):
    """Agent that performs reconnaissance synthesis.

    Takes a target, runs available recon tools (nmap, subdomain enum,
    web fingerprinting, OSINT), and synthesizes findings into a
    structured recon report with MITRE ATT&CK mappings.
    """

    prompt_file = "recon_synthesis.md"

    def get_tools(self) -> list[ToolDefinition]:
        """Return recon-specific tools."""
        recon_tools = ["nmap_scan", "subdomain_enum", "web_recon", "osint_lookup", "mitre_lookup"]
        definitions = []
        for name in recon_tools:
            defn = self.tool_registry.get_definition(name)
            if defn is not None:
                definitions.append(defn)
        return definitions
