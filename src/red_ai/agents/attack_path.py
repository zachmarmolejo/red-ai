"""Attack path generation agent."""

from __future__ import annotations

from typing import TYPE_CHECKING

from red_ai.agents.base import Agent

if TYPE_CHECKING:
    from red_ai.providers.base import ToolDefinition


class AttackPathAgent(Agent):
    """Agent that generates prioritized attack paths from recon data.

    Analyzes reconnaissance data to identify viable attack paths,
    ranks them by feasibility and impact, and maps each step to
    MITRE ATT&CK techniques.
    """

    prompt_file = "attack_path.md"

    def get_tools(self) -> list[ToolDefinition]:
        """Return attack-path-specific tools."""
        tool_names = ["mitre_lookup", "cve_lookup"]
        definitions = []
        for name in tool_names:
            defn = self.tool_registry.get_definition(name)
            if defn is not None:
                definitions.append(defn)
        return definitions
