"""Report generation agent."""

from __future__ import annotations

from typing import TYPE_CHECKING

from red_ai.agents.base import Agent

if TYPE_CHECKING:
    from red_ai.providers.base import ToolDefinition


class ReportAgent(Agent):
    """Agent that generates professional penetration test reports.

    Takes all previous agent outputs (recon, attack paths,
    vulnerability analysis) and produces a comprehensive report
    with executive summary, methodology, findings, and recommendations.
    """

    prompt_file = "report_generation.md"

    def get_tools(self) -> list[ToolDefinition]:
        """Report agent uses no tools — pure synthesis."""
        return []
