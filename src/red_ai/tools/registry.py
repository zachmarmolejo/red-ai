"""Tool registry for managing available tools."""

from __future__ import annotations

import logging
from typing import Any, Protocol, runtime_checkable

from red_ai.providers.base import ToolDefinition

logger = logging.getLogger(__name__)


@runtime_checkable
class Tool(Protocol):
    """Protocol that all tools must implement."""

    @property
    def name(self) -> str:
        """Unique tool name."""
        ...

    @property
    def description(self) -> str:
        """Human-readable tool description."""
        ...

    @property
    def parameters(self) -> dict[str, Any]:
        """JSON Schema for tool parameters."""
        ...

    async def execute(self, **kwargs: Any) -> Any:
        """Execute the tool with given arguments."""
        ...


class ToolRegistry:
    """Registry for managing and looking up tools."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """Register a tool instance."""
        self._tools[tool.name] = tool
        logger.debug("Registered tool: %s", tool.name)

    def get(self, name: str) -> Tool | None:
        """Get a tool by name."""
        return self._tools.get(name)

    def get_definition(self, name: str) -> ToolDefinition | None:
        """Get a tool definition by name."""
        tool = self._tools.get(name)
        if tool is None:
            return None
        return ToolDefinition(
            name=tool.name,
            description=tool.description,
            parameters=tool.parameters,
        )

    def get_definitions(self) -> list[ToolDefinition]:
        """Get definitions for all registered tools."""
        return [
            ToolDefinition(
                name=tool.name,
                description=tool.description,
                parameters=tool.parameters,
            )
            for tool in self._tools.values()
        ]

    def list_tools(self) -> list[str]:
        """List all registered tool names."""
        return list(self._tools.keys())

    def register_defaults(self) -> None:
        """Register all built-in tools."""
        from red_ai.knowledge.cve import CVELookup
        from red_ai.knowledge.mitre import MITRELookup
        from red_ai.tools.nmap import NmapTool
        from red_ai.tools.nuclei import NucleiTool
        from red_ai.tools.osint import OSINTTool
        from red_ai.tools.subdomain import SubdomainTool
        from red_ai.tools.web_recon import WebReconTool

        self.register(NmapTool())
        self.register(SubdomainTool())
        self.register(WebReconTool())
        self.register(OSINTTool())
        self.register(NucleiTool())
        self.register(CVELookup())
        self.register(MITRELookup())
