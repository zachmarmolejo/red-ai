"""Shared test fixtures."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from red_ai.providers.base import Message, Response, ToolDefinition
from red_ai.tools.registry import ToolRegistry


class MockProvider:
    """Mock LLM provider for testing agent loops."""

    def __init__(self, responses: list[Response] | None = None) -> None:
        self._responses = responses or []
        self._call_count = 0
        self.calls: list[dict[str, Any]] = []

    async def complete(
        self,
        messages: list[Message],
        tools: list[ToolDefinition] | None = None,
        system: str | None = None,
    ) -> Response:
        self.calls.append(
            {
                "messages": messages,
                "tools": tools,
                "system": system,
            }
        )
        if self._call_count < len(self._responses):
            response = self._responses[self._call_count]
            self._call_count += 1
            return response
        return Response(content="Done.", tool_calls=[], stop_reason="end_turn")


class MockTool:
    """Mock tool for testing."""

    def __init__(self, tool_name: str, result: Any = None) -> None:
        self._name = tool_name
        self._result = result or {"status": "ok"}
        self.execute = AsyncMock(return_value=self._result)

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return f"Mock {self._name} tool"

    @property
    def parameters(self) -> dict[str, Any]:
        return {"type": "object", "properties": {}}


@pytest.fixture
def mock_provider() -> MockProvider:
    """Create a mock provider that returns a simple response."""
    return MockProvider([Response(content="Test result.", stop_reason="end_turn")])


@pytest.fixture
def mock_registry() -> ToolRegistry:
    """Create a tool registry with mock tools."""
    registry = ToolRegistry()
    registry.register(MockTool("nmap_scan", {"hosts": []}))
    registry.register(MockTool("subdomain_enum", {"subdomains": [], "count": 0}))
    registry.register(MockTool("web_recon", {"technologies": []}))
    registry.register(MockTool("osint_lookup", {"dns": {}}))
    registry.register(MockTool("mitre_lookup", {"results": []}))
    registry.register(MockTool("cve_lookup", {"results": []}))
    registry.register(MockTool("nuclei_scan", {"findings": []}))
    return registry
