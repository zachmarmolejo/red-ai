"""Tests for the MCP server."""

from __future__ import annotations

import pytest

from red_ai.mcp.server import MCP_TOOLS, MCPServer


class TestMCPServer:
    """Tests for the MCP server implementation."""

    def test_tools_list_completeness(self) -> None:
        """All expected tools should be defined."""
        tool_names = [t["name"] for t in MCP_TOOLS]
        assert "recon_synthesize" in tool_names
        assert "generate_attack_paths" in tool_names
        assert "analyze_vulnerabilities" in tool_names
        assert "lookup_cve" in tool_names
        assert "lookup_mitre" in tool_names

    def test_tools_have_schemas(self) -> None:
        """Every tool should have a valid input schema."""
        for tool in MCP_TOOLS:
            assert "name" in tool
            assert "description" in tool
            assert "inputSchema" in tool
            schema = tool["inputSchema"]
            assert schema["type"] == "object"
            assert "properties" in schema

    @pytest.mark.asyncio
    async def test_initialize(self) -> None:
        """Server should handle initialize request."""
        server = MCPServer()
        response = await server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {},
            }
        )
        assert response["id"] == 1
        result = response["result"]
        assert "protocolVersion" in result
        assert "capabilities" in result
        assert result["serverInfo"]["name"] == "red-ai"

    @pytest.mark.asyncio
    async def test_tools_list(self) -> None:
        """Server should return tool list."""
        server = MCPServer()
        response = await server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {},
            }
        )
        assert response["id"] == 2
        tools = response["result"]["tools"]
        assert len(tools) == len(MCP_TOOLS)

    @pytest.mark.asyncio
    async def test_unknown_method(self) -> None:
        """Server should return error for unknown methods."""
        server = MCPServer()
        response = await server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "nonexistent/method",
                "params": {},
            }
        )
        assert "error" in response
        assert response["error"]["code"] == -32601

    @pytest.mark.asyncio
    async def test_unknown_tool_call(self) -> None:
        """Server should return error for unknown tool names."""
        server = MCPServer()
        response = await server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        )
        assert "error" in response

    @pytest.mark.asyncio
    async def test_notification_no_response(self) -> None:
        """Notifications should not generate a response."""
        server = MCPServer()
        response = await server.handle_request(
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            }
        )
        assert response == {}
