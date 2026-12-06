"""Tests for the agent loop and agent implementations."""

from __future__ import annotations

import pytest

from red_ai.agents.base import Agent, AgentResult
from red_ai.agents.recon import ReconAgent
from red_ai.agents.attack_path import AttackPathAgent
from red_ai.agents.report import ReportAgent
from red_ai.providers.base import Response, ToolCall
from tests.conftest import MockProvider, MockTool


class TestAgentBase:
    """Tests for the base Agent class."""

    @pytest.mark.asyncio
    async def test_simple_response(self, mock_provider: MockProvider, mock_registry) -> None:  # type: ignore[no-untyped-def]
        """Agent should return content when model responds without tool calls."""
        agent = Agent(provider=mock_provider, tool_registry=mock_registry)
        result = await agent.run("Test task")

        assert isinstance(result, AgentResult)
        assert result.content == "Test result."
        assert result.iterations == 1
        assert len(result.tool_executions) == 0

    @pytest.mark.asyncio
    async def test_tool_use_loop(self, mock_registry) -> None:  # type: ignore[no-untyped-def]
        """Agent should execute tool calls and iterate."""
        provider = MockProvider(
            responses=[
                # First response: model calls a tool
                Response(
                    content="Let me scan that.",
                    tool_calls=[
                        ToolCall(
                            id="call_1",
                            name="nmap_scan",
                            arguments={"target": "192.168.1.1"},
                        )
                    ],
                    stop_reason="tool_use",
                ),
                # Second response: model is done
                Response(
                    content="Scan complete. Found 3 open ports.",
                    stop_reason="end_turn",
                ),
            ]
        )

        agent = Agent(provider=provider, tool_registry=mock_registry)
        result = await agent.run("Scan 192.168.1.1")

        assert result.content == "Scan complete. Found 3 open ports."
        assert result.iterations == 2
        assert len(result.tool_executions) == 1
        assert result.tool_executions[0].tool_name == "nmap_scan"

    @pytest.mark.asyncio
    async def test_max_iterations(self, mock_registry) -> None:  # type: ignore[no-untyped-def]
        """Agent should stop at max_iterations."""
        # Provider always returns tool calls — infinite loop
        responses = [
            Response(
                content="Calling tool...",
                tool_calls=[
                    ToolCall(id=f"call_{i}", name="nmap_scan", arguments={"target": "x"})
                ],
                stop_reason="tool_use",
            )
            for i in range(20)
        ]
        provider = MockProvider(responses=responses)

        agent = Agent(provider=provider, tool_registry=mock_registry)
        agent.max_iterations = 3
        result = await agent.run("Infinite task")

        assert result.iterations == 3
        assert "maximum iterations" in result.content.lower()

    @pytest.mark.asyncio
    async def test_unknown_tool(self, mock_registry) -> None:  # type: ignore[no-untyped-def]
        """Agent should handle unknown tool calls gracefully."""
        provider = MockProvider(
            responses=[
                Response(
                    content="",
                    tool_calls=[
                        ToolCall(id="call_1", name="nonexistent_tool", arguments={})
                    ],
                    stop_reason="tool_use",
                ),
                Response(content="Handled error.", stop_reason="end_turn"),
            ]
        )

        agent = Agent(provider=provider, tool_registry=mock_registry)
        result = await agent.run("Task")

        assert len(result.tool_executions) == 1
        assert not result.tool_executions[0].success

    def test_result_serialization(self) -> None:
        """AgentResult.to_dict() should produce valid JSON-serializable output."""
        result = AgentResult(
            content="Test",
            iterations=1,
            usage={"input_tokens": 100, "output_tokens": 50},
        )
        d = result.to_dict()
        assert d["content"] == "Test"
        assert d["iterations"] == 1
        assert d["usage"]["input_tokens"] == 100


class TestReconAgent:
    """Tests for the ReconAgent."""

    def test_recon_agent_tools(self, mock_registry) -> None:  # type: ignore[no-untyped-def]
        provider = MockProvider()
        agent = ReconAgent(provider=provider, tool_registry=mock_registry)
        tools = agent.get_tools()
        tool_names = [t.name for t in tools]

        assert "nmap_scan" in tool_names
        assert "subdomain_enum" in tool_names
        assert "web_recon" in tool_names

    def test_recon_agent_prompt(self) -> None:
        provider = MockProvider()
        agent = ReconAgent(provider=provider)
        assert agent.prompt_file == "recon_synthesis.md"


class TestAttackPathAgent:
    """Tests for the AttackPathAgent."""

    def test_attack_path_tools(self, mock_registry) -> None:  # type: ignore[no-untyped-def]
        provider = MockProvider()
        agent = AttackPathAgent(provider=provider, tool_registry=mock_registry)
        tools = agent.get_tools()
        tool_names = [t.name for t in tools]

        assert "mitre_lookup" in tool_names
        assert "cve_lookup" in tool_names
        # Should not have recon tools
        assert "nmap_scan" not in tool_names


class TestReportAgent:
    """Tests for the ReportAgent."""

    def test_report_agent_no_tools(self) -> None:
        provider = MockProvider()
        agent = ReportAgent(provider=provider)
        tools = agent.get_tools()
        assert len(tools) == 0
