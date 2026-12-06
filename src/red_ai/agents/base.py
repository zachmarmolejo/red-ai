"""Base agent class with agentic tool-use loop."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rich.console import Console

from red_ai.providers.base import Message, Provider, Response, ToolCall, ToolDefinition
from red_ai.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)
console = Console()

PROMPTS_DIR = Path(__file__).parent.parent.parent.parent / "prompts"


@dataclass
class ToolExecution:
    """Record of a single tool execution."""

    tool_name: str
    arguments: dict[str, Any]
    result: str
    success: bool = True


@dataclass
class AgentResult:
    """Result from an agent run."""

    content: str
    tool_executions: list[ToolExecution] = field(default_factory=list)
    iterations: int = 0
    usage: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize result to dictionary."""
        return {
            "content": self.content,
            "tool_executions": [
                {
                    "tool": te.tool_name,
                    "arguments": te.arguments,
                    "result": te.result,
                    "success": te.success,
                }
                for te in self.tool_executions
            ],
            "iterations": self.iterations,
            "usage": self.usage,
        }


class Agent:
    """Base agent with agentic tool-use loop.

    Subclasses set `prompt_file` and optionally override `get_tools()`
    to control which tools are available.
    """

    prompt_file: str = ""
    max_iterations: int = 15

    def __init__(
        self,
        provider: Provider,
        tool_registry: ToolRegistry | None = None,
        verbose: bool = False,
    ) -> None:
        self.provider = provider
        self.tool_registry = tool_registry or ToolRegistry()
        self.verbose = verbose
        self._system_prompt: str | None = None

    @property
    def system_prompt(self) -> str:
        """Load the system prompt from the prompts directory."""
        if self._system_prompt is None:
            if self.prompt_file:
                prompt_path = PROMPTS_DIR / self.prompt_file
                if prompt_path.is_file():
                    self._system_prompt = prompt_path.read_text()
                else:
                    self._system_prompt = "You are a helpful security analysis assistant."
            else:
                self._system_prompt = "You are a helpful security analysis assistant."
        return self._system_prompt

    def get_tools(self) -> list[ToolDefinition]:
        """Return tool definitions available to this agent."""
        return self.tool_registry.get_definitions()

    async def execute_tool(self, tool_call: ToolCall) -> str:
        """Execute a tool call and return the result as a string."""
        tool = self.tool_registry.get(tool_call.name)
        if tool is None:
            return json.dumps({"error": f"Unknown tool: {tool_call.name}"})

        try:
            result = await tool.execute(**tool_call.arguments)
            return json.dumps(result) if isinstance(result, (dict, list)) else str(result)
        except Exception as e:
            logger.error("Tool execution error: %s", e)
            return json.dumps({"error": str(e)})

    async def run(self, task: str) -> AgentResult:
        """Run the agentic loop: send message, execute tools, iterate.

        Args:
            task: The user's task description.

        Returns:
            AgentResult with final content, tool executions, and metadata.
        """
        messages: list[Message] = [Message(role="user", content=task)]
        tools = self.get_tools()
        all_executions: list[ToolExecution] = []
        total_usage: dict[str, int] = {"input_tokens": 0, "output_tokens": 0}

        for iteration in range(1, self.max_iterations + 1):
            if self.verbose:
                console.print(f"  [dim]Iteration {iteration}/{self.max_iterations}[/dim]")

            response: Response = await self.provider.complete(
                messages=messages,
                tools=tools if tools else None,
                system=self.system_prompt,
            )

            # Accumulate usage
            for key in total_usage:
                total_usage[key] += response.usage.get(key, 0)

            if not response.has_tool_calls:
                # Model is done — return final response
                return AgentResult(
                    content=response.content,
                    tool_executions=all_executions,
                    iterations=iteration,
                    usage=total_usage,
                )

            # Add assistant message with tool calls
            messages.append(
                Message(
                    role="assistant",
                    content=response.content,
                    tool_calls=response.tool_calls,
                )
            )

            # Execute each tool call
            for tool_call in response.tool_calls:
                if self.verbose:
                    console.print(f"    [cyan]Tool:[/cyan] {tool_call.name}({tool_call.arguments})")

                result_str = await self.execute_tool(tool_call)
                success = "error" not in result_str.lower()

                all_executions.append(
                    ToolExecution(
                        tool_name=tool_call.name,
                        arguments=tool_call.arguments,
                        result=result_str,
                        success=success,
                    )
                )

                # Add tool result message
                messages.append(
                    Message(
                        role="tool",
                        content=result_str,
                        tool_call_id=tool_call.id,
                        name=tool_call.name,
                    )
                )

        # Hit max iterations
        return AgentResult(
            content="Agent reached maximum iterations without completing.",
            tool_executions=all_executions,
            iterations=self.max_iterations,
            usage=total_usage,
        )
