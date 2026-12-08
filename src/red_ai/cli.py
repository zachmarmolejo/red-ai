"""CLI entry point for red-ai."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import click
from rich.console import Console
from rich.panel import Panel

from red_ai.config import ProviderName, load_settings

if TYPE_CHECKING:
    from red_ai.providers.base import Provider

console = Console()


def _get_provider() -> Provider:
    """Instantiate the configured LLM provider."""
    settings = load_settings()

    if settings.provider == ProviderName.ANTHROPIC:
        from red_ai.providers.anthropic import AnthropicProvider

        if not settings.anthropic_api_key:
            console.print("[red]Error:[/red] ANTHROPIC_API_KEY not set")
            sys.exit(1)
        return AnthropicProvider(
            api_key=settings.anthropic_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )
    elif settings.provider == ProviderName.OPENAI:
        from red_ai.providers.openai import OpenAIProvider

        if not settings.openai_api_key:
            console.print("[red]Error:[/red] OPENAI_API_KEY not set")
            sys.exit(1)
        return OpenAIProvider(
            api_key=settings.openai_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )
    else:
        console.print(f"[red]Error:[/red] Unknown provider: {settings.provider}")
        sys.exit(1)


@click.group()
@click.version_option(package_name="red-ai")
def main() -> None:
    """red-ai: LLM-powered red team automation framework."""
    pass


@main.command()
@click.argument("target")
@click.option("--output", "-o", type=click.Path(), help="Output file path (JSON)")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def recon(target: str, output: str | None, verbose: bool) -> None:
    """Run recon synthesis on a target."""
    from red_ai.agents.recon import ReconAgent
    from red_ai.tools.registry import ToolRegistry

    console.print(Panel(f"[bold]Recon Synthesis[/bold]\nTarget: {target}"))

    provider = _get_provider()
    registry = ToolRegistry()
    registry.register_defaults()
    agent = ReconAgent(provider=provider, tool_registry=registry, verbose=verbose)

    result = asyncio.run(agent.run(f"Perform reconnaissance on target: {target}"))

    if output:
        Path(output).write_text(json.dumps(result.to_dict(), indent=2))
        console.print(f"[green]Results written to {output}[/green]")
    else:
        console.print_json(json.dumps(result.to_dict(), indent=2))


@main.command("attack-path")
@click.option("--input", "-i", "input_file", required=True, type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Output file path (JSON)")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def attack_path(input_file: str, output: str | None, verbose: bool) -> None:
    """Generate attack paths from recon data."""
    from red_ai.agents.attack_path import AttackPathAgent

    console.print(Panel("[bold]Attack Path Generation[/bold]"))

    recon_data = json.loads(Path(input_file).read_text())
    provider = _get_provider()
    agent = AttackPathAgent(provider=provider, verbose=verbose)

    result = asyncio.run(agent.run(json.dumps(recon_data)))

    if output:
        Path(output).write_text(json.dumps(result.to_dict(), indent=2))
        console.print(f"[green]Results written to {output}[/green]")
    else:
        console.print_json(json.dumps(result.to_dict(), indent=2))


@main.command()
@click.option("--input", "-i", "input_file", required=True, type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Output file path (JSON)")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def analyze(input_file: str, output: str | None, verbose: bool) -> None:
    """Analyze vulnerabilities from scan results."""
    from red_ai.agents.vuln_analyst import VulnAnalystAgent

    console.print(Panel("[bold]Vulnerability Analysis[/bold]"))

    scan_data = json.loads(Path(input_file).read_text())
    provider = _get_provider()
    agent = VulnAnalystAgent(provider=provider, verbose=verbose)

    result = asyncio.run(agent.run(json.dumps(scan_data)))

    if output:
        Path(output).write_text(json.dumps(result.to_dict(), indent=2))
        console.print(f"[green]Results written to {output}[/green]")
    else:
        console.print_json(json.dumps(result.to_dict(), indent=2))


@main.command()
@click.option("--input", "-i", "input_file", required=True, type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), default="report.md", help="Output file (MD)")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output")
def report(input_file: str, output: str, verbose: bool) -> None:
    """Generate a penetration test report."""
    from red_ai.agents.report import ReportAgent

    console.print(Panel("[bold]Report Generation[/bold]"))

    findings_data = json.loads(Path(input_file).read_text())
    provider = _get_provider()
    agent = ReportAgent(provider=provider, verbose=verbose)

    result = asyncio.run(agent.run(json.dumps(findings_data)))

    Path(output).write_text(result.content)
    console.print(f"[green]Report written to {output}[/green]")


@main.command("mcp-server")
@click.option("--host", default="localhost", help="Server host")
@click.option("--port", default=8716, type=int, help="Server port")
def mcp_server(host: str, port: int) -> None:
    """Start the MCP server exposing red-ai tools."""
    from red_ai.mcp.server import run_server

    console.print(Panel(f"[bold]MCP Server[/bold]\nListening on {host}:{port}"))
    asyncio.run(run_server(host=host, port=port))


if __name__ == "__main__":
    main()
