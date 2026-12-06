#!/usr/bin/env python3
"""Complete recon workflow: reconnaissance -> analysis -> attack paths -> report.

This example demonstrates the full red-ai pipeline:
1. Run reconnaissance against a target
2. Analyze discovered vulnerabilities
3. Generate attack paths
4. Produce a penetration test report

Usage:
    python examples/recon_workflow.py example.com

Requires:
    - ANTHROPIC_API_KEY or OPENAI_API_KEY set in environment
    - Optional: nmap, nuclei installed for active scanning
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from red_ai.agents.attack_path import AttackPathAgent
from red_ai.agents.recon import ReconAgent
from red_ai.agents.report import ReportAgent
from red_ai.agents.vuln_analyst import VulnAnalystAgent
from red_ai.config import ProviderName, load_settings
from red_ai.output.json_export import export_results, merge_results
from red_ai.output.markdown import generate_recon_report
from red_ai.tools.registry import ToolRegistry


def get_provider():  # type: ignore[no-untyped-def]
    """Create the configured LLM provider."""
    settings = load_settings()

    if settings.provider == ProviderName.ANTHROPIC:
        from red_ai.providers.anthropic import AnthropicProvider

        assert settings.anthropic_api_key, "Set ANTHROPIC_API_KEY"
        return AnthropicProvider(
            api_key=settings.anthropic_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )
    else:
        from red_ai.providers.openai import OpenAIProvider

        assert settings.openai_api_key, "Set OPENAI_API_KEY"
        return OpenAIProvider(
            api_key=settings.openai_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )


async def main(target: str) -> None:
    """Run the complete recon-to-report pipeline."""
    provider = get_provider()
    registry = ToolRegistry()
    registry.register_defaults()

    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)

    # Step 1: Reconnaissance
    print(f"\n[1/4] Running reconnaissance on {target}...")
    recon_agent = ReconAgent(provider=provider, tool_registry=registry, verbose=True)
    recon_result = await recon_agent.run(f"Perform comprehensive reconnaissance on: {target}")
    recon_data = recon_result.to_dict()

    export_results(recon_data, output_dir / "recon.json", {"target": target, "phase": "recon"})
    print(f"  Recon complete: {len(recon_result.tool_executions)} tool calls")

    # Step 2: Vulnerability Analysis
    print("\n[2/4] Analyzing vulnerabilities...")
    vuln_agent = VulnAnalystAgent(provider=provider, tool_registry=registry, verbose=True)
    vuln_result = await vuln_agent.run(
        f"Analyze the following reconnaissance data for vulnerabilities:\n{json.dumps(recon_data)}"
    )
    vuln_data = vuln_result.to_dict()

    export_results(vuln_data, output_dir / "vulnerabilities.json", {"phase": "vuln_analysis"})
    print(f"  Analysis complete: {vuln_result.iterations} iterations")

    # Step 3: Attack Path Generation
    print("\n[3/4] Generating attack paths...")
    attack_agent = AttackPathAgent(provider=provider, tool_registry=registry, verbose=True)
    attack_result = await attack_agent.run(
        f"Generate attack paths from this reconnaissance data:\n{json.dumps(recon_data)}"
    )
    attack_data = attack_result.to_dict()

    export_results(attack_data, output_dir / "attack_paths.json", {"phase": "attack_paths"})
    print(f"  Generated attack paths in {attack_result.iterations} iterations")

    # Step 4: Report Generation
    print("\n[4/4] Generating report...")
    report_agent = ReportAgent(provider=provider, verbose=True)

    combined = merge_results(
        {"_type": "recon", **recon_data},
        {"_type": "vulnerabilities", **vuln_data},
        {"_type": "attack_paths", **attack_data},
    )

    report_result = await report_agent.run(
        f"Generate a penetration test report from the following data:\n{json.dumps(combined)}"
    )

    report_path = output_dir / "report.md"
    report_path.write_text(report_result.content)
    print(f"  Report written to {report_path}")

    # Also write a structured recon report
    recon_report_path = output_dir / "recon_report.md"
    recon_report_path.write_text(generate_recon_report(recon_data))
    print(f"  Recon report written to {recon_report_path}")

    print("\nPipeline complete. Results saved to output/")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python examples/recon_workflow.py <target>")
        print("Example: python examples/recon_workflow.py example.com")
        sys.exit(1)

    asyncio.run(main(sys.argv[1]))
