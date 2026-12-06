#!/usr/bin/env python3
"""Example: Generate attack paths from sample reconnaissance data.

Demonstrates how to use the AttackPathAgent with pre-collected recon data.
No active scanning required -- this example works with static data.

Usage:
    python examples/attack_path_example.py

Requires:
    - ANTHROPIC_API_KEY or OPENAI_API_KEY set in environment
"""

from __future__ import annotations

import asyncio
import json

from red_ai.agents.attack_path import AttackPathAgent
from red_ai.config import ProviderName, load_settings
from red_ai.knowledge.ttps import map_services_to_ttps, map_technologies_to_ttps
from red_ai.tools.registry import ToolRegistry

# Sample recon data -- replace with real scan output
SAMPLE_RECON = {
    "target": "demo.example.com",
    "hosts": [
        {
            "ip": "203.0.113.10",
            "hostname": "demo.example.com",
            "state": "up",
            "ports": [
                {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "7.6p1"},
                {"port": 80, "protocol": "tcp", "state": "open", "service": "http", "product": "nginx", "version": "1.14.0"},
                {"port": 443, "protocol": "tcp", "state": "open", "service": "https", "product": "nginx", "version": "1.14.0"},
                {"port": 3306, "protocol": "tcp", "state": "open", "service": "mysql", "product": "MySQL", "version": "5.7.42"},
                {"port": 8080, "protocol": "tcp", "state": "open", "service": "http", "product": "Apache Tomcat", "version": "9.0.30"},
            ],
        }
    ],
    "subdomains": {
        "subdomains": ["demo.example.com", "api.example.com", "staging.example.com", "admin.example.com"],
        "count": 4,
    },
    "web": {
        "technologies": [
            {"source": "header:server", "value": "nginx/1.14.0"},
            {"source": "body", "value": "WordPress"},
            {"source": "header:x-powered-by", "value": "PHP/7.4"},
        ],
        "security_headers": {
            "present": {"x-content-type-options": "nosniff"},
            "missing": ["strict-transport-security", "content-security-policy", "x-frame-options"],
            "score": 11.1,
            "grade": "F",
        },
    },
}


async def main() -> None:
    """Generate attack paths from sample data."""

    # First, do offline TTP mapping (no LLM needed)
    print("=== Offline TTP Mapping ===\n")

    services = [p["service"] for h in SAMPLE_RECON["hosts"] for p in h["ports"]]
    service_ttps = map_services_to_ttps(services)

    technologies = [t["value"] for t in SAMPLE_RECON["web"]["technologies"]]
    tech_ttps = map_technologies_to_ttps(technologies)

    print("Service-based TTPs:")
    for ttp in service_ttps:
        print(f"  {ttp['id']}: {ttp['name']} ({ttp['tactic']}) -- from {ttp['source_service']}")

    print(f"\nTechnology-based TTPs:")
    for ttp in tech_ttps:
        print(f"  {ttp['id']}: {ttp['name']} ({ttp['tactic']}) -- from {ttp['source_technology']}")

    # Now use the LLM agent for deeper analysis
    print("\n=== LLM Attack Path Analysis ===\n")

    settings = load_settings()
    if settings.provider == ProviderName.ANTHROPIC:
        from red_ai.providers.anthropic import AnthropicProvider

        assert settings.anthropic_api_key, "Set ANTHROPIC_API_KEY"
        provider = AnthropicProvider(
            api_key=settings.anthropic_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )
    else:
        from red_ai.providers.openai import OpenAIProvider

        assert settings.openai_api_key, "Set OPENAI_API_KEY"
        provider = OpenAIProvider(
            api_key=settings.openai_api_key,
            model=settings.model,
            max_tokens=settings.max_tokens,
        )

    registry = ToolRegistry()
    registry.register_defaults()

    agent = AttackPathAgent(provider=provider, tool_registry=registry, verbose=True)
    result = await agent.run(
        f"Analyze the following reconnaissance data and generate prioritized attack paths:\n\n"
        f"{json.dumps(SAMPLE_RECON, indent=2)}"
    )

    print("\n--- Attack Path Analysis ---")
    print(result.content)
    print(f"\nIterations: {result.iterations}")
    print(f"Tool calls: {len(result.tool_executions)}")


if __name__ == "__main__":
    asyncio.run(main())
