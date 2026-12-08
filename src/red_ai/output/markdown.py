"""Markdown report generation."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def generate_recon_report(data: dict[str, Any]) -> str:
    """Generate a Markdown recon report from structured data."""
    lines = [
        f"# Reconnaissance Report: {data.get('target', 'Unknown')}",
        f"**Date:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
    ]

    # Host summary
    hosts = data.get("hosts", [])
    if hosts:
        total_ports = sum(len(h.get("ports", [])) for h in hosts)
        lines.append(f"Discovered **{len(hosts)}** host(s) with **{total_ports}** open port(s).")
        lines.append("")

    # Subdomains
    subdomains = data.get("subdomains", {})
    if subdomains.get("subdomains"):
        lines.extend(
            [
                "## Subdomains",
                "",
                f"Found **{subdomains['count']}** subdomain(s):",
                "",
            ]
        )
        for sub in subdomains["subdomains"]:
            lines.append(f"- `{sub}`")
        lines.append("")

    # Ports and services
    if hosts:
        lines.extend(["## Open Ports & Services", ""])
        for host in hosts:
            lines.append(f"### {host.get('ip', 'Unknown')} ({host.get('hostname', '')})")
            lines.append("")
            if host.get("ports"):
                lines.append("| Port | Protocol | Service | Product | Version |")
                lines.append("|------|----------|---------|---------|---------|")
                for port in host["ports"]:
                    lines.append(
                        f"| {port['port']} | {port['protocol']} | {port['service']} "
                        f"| {port.get('product', '')} | {port.get('version', '')} |"
                    )
                lines.append("")

    # Web technologies
    web = data.get("web", {})
    if web.get("technologies"):
        lines.extend(["## Web Technologies", ""])
        for tech in web["technologies"]:
            lines.append(f"- **{tech['value']}** (detected via {tech['source']})")
        lines.append("")

    # Security headers
    security = web.get("security_headers", {})
    if security:
        grade = security.get("grade", "N/A")
        lines.extend(
            [
                "## Security Header Analysis",
                "",
                f"**Grade: {grade}** ({security.get('score', 0)}%)",
                "",
            ]
        )
        if security.get("missing"):
            lines.append("**Missing headers:**")
            for h in security["missing"]:
                lines.append(f"- `{h}`")
            lines.append("")

    # ATT&CK mappings
    ttps = data.get("attack_surface", [])
    if ttps:
        lines.extend(["## MITRE ATT&CK Mappings", ""])
        lines.append("| Technique | Name | Tactic | Source |")
        lines.append("|-----------|------|--------|--------|")
        for ttp in ttps:
            source = ttp.get("source_service", ttp.get("source_technology", ""))
            lines.append(f"| {ttp['id']} | {ttp['name']} | {ttp['tactic']} | {source} |")
        lines.append("")

    return "\n".join(lines)


def generate_vuln_report(data: dict[str, Any]) -> str:
    """Generate a Markdown vulnerability report."""
    lines = [
        "# Vulnerability Report",
        f"**Date:** {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "---",
        "",
    ]

    findings = data.get("findings", [])
    if not findings:
        lines.append("No vulnerabilities found.")
        return "\n".join(lines)

    # Summary
    severity_counts = data.get("severity_counts", {})
    lines.extend(
        [
            "## Summary",
            "",
            f"Total findings: **{len(findings)}**",
            "",
        ]
    )
    for sev, count in sorted(severity_counts.items(), key=lambda x: x[1], reverse=True):
        lines.append(f"- **{sev.upper()}**: {count}")
    lines.append("")

    # Findings by severity
    for severity in ["critical", "high", "medium", "low", "info"]:
        sev_findings = [f for f in findings if f.get("severity", "").lower() == severity]
        if not sev_findings:
            continue

        lines.extend([f"## {severity.upper()} Findings", ""])
        for finding in sev_findings:
            lines.extend(
                [
                    f"### {finding.get('name', 'Unknown')}",
                    "",
                    f"- **Template:** `{finding.get('template_id', '')}`",
                    f"- **URL:** `{finding.get('matched_url', '')}`",
                    f"- **Description:** {finding.get('description', 'N/A')}",
                    "",
                ]
            )

    return "\n".join(lines)
