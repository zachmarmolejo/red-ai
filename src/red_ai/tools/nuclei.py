"""Nuclei vulnerability scanner integration."""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class NucleiFinding:
    """A finding from nuclei scanner."""

    template_id: str
    name: str
    severity: str
    matched_url: str
    description: str = ""
    reference: list[str] | None = None
    tags: list[str] | None = None


class NucleiTool:
    """Nuclei vulnerability scanner wrapper.

    Wraps the nuclei CLI for automated vulnerability scanning.
    Parses JSON output into structured findings.
    """

    def __init__(self, auto_execute: bool = False) -> None:
        self.auto_execute = auto_execute

    @property
    def name(self) -> str:
        return "nuclei_scan"

    @property
    def description(self) -> str:
        return (
            "Run nuclei vulnerability scanner against a target URL. "
            "Returns structured findings with severity, description, and references."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL to scan",
                },
                "templates": {
                    "type": "string",
                    "description": "Specific template tags to use (e.g., 'cve,exposure')",
                },
                "severity": {
                    "type": "string",
                    "enum": ["info", "low", "medium", "high", "critical"],
                    "description": "Minimum severity threshold",
                },
                "json_output": {
                    "type": "string",
                    "description": "Raw nuclei JSON output to parse instead of running a scan",
                },
            },
            "required": ["target"],
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Execute nuclei scan or parse provided output."""
        json_output = kwargs.get("json_output")
        if json_output:
            return self._parse_results(json_output)

        target: str = kwargs["target"]
        templates: str | None = kwargs.get("templates")
        severity: str | None = kwargs.get("severity")

        cmd = self._build_command(target, templates, severity)

        if not self.auto_execute:
            return {
                "command": cmd,
                "note": (
                    "Nuclei command prepared. Set auto_execute=True "
                    "or run manually and provide JSON output."
                ),
            }

        if not shutil.which("nuclei"):
            return {"error": "nuclei not found in PATH"}

        return await self._run_scan(cmd)

    def _build_command(
        self,
        target: str,
        templates: str | None,
        severity: str | None,
    ) -> str:
        """Build the nuclei command string."""
        cmd = f"nuclei -u {target} -jsonl"
        if templates:
            cmd += f" -tags {templates}"
        if severity:
            cmd += f" -severity {severity}"
        return cmd

    async def _run_scan(self, cmd: str) -> dict[str, Any]:
        """Execute nuclei and parse results."""
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()

            if proc.returncode not in (0, 1):  # nuclei returns 1 when findings exist
                return {"error": f"nuclei failed: {stderr.decode()}"}

            return self._parse_results(stdout.decode())
        except Exception as e:
            return {"error": f"Scan execution failed: {e}"}

    def _parse_results(self, output: str) -> dict[str, Any]:
        """Parse nuclei JSONL output into structured findings."""
        findings: list[dict[str, Any]] = []

        for line in output.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                finding = {
                    "template_id": entry.get("template-id", ""),
                    "name": entry.get("info", {}).get("name", ""),
                    "severity": entry.get("info", {}).get("severity", "unknown"),
                    "matched_url": entry.get("matched-at", ""),
                    "description": entry.get("info", {}).get("description", ""),
                    "reference": entry.get("info", {}).get("reference", []),
                    "tags": entry.get("info", {}).get("tags", []),
                }
                findings.append(finding)
            except json.JSONDecodeError:
                logger.warning("Failed to parse nuclei output line: %s", line[:100])

        # Group by severity
        severity_counts: dict[str, int] = {}
        for f in findings:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        return {
            "findings": findings,
            "total": len(findings),
            "severity_counts": severity_counts,
        }
