"""MCP server exposing red-ai tools to Claude Code or any MCP client.

Implements a JSON-RPC stdio server following the Model Context Protocol.
Tools exposed: recon_synthesize, generate_attack_paths, analyze_vulnerabilities,
lookup_cve, lookup_mitre.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any

from red_ai.knowledge.cve import CVELookup
from red_ai.knowledge.mitre import MITRELookup
from red_ai.tools.registry import ToolRegistry

logger = logging.getLogger(__name__)

# MCP protocol constants
JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2024-11-05"

# Tool definitions exposed via MCP
MCP_TOOLS = [
    {
        "name": "recon_synthesize",
        "description": (
            "Run reconnaissance synthesis on a target domain or IP. "
            "Collects subdomain data, web fingerprints, and OSINT."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Target domain or IP"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "generate_attack_paths",
        "description": (
            "Generate prioritized attack paths from recon data. "
            "Analyzes attack surface and maps to ATT&CK techniques."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "recon_data": {
                    "type": "string",
                    "description": "JSON string of reconnaissance data",
                },
            },
            "required": ["recon_data"],
        },
    },
    {
        "name": "analyze_vulnerabilities",
        "description": (
            "Analyze scan results for vulnerabilities. "
            "Correlates with CVE data and severity ratings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_results": {
                    "type": "string",
                    "description": "JSON string of scan results (nmap, nuclei, etc.)",
                },
            },
            "required": ["scan_results"],
        },
    },
    {
        "name": "lookup_cve",
        "description": "Look up CVE details from the NIST NVD. Search by CVE ID or keyword.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "CVE ID (e.g., CVE-2024-1234)"},
                "keyword": {"type": "string", "description": "Search keyword"},
            },
        },
    },
    {
        "name": "lookup_mitre",
        "description": "Look up MITRE ATT&CK techniques by ID, keyword, or tactic.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "technique_id": {
                    "type": "string",
                    "description": "ATT&CK technique ID (e.g., T1059)",
                },
                "keyword": {"type": "string", "description": "Search keyword"},
                "tactic": {"type": "string", "description": "Filter by tactic name"},
            },
        },
    },
]


class MCPServer:
    """MCP JSON-RPC server for red-ai tools."""

    def __init__(self) -> None:
        self.registry = ToolRegistry()
        self.registry.register_defaults()
        self.cve_lookup = CVELookup()
        self.mitre_lookup = MITRELookup()

    async def handle_request(self, request: dict[str, Any]) -> dict[str, Any]:
        """Handle a single JSON-RPC request."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params", {})

        if method == "initialize":
            return self._response(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "red-ai", "version": "0.1.0"},
                },
            )
        elif method == "tools/list":
            return self._response(req_id, {"tools": MCP_TOOLS})
        elif method == "tools/call":
            return await self._handle_tool_call(req_id, params)
        elif method == "notifications/initialized":
            # Client acknowledgment — no response needed
            return {}
        else:
            return self._error(req_id, -32601, f"Method not found: {method}")

    async def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        """Handle a tools/call request."""
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})

        try:
            if tool_name == "lookup_cve":
                result = await self.cve_lookup.execute(**arguments)
            elif tool_name == "lookup_mitre":
                result = await self.mitre_lookup.execute(**arguments)
            elif tool_name == "recon_synthesize":
                result = await self._run_recon(arguments)
            elif tool_name == "generate_attack_paths":
                result = await self._run_attack_paths(arguments)
            elif tool_name == "analyze_vulnerabilities":
                result = await self._run_vuln_analysis(arguments)
            else:
                return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

            content = json.dumps(result, indent=2)
            return self._response(
                req_id,
                {
                    "content": [{"type": "text", "text": content}],
                },
            )
        except Exception as e:
            return self._response(
                req_id,
                {
                    "content": [{"type": "text", "text": f"Error: {e}"}],
                    "isError": True,
                },
            )

    async def _run_recon(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Run recon tools on target."""
        target = arguments["target"]
        results: dict[str, Any] = {"target": target}

        # Subdomain enumeration
        subdomain_tool = self.registry.get("subdomain_enum")
        if subdomain_tool:
            results["subdomains"] = await subdomain_tool.execute(domain=target)

        # Web recon
        web_tool = self.registry.get("web_recon")
        if web_tool:
            results["web"] = await web_tool.execute(url=f"https://{target}")

        # OSINT
        osint_tool = self.registry.get("osint_lookup")
        if osint_tool:
            results["osint"] = await osint_tool.execute(target=target)

        return results

    async def _run_attack_paths(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Generate attack paths from recon data (tool-only, no LLM)."""
        from red_ai.knowledge.ttps import map_services_to_ttps

        recon_data = json.loads(arguments.get("recon_data", "{}"))

        # Extract services from recon data
        services: list[str] = []
        for host in recon_data.get("hosts", []):
            for port in host.get("ports", []):
                svc = port.get("service", "")
                if svc:
                    services.append(svc)

        ttps = map_services_to_ttps(services)
        return {"attack_surface": ttps, "services_analyzed": services}

    async def _run_vuln_analysis(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Analyze scan results for vulnerabilities."""
        scan_results = json.loads(arguments.get("scan_results", "{}"))

        # Correlate with CVE data
        findings = scan_results.get("findings", [])
        enriched: list[dict[str, Any]] = []

        for finding in findings[:10]:  # Limit to avoid rate limiting
            enriched_finding = dict(finding)
            # Try to look up CVE references
            refs = finding.get("reference", [])
            for ref in refs:
                if isinstance(ref, str) and ref.startswith("CVE-"):
                    cve_data = await self.cve_lookup.execute(cve_id=ref)
                    if "cve" in cve_data:
                        enriched_finding["cve_details"] = cve_data["cve"]
                        break
            enriched.append(enriched_finding)

        return {"enriched_findings": enriched, "total": len(enriched)}

    def _response(self, req_id: Any, result: Any) -> dict[str, Any]:
        """Build a JSON-RPC success response."""
        return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}

    def _error(self, req_id: Any, code: int, message: str) -> dict[str, Any]:
        """Build a JSON-RPC error response."""
        return {
            "jsonrpc": JSONRPC_VERSION,
            "id": req_id,
            "error": {"code": code, "message": message},
        }


async def run_server(host: str = "localhost", port: int = 8716) -> None:
    """Run the MCP server over stdio.

    Reads JSON-RPC messages from stdin and writes responses to stdout.
    The host/port parameters are reserved for future SSE transport.
    """
    server = MCPServer()
    reader = asyncio.StreamReader()
    protocol = asyncio.StreamReaderProtocol(reader)
    await asyncio.get_event_loop().connect_read_pipe(lambda: protocol, sys.stdin)

    writer_transport, writer_protocol = await asyncio.get_event_loop().connect_write_pipe(
        asyncio.streams.FlowControlMixin, sys.stdout
    )
    writer = asyncio.StreamWriter(writer_transport, writer_protocol, None, asyncio.get_event_loop())

    while True:
        try:
            line = await reader.readline()
            if not line:
                break

            request = json.loads(line.decode())
            response = await server.handle_request(request)

            if response:  # Skip empty responses (notifications)
                output = json.dumps(response) + "\n"
                writer.write(output.encode())
                await writer.drain()

        except json.JSONDecodeError:
            logger.warning("Invalid JSON received")
        except Exception as e:
            logger.error("Server error: %s", e)
