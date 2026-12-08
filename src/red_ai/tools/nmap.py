"""Nmap wrapper and result parser."""

from __future__ import annotations

import asyncio
import logging
import shutil
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class PortInfo:
    """Information about an open port."""

    port: int
    protocol: str
    state: str
    service: str = ""
    version: str = ""
    product: str = ""


@dataclass
class HostInfo:
    """Information about a scanned host."""

    ip: str
    hostname: str = ""
    state: str = "up"
    ports: list[PortInfo] = field(default_factory=list)
    os_matches: list[str] = field(default_factory=list)


class NmapTool:
    """Nmap scanning tool — wraps the nmap CLI.

    By default, formats commands for the user to review. Only executes
    scans directly when explicitly enabled via auto_execute.
    """

    def __init__(self, auto_execute: bool = False) -> None:
        self.auto_execute = auto_execute

    @property
    def name(self) -> str:
        return "nmap_scan"

    @property
    def description(self) -> str:
        return (
            "Run an nmap scan against a target. Returns structured port/service data. "
            "Supports TCP SYN, version detection, and OS fingerprinting scans."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target IP, hostname, or CIDR range",
                },
                "ports": {
                    "type": "string",
                    "description": "Port specification (e.g., '80,443', '1-1000', '-')",
                    "default": "1-1000",
                },
                "scan_type": {
                    "type": "string",
                    "enum": ["syn", "connect", "version", "os"],
                    "description": ("Scan type: syn, connect, version, or os"),
                    "default": "version",
                },
                "xml_output": {
                    "type": "string",
                    "description": "Raw nmap XML output to parse instead of running a scan",
                },
            },
            "required": ["target"],
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Execute nmap scan or parse provided XML output."""
        xml_output = kwargs.get("xml_output")
        if xml_output:
            return self._parse_results(xml_output)

        target: str = kwargs["target"]
        ports: str = kwargs.get("ports", "1-1000")
        scan_type: str = kwargs.get("scan_type", "version")

        cmd = self._build_command(target, ports, scan_type)

        if not self.auto_execute:
            return {
                "command": cmd,
                "note": (
                    "Nmap command prepared. Set auto_execute=True "
                    "or run manually and provide XML output."
                ),
            }

        if not shutil.which("nmap"):
            return {"error": "nmap not found in PATH"}

        return await self._run_scan(cmd)

    def _build_command(self, target: str, ports: str, scan_type: str) -> str:
        """Build the nmap command string."""
        flags = {
            "syn": "-sS",
            "connect": "-sT",
            "version": "-sV",
            "os": "-O",
        }
        scan_flag = flags.get(scan_type, "-sV")
        return f"nmap {scan_flag} -p {ports} -oX - {target}"

    async def _run_scan(self, cmd: str) -> dict[str, Any]:
        """Execute nmap and parse results."""
        try:
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await proc.communicate()

            if proc.returncode != 0:
                return {"error": f"nmap failed: {stderr.decode()}"}

            return self._parse_results(stdout.decode())
        except Exception as e:
            return {"error": f"Scan execution failed: {e}"}

    def _parse_results(self, xml_data: str) -> dict[str, Any]:
        """Parse nmap XML output into structured data."""
        try:
            root = ET.fromstring(xml_data)
        except ET.ParseError as e:
            return {"error": f"Failed to parse nmap XML: {e}"}

        hosts: list[dict[str, Any]] = []

        for host_elem in root.findall(".//host"):
            host = HostInfo(ip="")

            # Get address
            addr = host_elem.find("address")
            if addr is not None:
                host.ip = addr.get("addr", "")

            # Get hostname
            hostname_elem = host_elem.find(".//hostname")
            if hostname_elem is not None:
                host.hostname = hostname_elem.get("name", "")

            # Get status
            status = host_elem.find("status")
            if status is not None:
                host.state = status.get("state", "unknown")

            # Get ports
            for port_elem in host_elem.findall(".//port"):
                state_elem = port_elem.find("state")
                service_elem = port_elem.find("service")

                st = state_elem
                sv = service_elem
                port = PortInfo(
                    port=int(port_elem.get("portid", "0")),
                    protocol=port_elem.get("protocol", "tcp"),
                    state=(st.get("state", "unknown") if st is not None else "unknown"),
                    service=(sv.get("name", "") if sv is not None else ""),
                    product=(sv.get("product", "") if sv is not None else ""),
                    version=(sv.get("version", "") if sv is not None else ""),
                )
                host.ports.append(port)

            # Get OS matches
            for osmatch in host_elem.findall(".//osmatch"):
                os_name = osmatch.get("name", "")
                if os_name:
                    host.os_matches.append(os_name)

            hosts.append(
                {
                    "ip": host.ip,
                    "hostname": host.hostname,
                    "state": host.state,
                    "ports": [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "state": p.state,
                            "service": p.service,
                            "product": p.product,
                            "version": p.version,
                        }
                        for p in host.ports
                    ],
                    "os_matches": host.os_matches,
                }
            )

        return {"hosts": hosts, "host_count": len(hosts)}
