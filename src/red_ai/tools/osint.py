"""OSINT data collection tool."""

from __future__ import annotations

import asyncio
import logging
import socket
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class OSINTTool:
    """OSINT data collection: DNS, WHOIS, and Shodan lookups."""

    def __init__(self, shodan_api_key: str | None = None) -> None:
        self.shodan_api_key = shodan_api_key

    @property
    def name(self) -> str:
        return "osint_lookup"

    @property
    def description(self) -> str:
        return (
            "Collect OSINT data for a target: DNS resolution, reverse DNS, "
            "WHOIS-style information, and Shodan data (if API key configured)."
        )

    @property
    def parameters(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target domain or IP address",
                },
                "include_shodan": {
                    "type": "boolean",
                    "description": "Include Shodan lookup (requires API key)",
                    "default": False,
                },
            },
            "required": ["target"],
        }

    async def execute(self, **kwargs: Any) -> Any:
        """Collect OSINT data for the target."""
        target: str = kwargs["target"]
        include_shodan: bool = kwargs.get("include_shodan", False)

        result: dict[str, Any] = {"target": target}

        # DNS resolution
        dns_data = await self._dns_lookup(target)
        result["dns"] = dns_data

        # Shodan lookup (if requested and API key available)
        if include_shodan and self.shodan_api_key:
            ip = dns_data.get("ip", target)
            shodan_data = await self._shodan_lookup(ip)
            result["shodan"] = shodan_data
        elif include_shodan:
            result["shodan"] = {"error": "Shodan API key not configured"}

        return result

    async def _dns_lookup(self, target: str) -> dict[str, Any]:
        """Perform DNS resolution."""
        data: dict[str, Any] = {}

        try:
            # Forward lookup
            loop = asyncio.get_event_loop()
            addrs = await loop.run_in_executor(None, socket.getaddrinfo, target, None)
            ips = list({addr[4][0] for addr in addrs})
            data["ip"] = ips[0] if ips else ""
            data["all_ips"] = ips
        except socket.gaierror:
            data["ip"] = target  # Assume it's already an IP
            data["all_ips"] = [target]

        try:
            # Reverse lookup
            loop = asyncio.get_event_loop()
            hostname, _, _ = await loop.run_in_executor(
                None, socket.gethostbyaddr, data["ip"]
            )
            data["reverse_dns"] = hostname
        except (socket.herror, socket.gaierror, OSError):
            data["reverse_dns"] = None

        return data

    async def _shodan_lookup(self, ip: str) -> dict[str, Any]:
        """Query Shodan API for host information."""
        if not self.shodan_api_key:
            return {"error": "No Shodan API key"}

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                response = await client.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": self.shodan_api_key},
                )
                response.raise_for_status()
                data = response.json()

                return {
                    "ip": data.get("ip_str", ip),
                    "org": data.get("org", ""),
                    "os": data.get("os", ""),
                    "ports": data.get("ports", []),
                    "vulns": data.get("vulns", []),
                    "hostnames": data.get("hostnames", []),
                    "country": data.get("country_name", ""),
                    "city": data.get("city", ""),
                    "isp": data.get("isp", ""),
                }
        except Exception as e:
            return {"error": f"Shodan lookup failed: {e}"}
