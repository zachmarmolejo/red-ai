"""Tests for tool implementations."""

from __future__ import annotations

import pytest

from red_ai.tools.nmap import NmapTool
from red_ai.tools.web_recon import WebReconTool

# Sample nmap XML output for testing
NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="router.local" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.24.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class TestNmapTool:
    """Tests for NmapTool."""

    def test_name_and_description(self) -> None:
        tool = NmapTool()
        assert tool.name == "nmap_scan"
        assert "nmap" in tool.description.lower()

    def test_parameters_schema(self) -> None:
        tool = NmapTool()
        params = tool.parameters
        assert params["type"] == "object"
        assert "target" in params["properties"]
        assert "target" in params["required"]

    @pytest.mark.asyncio
    async def test_parse_xml_output(self) -> None:
        tool = NmapTool()
        result = await tool.execute(target="192.168.1.1", xml_output=NMAP_XML)

        assert result["host_count"] == 1
        host = result["hosts"][0]
        assert host["ip"] == "192.168.1.1"
        assert host["hostname"] == "router.local"
        assert len(host["ports"]) == 3

        # Check SSH port
        ssh_port = next(p for p in host["ports"] if p["port"] == 22)
        assert ssh_port["service"] == "ssh"
        assert ssh_port["product"] == "OpenSSH"
        assert ssh_port["version"] == "8.9p1"
        assert ssh_port["state"] == "open"

    @pytest.mark.asyncio
    async def test_parse_invalid_xml(self) -> None:
        tool = NmapTool()
        result = await tool.execute(target="test", xml_output="not xml at all")
        assert "error" in result

    @pytest.mark.asyncio
    async def test_no_auto_execute(self) -> None:
        tool = NmapTool(auto_execute=False)
        result = await tool.execute(target="192.168.1.1")
        assert "command" in result
        assert "nmap" in result["command"]

    def test_build_command_syn(self) -> None:
        tool = NmapTool()
        cmd = tool._build_command("192.168.1.1", "1-1000", "syn")
        assert "-sS" in cmd
        assert "-p 1-1000" in cmd
        assert "192.168.1.1" in cmd

    def test_build_command_version(self) -> None:
        tool = NmapTool()
        cmd = tool._build_command("example.com", "80,443", "version")
        assert "-sV" in cmd
        assert "-p 80,443" in cmd


class TestWebReconTool:
    """Tests for WebReconTool."""

    def test_name_and_description(self) -> None:
        tool = WebReconTool()
        assert tool.name == "web_recon"
        assert "web" in tool.description.lower()

    def test_security_header_analysis(self) -> None:
        tool = WebReconTool()
        headers = {
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        }
        result = tool._analyze_security_headers(headers)
        assert len(result["present"]) == 4
        assert len(result["missing"]) > 0
        assert result["score"] > 0

    def test_security_header_analysis_empty(self) -> None:
        tool = WebReconTool()
        result = tool._analyze_security_headers({})
        assert result["grade"] == "F"
        assert result["score"] == 0.0

    def test_technology_detection(self) -> None:
        tool = WebReconTool()
        headers = {"server": "nginx/1.24.0", "x-powered-by": "PHP/8.2"}
        body = '<html><script src="/wp-content/themes/main.js"></script></html>'
        techs = tool._detect_technologies(headers, body)

        tech_values = [t["value"] for t in techs]
        assert "nginx/1.24.0" in tech_values
        assert "PHP/8.2" in tech_values
        assert "WordPress" in tech_values

    def test_interesting_headers(self) -> None:
        tool = WebReconTool()
        headers = {
            "server": "Apache/2.4",
            "cf-ray": "abc123",
            "content-type": "text/html",  # Not interesting
        }
        result = tool._extract_interesting_headers(headers)
        assert "server" in result
        assert "cf-ray" in result
        assert "content-type" not in result
