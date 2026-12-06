"""TTP mapping from recon data to MITRE ATT&CK techniques."""

from __future__ import annotations

from typing import Any

# Mapping of common recon findings to likely ATT&CK techniques
SERVICE_TTP_MAP: dict[str, list[dict[str, str]]] = {
    "ssh": [
        {"id": "T1021.004", "name": "Remote Services: SSH", "tactic": "lateral-movement"},
        {"id": "T1110", "name": "Brute Force", "tactic": "credential-access"},
    ],
    "rdp": [
        {"id": "T1021.001", "name": "Remote Services: RDP", "tactic": "lateral-movement"},
        {"id": "T1110", "name": "Brute Force", "tactic": "credential-access"},
    ],
    "smb": [
        {"id": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares", "tactic": "lateral-movement"},
        {"id": "T1570", "name": "Lateral Tool Transfer", "tactic": "lateral-movement"},
    ],
    "http": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1595.002", "name": "Active Scanning: Vulnerability Scanning", "tactic": "reconnaissance"},
    ],
    "https": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1595.002", "name": "Active Scanning: Vulnerability Scanning", "tactic": "reconnaissance"},
    ],
    "ftp": [
        {"id": "T1078", "name": "Valid Accounts", "tactic": "initial-access"},
        {"id": "T1110", "name": "Brute Force", "tactic": "credential-access"},
    ],
    "smtp": [
        {"id": "T1566", "name": "Phishing", "tactic": "initial-access"},
        {"id": "T1114", "name": "Email Collection", "tactic": "collection"},
    ],
    "dns": [
        {"id": "T1071.004", "name": "Application Layer Protocol: DNS", "tactic": "command-and-control"},
        {"id": "T1568", "name": "Dynamic Resolution", "tactic": "command-and-control"},
    ],
    "ldap": [
        {"id": "T1087.002", "name": "Account Discovery: Domain Account", "tactic": "discovery"},
        {"id": "T1069.002", "name": "Permission Groups Discovery: Domain Groups", "tactic": "discovery"},
    ],
    "kerberos": [
        {"id": "T1558", "name": "Steal or Forge Kerberos Tickets", "tactic": "credential-access"},
        {"id": "T1558.003", "name": "Kerberoasting", "tactic": "credential-access"},
    ],
    "mysql": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1505", "name": "Server Software Component", "tactic": "persistence"},
    ],
    "mssql": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1505", "name": "Server Software Component", "tactic": "persistence"},
    ],
    "vnc": [
        {"id": "T1021.005", "name": "Remote Services: VNC", "tactic": "lateral-movement"},
    ],
    "winrm": [
        {"id": "T1021.006", "name": "Remote Services: Windows Remote Management", "tactic": "lateral-movement"},
    ],
}

# Technology to TTP mapping
TECH_TTP_MAP: dict[str, list[dict[str, str]]] = {
    "WordPress": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1059.007", "name": "Command and Scripting Interpreter: JavaScript", "tactic": "execution"},
    ],
    "Apache": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
    ],
    "IIS": [
        {"id": "T1505.003", "name": "Server Software Component: Web Shell", "tactic": "persistence"},
    ],
    "Tomcat": [
        {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "initial-access"},
        {"id": "T1505.003", "name": "Server Software Component: Web Shell", "tactic": "persistence"},
    ],
}


def map_services_to_ttps(services: list[str]) -> list[dict[str, Any]]:
    """Map discovered services to likely ATT&CK techniques.

    Args:
        services: List of service names from port scanning.

    Returns:
        List of technique mappings with context.
    """
    mapped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for service in services:
        service_lower = service.lower()
        ttps = SERVICE_TTP_MAP.get(service_lower, [])
        for ttp in ttps:
            if ttp["id"] not in seen_ids:
                seen_ids.add(ttp["id"])
                mapped.append({**ttp, "source_service": service})

    return mapped


def map_technologies_to_ttps(technologies: list[str]) -> list[dict[str, Any]]:
    """Map detected technologies to likely ATT&CK techniques.

    Args:
        technologies: List of detected technology names.

    Returns:
        List of technique mappings with context.
    """
    mapped: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for tech in technologies:
        ttps = TECH_TTP_MAP.get(tech, [])
        for ttp in ttps:
            if ttp["id"] not in seen_ids:
                seen_ids.add(ttp["id"])
                mapped.append({**ttp, "source_technology": tech})

    return mapped
