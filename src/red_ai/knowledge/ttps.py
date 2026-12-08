"""TTP mapping from recon data to MITRE ATT&CK techniques."""

from __future__ import annotations

from typing import Any


def _ttp(tid: str, name: str, tactic: str) -> dict[str, str]:
    return {"id": tid, "name": name, "tactic": tactic}


# Mapping of common recon findings to likely ATT&CK techniques
SERVICE_TTP_MAP: dict[str, list[dict[str, str]]] = {
    "ssh": [
        _ttp("T1021.004", "Remote Services: SSH", "lateral-movement"),
        _ttp("T1110", "Brute Force", "credential-access"),
    ],
    "rdp": [
        _ttp("T1021.001", "Remote Services: RDP", "lateral-movement"),
        _ttp("T1110", "Brute Force", "credential-access"),
    ],
    "smb": [
        _ttp(
            "T1021.002",
            "Remote Services: SMB/Windows Admin Shares",
            "lateral-movement",
        ),
        _ttp("T1570", "Lateral Tool Transfer", "lateral-movement"),
    ],
    "http": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp(
            "T1595.002",
            "Active Scanning: Vulnerability Scanning",
            "reconnaissance",
        ),
    ],
    "https": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp(
            "T1595.002",
            "Active Scanning: Vulnerability Scanning",
            "reconnaissance",
        ),
    ],
    "ftp": [
        _ttp("T1078", "Valid Accounts", "initial-access"),
        _ttp("T1110", "Brute Force", "credential-access"),
    ],
    "smtp": [
        _ttp("T1566", "Phishing", "initial-access"),
        _ttp("T1114", "Email Collection", "collection"),
    ],
    "dns": [
        _ttp(
            "T1071.004",
            "Application Layer Protocol: DNS",
            "command-and-control",
        ),
        _ttp("T1568", "Dynamic Resolution", "command-and-control"),
    ],
    "ldap": [
        _ttp("T1087.002", "Account Discovery: Domain Account", "discovery"),
        _ttp(
            "T1069.002",
            "Permission Groups Discovery: Domain Groups",
            "discovery",
        ),
    ],
    "kerberos": [
        _ttp(
            "T1558",
            "Steal or Forge Kerberos Tickets",
            "credential-access",
        ),
        _ttp("T1558.003", "Kerberoasting", "credential-access"),
    ],
    "mysql": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp("T1505", "Server Software Component", "persistence"),
    ],
    "mssql": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp("T1505", "Server Software Component", "persistence"),
    ],
    "vnc": [
        _ttp("T1021.005", "Remote Services: VNC", "lateral-movement"),
    ],
    "winrm": [
        _ttp(
            "T1021.006",
            "Remote Services: Windows Remote Management",
            "lateral-movement",
        ),
    ],
}

# Technology to TTP mapping
TECH_TTP_MAP: dict[str, list[dict[str, str]]] = {
    "WordPress": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp(
            "T1059.007",
            "Command and Scripting Interpreter: JavaScript",
            "execution",
        ),
    ],
    "Apache": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
    ],
    "IIS": [
        _ttp(
            "T1505.003",
            "Server Software Component: Web Shell",
            "persistence",
        ),
    ],
    "Tomcat": [
        _ttp("T1190", "Exploit Public-Facing Application", "initial-access"),
        _ttp(
            "T1505.003",
            "Server Software Component: Web Shell",
            "persistence",
        ),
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


def map_technologies_to_ttps(
    technologies: list[str],
) -> list[dict[str, Any]]:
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
