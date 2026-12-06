"""Structured JSON export for integration with other tools."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def export_results(
    data: dict[str, Any],
    output_path: str | Path,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Export results as structured JSON.

    Args:
        data: The data to export.
        output_path: Destination file path.
        metadata: Optional metadata to include.

    Returns:
        Path to the written file.
    """
    output = Path(output_path)

    envelope: dict[str, Any] = {
        "version": "1.0",
        "tool": "red-ai",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "data": data,
    }

    if metadata:
        envelope["metadata"] = metadata

    output.write_text(json.dumps(envelope, indent=2, default=str))
    return output


def merge_results(*datasets: dict[str, Any]) -> dict[str, Any]:
    """Merge multiple result datasets into a single report structure.

    Useful for combining recon, vulnerability, and attack path data
    into a unified export.
    """
    merged: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sections": {},
    }

    for data in datasets:
        # Use a type hint from the data or the first key as section name
        section_type = data.get("_type", f"section_{len(merged['sections'])}")
        merged["sections"][section_type] = {
            k: v for k, v in data.items() if k != "_type"
        }

    return merged
