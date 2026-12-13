"""Process-wide dashboard state shared by the routers and background tasks."""

from typing import Any

from .scan_manager import ScanManager

scan_manager = ScanManager()

# In-memory live status map for running/completed autonomous playbooks
playbook_runs: dict[str, dict[str, Any]] = {}
