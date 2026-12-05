"""
Celery tasks for distributed scanning operations.
"""

from sentinel_dast.core.celery_app import generate_report_async, health_check, run_scan_async

__all__ = [
    "run_scan_async",
    "generate_report_async",
    "health_check",
]
