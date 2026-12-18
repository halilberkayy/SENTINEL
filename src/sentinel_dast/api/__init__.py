"""
SENTINEL REST API module
FastAPI-based REST API for the vulnerability scanner.
"""

from .app import app, start_server

__all__ = ["app", "start_server"]
