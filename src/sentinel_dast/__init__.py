"""
SENTINEL — Red Team Platform
Professional security scanning and red team operations for authorized testing.

Developed by: Halil Berkay Şahin
License: SENTINEL Dual-Tier (source-available Core, licensed active tier). See LICENSE.
"""

import datetime as _datetime

if not hasattr(_datetime, "UTC"):
    _datetime.UTC = _datetime.timezone.utc  # Python 3.10

from ._version import __version__  # noqa: E402

__author__ = "Halil Berkay Şahin"
__email__ = "halilberkaysahin@gmail.com"
__license__ = "LicenseRef-SENTINEL-Dual-Tier"

from .core.config import Config
from .core.scanner_engine import ScannerEngine

__all__ = ["ScannerEngine", "Config", "__version__", "__author__", "__email__", "__license__"]
