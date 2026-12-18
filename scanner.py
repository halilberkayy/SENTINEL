#!/usr/bin/env python3
"""
SENTINEL — Red Team & Blue Team Security Platform
Thin wrapper that delegates to sentinel_dast.cli package.

Developed by: Halil Berkay Sahin
License: Apache-2.0
"""

import sys
from pathlib import Path

# Make the sentinel_dast package (src layout) importable
sys.path.insert(0, str(Path(__file__).parent / "src"))

from sentinel_dast.cli.commands import main

if __name__ == "__main__":
    main()
