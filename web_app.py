"""
SENTINEL - Web UI Entry Point
Thin wrapper that delegates to sentinel_dast.web package.
"""

import sys
from pathlib import Path

# Make the sentinel_dast package (src layout) importable
sys.path.insert(0, str(Path(__file__).parent / "src"))

from sentinel_dast.web.app import app  # noqa: E402, F401

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
