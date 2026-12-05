"""Single source of the SENTINEL version shown in reports, the API and the CLI banner."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("sentinel-dast")
except PackageNotFoundError:  # running from a source checkout
    __version__ = "6.1.0"
