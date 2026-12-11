"""
Payload data access.

Vectors live in ``sentinel_dast/data/payloads/*.json`` and are read through
``sentinel_dast.core.payload_library``. This package only re-exports the wordlist
manager, which loads from ``wordlists/`` on disk.

The old ``SQLIPayloads`` / ``XSSPayloads`` classes were removed: their lists could not
be updated without a code change, and they had drifted from what the engines send.
"""

from .wordlists import Wordlists

__all__ = ["Wordlists"]
