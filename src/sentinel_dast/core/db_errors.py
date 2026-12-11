"""
Database error signature table and DBMS fingerprinting from live behaviour.

Error-based detection has two jobs and the old scanner conflated them:

  1. Recognise a *new* error that only appeared because of the payload. The
     baseline gate lives in ``proof.regex_proof``; this module supplies the
     signatures and, crucially, the normaliser that strips the reflected payload
     out so a quoted vector cannot match itself.

  2. Fingerprint the DBMS from how the engine words its errors, so the scanner
     sends the right dialect next instead of guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Per-DBMS signatures. Kept narrow: a generic "error" token matches every page.
ERROR_SIGNATURES: dict[str, tuple[str, ...]] = {
    "mysql": (
        r"SQL syntax.*?MySQL",
        r"Warning.*?\Wmysqli?_",
        r"MySQLSyntaxErrorException",
        r"check the manual that (?:corresponds to|fits) your (?:MySQL|MariaDB) server version",
        r"MySqlException",
        r"com\.mysql\.jdbc",
        r"org\.mariadb",
        r"Unknown column '.*' in 'field list'",
        r"XPATH syntax error",
        r"Duplicate entry '.*' for key",
        r"Malformed GTID set specification",
        r"Invalid JSON text",
    ),
    "postgresql": (
        r"PostgreSQL.*?ERROR",
        r"Warning.*?\Wpg_",
        r"valid PostgreSQL result",
        r"PG::SyntaxError",
        r"org\.postgresql\.util\.PSQLException",
        r"ERROR:\s+syntax error at or near",
        r"ERROR:\s+unterminated quoted string",
        r"invalid input syntax for (?:type )?integer",
        r"invalid input syntax for type",
        r"Query failed: ERROR:",
    ),
    "mssql": (
        r"Driver.*? SQL[\-\_]?Server",
        r"OLE DB.*? SQL Server",
        r"\bSQL Server\b",
        r"Unclosed quotation mark after the character string",
        r"Microsoft OLE DB Provider for ODBC Drivers",
        r"SqlException",
        r"System\.Data\.SqlClient",
        r"Conversion failed when converting",
        r"Incorrect syntax near",
        r"mssql-jdbc",
    ),
    "oracle": (
        r"\bORA-\d{4,5}",
        r"Oracle error",
        r"Oracle.*?Driver",
        r"quoted string not properly terminated",
        r"OracleException",
        r"oracle\.jdbc",
    ),
    "sqlite": (
        r"SQLite/JDBCDriver",
        r"SQLite\.Exception",
        r"System\.Data\.SQLite\.SQLiteException",
        r"sqlite3?\.OperationalError",
        r"unrecognized token:",
        r"sqlite_error",
        r"near \".*\": syntax error",
    ),
    "mongodb": (
        r"MongoServerError",
        r"MongoError",
        r"E11000 duplicate key error",
        r"Failed to parse (?:query|object)",
        r"Cast to ObjectId failed",
    ),
    "db2": (r"\bDB2 SQL error", r"SQLCODE[=:]", r"com\.ibm\.db2"),
    "informix": (r"com\.informix\.jdbc", r"Informix ODBC Driver"),
    "generic": (
        r"SQLSTATE\[\w+\]",
        r"java\.sql\.SQLException",
        r"javax\.persistence\.PersistenceException",
        r"syntax error at or near",
        r"You have an error in your SQL syntax",
    ),
}

# Wording that only a *parsed and failed* statement produces. Used to confirm a
# UNION column-count ladder where the signature must not be the payload itself.
COLUMN_ERROR_HINTS: tuple[str, ...] = (
    "different number of columns",
    "different number of result columns",
    "each union query must have the same number of columns",
    "all queries combined using a union",
    "has no destination for result data",
    "only one expression can be specified",
    "operand should contain",
    "used SELECT statements with a different number of columns",
    "column count doesn't match",
    "UNION query must have equal number of columns",
)

_QUOTE_RE = re.compile(r"""["'`]""")
_WS_RE = re.compile(r"\s+")
_TAG_RE = re.compile(r"<[^>]{0,200}>")


def normalise(text: str) -> str:
    """Collapse whitespace and drop quote/angle noise so refelected payloads normalise stably."""
    text = _TAG_RE.sub(" ", text or "")
    text = _QUOTE_RE.sub("'", text)
    return _WS_RE.sub(" ", text).strip().lower()


@dataclass(frozen=True)
class ErrorHit:
    dbms: str
    signature: str
    match: str


def find_db_error(body: str, *, baseline_body: str = "") -> ErrorHit | None:
    """
    Return the first DB error signature present in ``body`` but absent from ``baseline_body``.

    The baseline gate matters: error pages often embed a stack-trace footer on every
    response, and a reflected vector can itself contain the word "SQL syntax".
    """
    if not body:
        return None
    target = normalise(body)
    baseline = normalise(baseline_body)

    for dbms, signatures in ERROR_SIGNATURES.items():
        for signature in signatures:
            match = re.search(signature, target, re.IGNORECASE)
            if not match:
                continue
            if baseline and re.search(signature, baseline, re.IGNORECASE):
                continue
            return ErrorHit(dbms=dbms, signature=signature, match=match.group(0)[:200])
    return None


def has_column_error(body: str, *, baseline_body: str = "") -> bool:
    """True when the response shows a UNION arity mismatch the baseline lacked."""
    target = normalise(body)
    baseline = normalise(baseline_body)
    for hint in COLUMN_ERROR_HINTS:
        needle = hint.lower()
        if needle in target and needle not in baseline:
            return True
    # Fall back to a generic SQL error, which is what most engines print for arity.
    return find_db_error(body, baseline_body=baseline_body) is not None


def signature_list() -> list[tuple[str, str]]:
    """Flat (dbms, signature) pairs, for evidence and diagnostics."""
    return [(dbms, signature) for dbms, signatures in ERROR_SIGNATURES.items() for signature in signatures]


__all__ = [
    "COLUMN_ERROR_HINTS",
    "ERROR_SIGNATURES",
    "ErrorHit",
    "find_db_error",
    "has_column_error",
    "normalise",
    "signature_list",
]
