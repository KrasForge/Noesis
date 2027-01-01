"""Shared pure-stdlib helpers for packaged Group B stage facades."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections.abc import Callable
from decimal import Decimal, InvalidOperation
from typing import Any

DECIMAL_PRECISION = 450
MAX_DECIMAL_MAGNITUDE = Decimal("1e100")
MIN_DECIMAL_EXPONENT = -100

Clock = Callable[[], int]


class StageError(ValueError):
    """Structured stage validation or persistence error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def require_text(value: Any, field: str, *, limit: int = 10_000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit or "\x00" in value:
        raise StageError("invalid_input", f"{field} must be nonempty text within {limit} characters")
    return value


def require_decimal(value: Any, field: str = "value") -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (str, int, float, Decimal)):
        raise StageError("invalid_input", f"{field} must be an explicit decimal value")
    try:
        number = value if isinstance(value, Decimal) else Decimal(str(value))
        exponent = number.as_tuple().exponent
        if (
            not number.is_finite()
            or abs(number) > MAX_DECIMAL_MAGNITUDE
            or (isinstance(exponent, int) and exponent < MIN_DECIMAL_EXPONENT)
        ):
            raise InvalidOperation
        return number
    except InvalidOperation:
        raise StageError("invalid_input", f"{field} exceeds finite decimal bounds") from None


def ensure_wal_connection(conn: sqlite3.Connection) -> None:
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
    except sqlite3.OperationalError:
        # In-memory or read-only connections may ignore journal_mode.
        pass


def require_publication_forbidden(value: Any) -> bool:
    if value is True:
        raise StageError("publication_forbidden", "publication_authorized must remain false")
    if value is not None and value is not False:
        raise StageError("invalid_input", "publication_authorized must be false")
    return False
