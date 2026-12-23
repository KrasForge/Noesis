"""Points in time. All are UTC texts of one fixed width, so that comparing texts compares times."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta

from .errors import NoesisError

_DAY = re.compile(r"\d{4}-\d{2}-\d{2}")


def stamp(moment: datetime) -> str:
    aware = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def now() -> str:
    return stamp(datetime.now(UTC))


def parse(value: str, *, end_of_day: bool = False) -> str:
    """An ISO date or time. A time without a zone is UTC. A date is its first moment, or its last one."""
    try:
        if _DAY.fullmatch(value):
            start = datetime.combine(date.fromisoformat(value), time(), UTC)
            return stamp(start + timedelta(days=1, microseconds=-1) if end_of_day else start)
        return stamp(datetime.fromisoformat(value))
    except (TypeError, ValueError, OverflowError) as error:
        raise NoesisError("invalid_time", f"{value!r} is not a date like 2026-06-30 or an ISO time") from error


@dataclass(frozen=True)
class AsOf:
    """What was true at ``valid_at``, as far as it was recorded here by ``recorded_at``."""

    valid_at: str
    recorded_at: str

    @classmethod
    def of(cls, valid_at: str | None = None, recorded_at: str | None = None) -> AsOf:
        """A missing point is now. Neither can lie in the future: nothing is known about it."""
        current = now()
        known = min(parse(recorded_at, end_of_day=True), current) if recorded_at else current
        return cls(min(parse(valid_at, end_of_day=True), current) if valid_at else current, known)

    def sees(self, valid_at: str, recorded_at: str) -> bool:
        return valid_at <= self.valid_at and recorded_at <= self.recorded_at

    def as_dict(self) -> dict[str, str]:
        return {"valid_at": self.valid_at, "recorded_at": self.recorded_at}
