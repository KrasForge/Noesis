"""Whether a number holds, given what was published about it (NOESIS-INV-05).

A figure is usable only with its interval, its sample size, its estimator, its unit and the snapshot it is from. If one is
missing there is no verdict, however exact the figure looks.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from ..errors import NoesisError

Verdict = Literal["SUPPORTED", "REFUTED", "ABSTAIN"]
COMPARISONS = ("equals", "above", "below")
REQUIRED = ("value", "low", "high", "level", "n", "estimator", "unit", "snapshot_id")


def stated(value: str) -> tuple[float, float]:
    """The number a claim states, and half of its last digit: "10.6" means 10.55 to 10.65."""
    try:
        number = Decimal(value)
    except (InvalidOperation, TypeError) as error:
        raise NoesisError(
            "invalid_quantity", 'value is a number written as in the claim, for example "10.6"'
        ) from error
    if not number.is_finite():
        raise NoesisError("invalid_quantity", "value is a finite number")
    return float(number), 0.5 * 10.0 ** min(0, int(number.as_tuple().exponent))


def missing(figure: Mapping[str, Any]) -> list[str]:
    """What the figure lacks, or has in a form that means nothing."""
    lacks = [name for name in REQUIRED if figure.get(name) in (None, "")]
    for name in ("value", "low", "high", "level", "n"):
        if name not in lacks and (
            isinstance(figure[name], bool)
            or not isinstance(figure[name], int | float)
            or not math.isfinite(figure[name])
        ):
            lacks.append(name)
    if not lacks:
        if not figure["low"] <= figure["value"] <= figure["high"]:
            lacks.append("interval around the value")
        if not 0 < figure["level"] < 1:
            lacks.append("level between 0 and 1")
        if figure["n"] < 1:
            lacks.append("n of at least 1")
    return lacks


def judge(figure: Mapping[str, Any], comparison: str, value: str) -> tuple[Verdict, str]:
    if comparison not in COMPARISONS:
        raise NoesisError("invalid_quantity", f"comparison is one of {', '.join(COMPARISONS)}")
    number, half = stated(value)
    if lacks := missing(figure):
        return "ABSTAIN", f"the figure has no {', no '.join(lacks)}"
    low, high, room = figure["low"], figure["high"], half + abs(number) * 1e-12
    if comparison == "equals":
        if abs(figure["value"] - number) <= room:
            return "SUPPORTED", "the published estimate rounds to the claimed number"
        if number + room < low or number - room > high:
            return "REFUTED", "the claimed number is outside the published interval"
        return "ABSTAIN", "the claimed number is inside the interval, but it is not the published estimate"
    if (low > number) if comparison == "above" else (high < number):
        return "SUPPORTED", f"the whole interval is {comparison} the claimed number"
    if (high <= number) if comparison == "above" else (low >= number):
        return "REFUTED", f"no part of the interval is {comparison} the claimed number"
    return "ABSTAIN", "the claimed number is inside the interval, so the data do not decide it"
