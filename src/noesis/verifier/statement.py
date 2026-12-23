"""Whether one sentence says that a claim is right, or wrong, or neither.

There is no language model here. A sentence *supports* a claim only if it has all of its content words, in the same order,
with nothing of weight between them, the same numbers and years, the same negations, and no "allegedly". It *refutes* a
claim if it agrees in all of that except one thing that turns it around: a negation, an opposite word, or another number of
the same kind. Everything else is ``None``, so a paraphrase is not recognised. The caller can bring one as evidence,
and it is marked as the judgement of the caller.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Literal

from ..kb.text import words

Stance = Literal["supports", "refutes"]
METHOD = "strict-lexical-v1"
_STOP = frozenset(
    """a an the of to in on at for from by with and or as is are was were be been being has have had do does did
it its this that these those there their his her they he she we you i our which who whom whose than then also into over about
der die das den dem des ein eine einer eines einem einen und oder im am zu zum zur von vom mit für auf aus bei ist sind war
waren wird wurde wurden hat haben hatte hatten sich als auch es er sie wir ihr sein seine
percent per cent prozent pct""".split()
)
_NOT = frozenset(
    """not no never none neither nor without cannot nicht kein keine keiner keinen nie niemals ohne isn't aren't
wasn't weren't hasn't haven't hadn't doesn't don't didn't won't can't couldn't wouldn't shouldn't""".split()
)
_DOUBT = frozenset(
    """alleged allegedly reportedly rumour rumor rumoured rumored rumours rumors may might could would should if
whether unless claim claims claimed claiming false falsely wrong wrongly incorrect incorrectly denied denies deny denying
disputed dispute disputes unconfirmed possibly perhaps probably likely unlikely expected expects plan plans planned planning
propose proposed proposes hopes hoped forecast forecasts predicted predicts supposedly purportedly myth hoax nearly almost
angeblich könnte könnten würde würden falls soll sollen sollte vielleicht wohl vermutlich falsch bestreitet bestritt
dementiert dementierte geplant erwartet beinahe fast""".split()
)
_OPPOSITES = (
    ("rise", "fall"),
    ("rose", "fell"),
    ("risen", "fallen"),
    ("increase", "decrease"),
    ("increase", "decline"),
    ("grow", "shrink"),
    ("grew", "shrank"),
    ("up", "down"),
    ("higher", "lower"),
    ("more", "less"),
    ("more", "fewer"),
    ("above", "below"),
    ("gain", "loss"),
    ("win", "lose"),
    ("won", "lost"),
    ("approve", "reject"),
    ("accept", "reject"),
    ("pass", "fail"),
    ("open", "close"),
    ("allow", "ban"),
    ("legal", "illegal"),
    ("true", "untrue"),
    ("guilty", "innocent"),
    ("safe", "unsafe"),
    ("before", "after"),
    ("largest", "smallest"),
    ("highest", "lowest"),
    ("steigen", "fallen"),
    ("stieg", "fiel"),
    ("gestiegen", "gefallen"),
    ("mehr", "weniger"),
    ("höher", "niedriger"),
    ("gewann", "verlor"),
)
_NUMBER = re.compile(
    r"(?<![\w.,])(?P<sign>[-−+])?(?P<cur>[$€£])?\s?"
    r"(?P<num>\d{1,3}(?:[,'\u202f\u00a0 ]\d{3})+(?:\.\d+)?|\d+(?:[.,]\d+)?)"
    r"(?:\s?(?P<scale>thousand|million|billion|trillion|mn|bn|tausend|millionen|milliarden|billionen)\b)?"
    r"\s?(?P<unit>%|percentage points?\b|percent\b|per cent\b|prozent\b|pct\b|[$€£]|"
    r"(?:euros?|dollars?|usd|eur|gbp)\b)?",
    re.IGNORECASE,
)
_SCALE = {
    "thousand": 3,
    "tausend": 3,
    "million": 6,
    "mn": 6,
    "millionen": 6,
    "billion": 9,
    "bn": 9,
    "milliarden": 9,
    "trillion": 12,
    "billionen": 12,
}
_UNIT = {
    "%": "%",
    "percent": "%",
    "per cent": "%",
    "prozent": "%",
    "pct": "%",
    "$": "usd",
    "dollar": "usd",
    "dollars": "usd",
    "usd": "usd",
    "€": "eur",
    "euro": "eur",
    "euros": "eur",
    "eur": "eur",
    "£": "gbp",
    "gbp": "gbp",
    "percentage point": "pp",
    "percentage points": "pp",
}


def stem(word: str) -> str:
    """Just enough that ``acquires`` and ``acquired`` meet."""
    word = re.sub(r"'s?$", "", word)
    for ending in ("ies", "ing", "ed", "es", "s", "e"):
        if word.endswith(ending) and len(word) - len(ending) >= 3 and not word.endswith("ss"):
            return word[: -len(ending)] + ("y" if ending == "ies" else "")
    return word


def stems(text: str) -> list[str]:
    """For the index: content words and numbers."""
    return [stem(word) for word in words(text) if word not in _STOP]


@dataclass(frozen=True)
class Number:
    value: Decimal
    unit: str
    year: bool


def numbers(text: str) -> list[tuple[Number, int, int]]:
    found = []
    for match in _NUMBER.finditer(text):
        raw = re.sub(r"[,'\u202f\u00a0 ](?=\d{3}(?!\d))", "", match["num"]).replace(",", ".")
        try:
            value = Decimal(raw)
        except InvalidOperation:
            continue
        sign, mark = match["sign"], (match["cur"] or match["unit"] or "").casefold()
        if match["scale"]:
            value = value.scaleb(_SCALE[match["scale"].casefold()])
        year = not (mark or sign or match["scale"]) and re.fullmatch(r"(1[5-9]|20|21)\d\d", match["num"]) is not None
        found.append(
            (Number(-value if sign in ("-", "−") else value, _UNIT.get(mark, mark), year), match.start(), match.end())
        )
    return found


@dataclass(frozen=True)
class _Reading:
    order: tuple[str, ...]  # content words, without numbers
    passive: tuple[int, ...]  # places in ``order`` that "by" comes before
    negated: frozenset[str]
    doubt: frozenset[str]
    years: frozenset[Decimal]
    amounts: tuple[Number, ...]
    question: bool


def _read(text: str) -> _Reading:
    found = numbers(text)
    rest, last = [], 0
    for _, start, end in found:
        rest.append(text[last:start])
        last = end
    plain = " ".join([*rest, text[last:]])
    order: list[str] = []
    passive, negated, doubt, pending = list[int](), set[str](), set[str](), 0
    for word in words(plain):
        if word in _NOT:
            pending += 1
        elif word in _DOUBT:
            doubt.add(word)
        elif word in ("by", "von", "durch"):
            passive.append(len(order))
        elif word not in _STOP:
            order.append(stem(word))
            if pending % 2:
                negated.add(order[-1])
            pending = 0
    if pending % 2:  # "did not." at the end belongs to the word before it
        negated.update(order[-1:])
    return _Reading(
        tuple(order),
        tuple(passive),
        frozenset(negated),
        frozenset(doubt),
        frozenset(n.value for n, _, _ in found if n.year),
        tuple(n for n, _, _ in found if not n.year),
        text.rstrip().endswith("?"),
    )


_OPPOSITE: dict[str, set[str]] = {}
for _a, _b in _OPPOSITES:
    _OPPOSITE.setdefault(stem(_a), set()).add(stem(_b))
    _OPPOSITE.setdefault(stem(_b), set()).add(stem(_a))


def kind(sentence: str) -> str | None:
    """Whether a sentence states something that can be checked: ``quantitative``, ``assertion`` or None."""
    read = _read(sentence)
    if read.question or len(read.order) < 3 or not re.search(r"[.!…][\"'”’»)\]]*$", sentence.strip()):
        return None
    return "quantitative" if read.amounts else "assertion"


def coverage(claim: str, sentence: str) -> float:
    """The share of the claim's content words that the sentence has."""
    wanted, there = set(stems(claim)), set(stems(sentence))
    return len(wanted & there) / len(wanted) if wanted else 0.0


def _place(wanted: tuple[str, ...], order: tuple[str, ...]) -> tuple[int, frozenset[str]] | None:
    """Where the words of the claim stand next to each other, and which of them are the opposite there."""
    for start in range(len(order) - len(wanted) + 1):
        turned = set()
        for want, have in zip(wanted, order[start : start + len(wanted)], strict=True):
            if want == have:
                continue
            if have not in _OPPOSITE.get(want, ()):
                break
            turned.add(want)
        else:
            return start, frozenset(turned)
    return None


def assess(claim: str, sentence: str) -> Stance | None:
    want, have = _read(claim), _read(sentence)
    if not want.order or want.question or have.question or have.doubt - want.doubt or want.doubt - have.doubt:
        return None
    if (placed := _place(want.order, have.order)) is None:
        return None
    start, turned = placed
    if {p for p in want.passive if 0 < p < len(want.order)} != {
        p - start for p in have.passive if 0 < p - start < len(want.order)
    }:
        return None  # "A bought B" is not "A was bought by B"
    if want.years != have.years and (want.years or len(have.years) > 1) and not want.years <= have.years:
        return None
    here = {word for word in have.negated if word in want.order or _OPPOSITE.get(word, set()) & set(want.order)}
    flips = len(turned) + len(
        want.negated ^ {w if w in want.order else next(iter(_OPPOSITE[w] & set(want.order))) for w in here}
    )
    other = 0
    for number in want.amounts:
        same = [n for n in have.amounts if n.unit == number.unit]
        if number in same:
            continue
        if len(same) != 1 or sum(n.unit == number.unit for n in want.amounts) != 1:
            return None
        other += 1
    if flips + other == 0:
        return "supports"
    return "refutes" if flips + other == 1 else None
