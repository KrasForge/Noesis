"""How many independent origins stand behind a set of publications (NOESIS-INV-03).

Two publications share an origin if any of this holds:

    same_publisher         one house printed both
    corporate_affiliation  both belong to the same parent ``origin_org`` (d070 / d380)
    same_address           their canonical addresses are equal
    upstream               one names the address of the other, or both name the same one
    attribution            both name the same agency or organisation, or one names the publisher of the other
    near_copy              their texts are nearly the same, or most of one is in the other
    verbatim_passage       the sentence they are cited for is the same, word for word, and long enough not to be chance
    unknown_origin         neither says where it comes from (all unattributed/anonymous sources collapse to <= 1 origin)

Retracted sources (``d010_bibliography`` DOIs, canonical URLs, or doc IDs) are marked in ``retracted`` and
excluded from ``clusters`` / ``effective_origins`` so they can never corroborate a claim.
"""

from __future__ import annotations

import zlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..kb.text import words
from . import attribution, canonical
from .registry import OriginRegistry

if TYPE_CHECKING:
    from ..kb.store import Publication

SHINGLE = 4
NEAR, CONTAINED, PASSAGE = 0.5, 0.6, 12
METHOD = "origin-graph-v1"


@dataclass(frozen=True)
class Origins:
    clusters: tuple[tuple[str, ...], ...]
    links: tuple[Mapping[str, Any], ...]
    retracted: tuple[Mapping[str, Any], ...] = ()

    @property
    def effective(self) -> int:
        return len(self.clusters)

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "method": METHOD,
            "publications": sum(map(len, self.clusters)),
            "effective_origins": self.effective,
            "clusters": [list(one) for one in self.clusters],
            "links": [dict(one) for one in self.links],
        }
        if self.retracted:
            result["retracted"] = [dict(one) for one in self.retracted]
        return result


def shingles(body: str) -> frozenset[int]:
    parts = words(body)
    count = max(1, len(parts) - SHINGLE + 1)
    return frozenset(zlib.crc32(" ".join(parts[i : i + SHINGLE]).encode()) for i in range(count))


def _copied(a: frozenset[int], b: frozenset[int]) -> tuple[str, float] | None:
    common = len(a & b)
    alike, inside = common / len(a | b), common / min(len(a), len(b))
    if alike >= NEAR or (inside >= CONTAINED and min(len(a), len(b)) >= 5):
        return "near_copy", round(max(alike, inside), 3)
    return None


def trace(
    cited: Sequence[Publication],
    bodies: Mapping[str, str],
    quotes: Mapping[str, Iterable[str]],
    lineage: Sequence[Publication] = (),
    *,
    registry: OriginRegistry | None = None,
) -> Origins:
    """Group ``cited``. ``lineage`` are publications between them: not cited, but on the way to an origin.

    ``bodies``: text by document digest. ``quotes``: the cited sentences by publication.
    ``registry``: optional ``OriginRegistry`` supplying ``d010`` retractions and ``d070``/``d380`` affiliations.
    """
    everyone = {one.pub_id: one for one in (*lineage, *cited)}
    retracted_ids: set[str] = set()
    retracted_records: list[dict[str, Any]] = []

    if registry is not None and not registry.empty():
        # First pass: direct retraction matches across cited + lineage publications.
        retracted_urls: set[str] = set()
        for pub_id, one in sorted(everyone.items()):
            notice = registry.match_retraction(one, bodies.get(one.doc_sha256, ""))
            if notice is not None:
                retracted_ids.add(pub_id)
                if one.canonical_url:
                    retracted_urls.add(one.canonical_url)
                if any(c.pub_id == pub_id for c in cited):
                    retracted_records.append({"pub_id": pub_id, **notice.as_dict()})

        # Second pass: propagate retraction along upstream lineage links.
        if retracted_urls:
            changed = True
            while changed:
                changed = False
                for pub_id, one in sorted(everyone.items()):
                    if pub_id in retracted_ids:
                        continue
                    hit_url = next((u for u in one.upstream if u in retracted_urls), None)
                    if hit_url is not None:
                        retracted_ids.add(pub_id)
                        if one.canonical_url:
                            retracted_urls.add(one.canonical_url)
                        if any(c.pub_id == pub_id for c in cited):
                            retracted_records.append(
                                {
                                    "pub_id": pub_id,
                                    "identifier": hit_url,
                                    "kind": "url",
                                    "reason": "upstream_retracted",
                                    "notice_id": None,
                                    "retracted_at": None,
                                    "source_pack": "d010_bibliography",
                                }
                            )
                        changed = True

    active_everyone = {pid: pub for pid, pub in everyone.items() if pid not in retracted_ids}
    parent: dict[str, str] = {}
    links: list[dict[str, Any]] = []

    def root(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def join(a: str, b: str) -> None:
        a, b = sorted((root(a), root(b)))
        parent[b] = a

    first: dict[str, str] = {}

    def meet(one: str, reason: str, key: str) -> None:
        """Everyone who comes to the same key has the same origin."""
        other = first.setdefault(key, one)
        if other != one and root(one) != root(other):
            links.append({"from": one, "to": other, "reason": reason, "detail": key.partition(":")[2]})
        join(one, other)

    for one in sorted(active_everyone.values(), key=lambda p: (p.recorded_at, p.pub_id)):
        named = attribution.names(bodies.get(one.doc_sha256, ""))
        affiliated_org = (
            registry.resolve_origin_org(publisher=one.publisher, canonical_url=one.canonical_url)
            if registry is not None
            else None
        )
        if affiliated_org is not None:
            meet(one.pub_id, "corporate_affiliation", f"org:{affiliated_org}")
        elif not canonical.is_anonymous_publisher(one.publisher):
            assert one.publisher is not None
            meet(one.pub_id, "same_publisher", f"org:{canonical.organisation(one.publisher)}")
        elif not named:
            # Unattributed / anonymous sources (even across distinct random URLs) collapse to <= 1 unknown origin.
            meet(one.pub_id, "unknown_origin", "unknown:")

        for name in sorted(named):
            resolved_attr = registry.resolve_origin_org(publisher=name) if registry is not None else None
            if resolved_attr is not None:
                meet(one.pub_id, "corporate_affiliation", f"org:{resolved_attr}")
            else:
                meet(one.pub_id, "attribution", f"org:{name}")
        if one.canonical_url:
            meet(one.pub_id, "same_address", f"url:{one.canonical_url}")
        for address in one.upstream:
            meet(one.pub_id, "upstream", f"url:{address}")
        for quote in quotes.get(one.pub_id, ()):
            said = words(quote)
            if len(said) >= PASSAGE:
                meet(one.pub_id, "verbatim_passage", f"text:{' '.join(said)[:120]}")

    marks = {
        digest: shingles(bodies[digest])
        for digest in {p.doc_sha256 for p in active_everyone.values()}
        if digest in bodies
    }
    ordered = sorted(active_everyone)
    for i, a in enumerate(ordered):
        for b in ordered[i + 1 :]:
            x, y = active_everyone[a].doc_sha256, active_everyone[b].doc_sha256
            if root(a) != root(b) and x in marks and y in marks and (copied := _copied(marks[x], marks[y])):
                links.append({"from": a, "to": b, "reason": copied[0], "detail": str(copied[1])})
                join(a, b)

    groups: dict[str, list[str]] = {}
    for name in sorted({p.pub_id for p in cited if p.pub_id not in retracted_ids}):
        groups.setdefault(root(name), []).append(name)
    return Origins(
        tuple(tuple(group) for _, group in sorted(groups.items())),
        tuple(links),
        tuple(retracted_records),
    )
