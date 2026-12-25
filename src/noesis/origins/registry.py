"""Retraction notices (d010_bibliography) and corporate-affiliation edges (d070/d380) for INV-03 (NOESIS-3203).

Feeds bibliographic retraction registries (by DOI, canonical URL, or document/publication ID)
and corporate ownership graphs (mapping subsidiary outlets, publishers, hosts, and sponsored
blogs to a canonical ``origin_org``) into ``origins.graph.trace`` and ``verifier.engine``.
"""

from __future__ import annotations

import csv
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import pyarrow.parquet as pq

from ..errors import NoesisError
from . import canonical

if TYPE_CHECKING:
    from ..kb.store import Publication

RetractionKind = Literal["doi", "url", "doc_id"]
EntityKind = Literal["publisher", "host", "outlet"]

_ACTIVE_STATUSES = frozenset({"active", "valid", "reinstated", "resolved_not_retracted"})


@dataclass(frozen=True)
class RetractionNotice:
    """A normalized retraction record from ``d010_bibliography`` or errata feeds."""

    identifier: str
    kind: RetractionKind
    reason: str = "retracted"
    notice_id: str | None = None
    retracted_at: str | None = None
    source_pack: str = "d010_bibliography"

    def as_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "kind": self.kind,
            "reason": self.reason,
            "notice_id": self.notice_id,
            "retracted_at": self.retracted_at,
            "source_pack": self.source_pack,
        }


@dataclass(frozen=True)
class AffiliationEdge:
    """A corporate ownership edge mapping an outlet/publisher/host to a parent ``origin_org``."""

    entity: str
    origin_org: str
    entity_kind: EntityKind = "publisher"
    source_pack: str = "d070_news_media"

    def as_dict(self) -> dict[str, Any]:
        return {
            "entity": self.entity,
            "origin_org": self.origin_org,
            "entity_kind": self.entity_kind,
            "source_pack": self.source_pack,
        }


def _read_records(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".parquet":
        rows: list[dict[str, Any]] = pq.read_table(path).to_pylist()
        return [{str(k): v for k, v in row.items()} for row in rows]
    if suffix == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [{str(k): v for k, v in row.items()} for row in raw if isinstance(row, Mapping)]
        if isinstance(raw, Mapping):
            items = raw.get("records") or raw.get("rows") or raw.get("edges") or raw.get("notices")
            if isinstance(items, list):
                return [{str(k): v for k, v in row.items()} for row in items if isinstance(row, Mapping)]
        raise NoesisError("invalid_registry", f"{path.name} does not contain a JSON list of records")
    if suffix == ".jsonl":
        out: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            item = json.loads(stripped)
            if isinstance(item, Mapping):
                out.append({str(k): v for k, v in item.items()})
        return out
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            return [{str(k): v for k, v in row.items()} for row in csv.DictReader(handle)]
    raise NoesisError("invalid_registry", f"unsupported registry file format: {path.suffix}")


def _normalize_org_id(value: str) -> str:
    text = value.strip()
    if "." in text and " " not in text:
        return text.casefold()
    return canonical.organisation(text)


class OriginRegistry:
    """Registry of bibliographic retractions and corporate publisher-ownership graphs."""

    def __init__(self) -> None:
        self._retracted_dois: dict[str, RetractionNotice] = {}
        self._retracted_urls: dict[str, RetractionNotice] = {}
        self._retracted_doc_ids: dict[str, RetractionNotice] = {}
        self._org_parent: dict[str, str] = {}
        self._host_parent: dict[str, str] = {}
        self._edges: list[AffiliationEdge] = []

    def empty(self) -> bool:
        return not (
            self._retracted_dois
            or self._retracted_urls
            or self._retracted_doc_ids
            or self._org_parent
            or self._host_parent
        )

    @property
    def retraction_count(self) -> int:
        return len(self._retracted_dois) + len(self._retracted_urls) + len(self._retracted_doc_ids)

    @property
    def affiliation_count(self) -> int:
        return len(self._edges)

    def ingest_retractions(
        self,
        records: Iterable[Mapping[str, Any]],
        *,
        source_pack: str = "d010_bibliography",
    ) -> int:
        """Ingest ``d010_bibliography`` retraction/errata records by DOI, canonical URL, or document ID."""
        added = 0
        for rec in records:
            status = str(rec.get("status", "retracted")).strip().casefold()
            if status in _ACTIVE_STATUSES:
                continue
            reason = str(rec.get("reason") or rec.get("retraction_reason") or status or "retracted").strip()
            notice_id = str(rec["notice_id"]).strip() if rec.get("notice_id") else None
            retracted_at = str(rec["retracted_at"]).strip() if rec.get("retracted_at") else None
            pack = str(rec.get("source_pack") or source_pack).strip()

            raw_doi = rec.get("doi") or rec.get("retracted_doi")
            if isinstance(raw_doi, str) and raw_doi.strip():
                norm_doi = canonical.doi(raw_doi)
                if norm_doi is not None:
                    self._retracted_dois[norm_doi] = RetractionNotice(
                        identifier=norm_doi,
                        kind="doi",
                        reason=reason,
                        notice_id=notice_id,
                        retracted_at=retracted_at,
                        source_pack=pack,
                    )
                    added += 1

            raw_url = rec.get("canonical_url") or rec.get("url")
            if isinstance(raw_url, str) and raw_url.strip():
                norm_url = canonical.url(raw_url)
                if norm_url:
                    self._retracted_urls[norm_url] = RetractionNotice(
                        identifier=norm_url,
                        kind="url",
                        reason=reason,
                        notice_id=notice_id,
                        retracted_at=retracted_at,
                        source_pack=pack,
                    )
                    added += 1
                # If the URL embeds a DOI (e.g., https://doi.org/10.xxxx/...), index the DOI too.
                for embedded_doi in canonical.extract_dois(raw_url):
                    self._retracted_dois.setdefault(
                        embedded_doi,
                        RetractionNotice(
                            identifier=embedded_doi,
                            kind="doi",
                            reason=reason,
                            notice_id=notice_id,
                            retracted_at=retracted_at,
                            source_pack=pack,
                        ),
                    )

            for id_key in ("doc_id", "pub_id", "source_key", "doc_sha256", "document_id"):
                raw_id = rec.get(id_key)
                if isinstance(raw_id, str) and raw_id.strip():
                    ident = raw_id.strip()
                    self._retracted_doc_ids[ident] = RetractionNotice(
                        identifier=ident,
                        kind="doc_id",
                        reason=reason,
                        notice_id=notice_id,
                        retracted_at=retracted_at,
                        source_pack=pack,
                    )
                    added += 1
        return added

    def ingest_retraction_file(self, path: Path, *, source_pack: str = "d010_bibliography") -> int:
        return self.ingest_retractions(_read_records(path), source_pack=source_pack)

    def ingest_affiliations(
        self,
        edges: Iterable[Mapping[str, Any]],
        *,
        source_pack: str = "d070_news_media",
    ) -> int:
        """Ingest ``d070_news_media`` / ``d380_commerce_transport`` corporate ownership edges."""
        added = 0
        for edge in edges:
            raw_parent = (
                edge.get("origin_org")
                or edge.get("parent_org")
                or edge.get("parent_entity")
                or edge.get("owner")
                or edge.get("parent")
            )
            if not isinstance(raw_parent, str) or not raw_parent.strip():
                continue
            parent_id = _normalize_org_id(raw_parent)
            if not parent_id:
                continue
            pack = str(edge.get("source_pack") or source_pack).strip()

            raw_pub = (
                edge.get("publisher")
                or edge.get("subsidiary")
                or edge.get("outlet")
                or edge.get("child")
                or edge.get("name")
            )
            if isinstance(raw_pub, str) and raw_pub.strip():
                norm_pub = _normalize_org_id(raw_pub)
                if norm_pub:
                    self._org_parent[norm_pub] = parent_id
                    self._edges.append(
                        AffiliationEdge(
                            entity=norm_pub, origin_org=parent_id, entity_kind="publisher", source_pack=pack
                        )
                    )
                    added += 1

            raw_host = edge.get("host") or edge.get("domain") or edge.get("blog") or edge.get("url")
            if isinstance(raw_host, str) and raw_host.strip():
                norm_host = canonical.host(raw_host)
                if norm_host:
                    self._host_parent[norm_host] = parent_id
                    self._edges.append(
                        AffiliationEdge(entity=norm_host, origin_org=parent_id, entity_kind="host", source_pack=pack)
                    )
                    added += 1
        return added

    def ingest_affiliation_file(self, path: Path, *, source_pack: str = "d070_news_media") -> int:
        return self.ingest_affiliations(_read_records(path), source_pack=source_pack)

    def _ultimate_org(self, key: str) -> str:
        """Follow transitive ownership edges (A -> B -> C) with cycle guard."""
        current = key
        visited: set[str] = {current}
        while current in self._org_parent:
            nxt = self._org_parent[current]
            if nxt in visited:
                break
            visited.add(nxt)
            current = nxt
        return current

    def resolve_origin_org(
        self,
        *,
        publisher: str | None = None,
        canonical_url: str | None = None,
    ) -> str | None:
        """Resolve a publisher name or URL host to its ultimate canonical ``origin_org``, if affiliated."""
        if publisher and not canonical.is_anonymous_publisher(publisher):
            norm = _normalize_org_id(publisher)
            if norm in self._org_parent:
                return self._ultimate_org(norm)
            org_name = canonical.organisation(publisher)
            if org_name in self._org_parent:
                return self._ultimate_org(org_name)

        if canonical_url:
            host_part = canonical.host(canonical_url)
            if host_part:
                # Match exact host or any registered parent domain (e.g., sponsored.sub.example -> sub.example)
                parts = host_part.split(".")
                for idx in range(len(parts) - 1):
                    candidate = ".".join(parts[idx:])
                    if candidate in self._host_parent:
                        return self._ultimate_org(self._host_parent[candidate])
        return None

    def match_retraction(self, pub: Publication, body: str = "") -> RetractionNotice | None:
        """Return the matching ``RetractionNotice`` if ``pub`` (or its DOI/URL/upstream) is retracted."""
        for ident in (pub.pub_id, pub.source_key, pub.doc_sha256):
            if ident in self._retracted_doc_ids:
                return self._retracted_doc_ids[ident]

        urls_to_check: list[str] = []
        if pub.canonical_url:
            urls_to_check.append(pub.canonical_url)
        if pub.url:
            urls_to_check.append(canonical.url(pub.url))
        urls_to_check.extend(pub.upstream)
        for addr in urls_to_check:
            if addr in self._retracted_urls:
                return self._retracted_urls[addr]

        if self._retracted_dois:
            doi_sources = [pub.source_key, pub.url or "", pub.canonical_url or "", pub.title or "", *pub.upstream, body]
            for text in doi_sources:
                if not text:
                    continue
                for found_doi in canonical.extract_dois(text):
                    if found_doi in self._retracted_dois:
                        return self._retracted_dois[found_doi]
        return None
