"""Custody-Lattice Read-Only Federation Across Isolated Knowledge Bases (ADR-009 / NOESIS-3301).

Enforces strict one-way custody lattice rules on DuckDB ``ATTACH '<path>' AS kb_<id> (READ_ONLY)``:
  - ``public_reference`` may be attached into ``public_reference``, ``topical_corpus``,
    ``engagement_airgap``, or ``owner_private``.
  - ``topical_corpus`` may be attached into ``topical_corpus``, ``engagement_airgap``, or
    ``owner_private``, NEVER into ``public_reference``.
  - ``engagement_airgap`` and ``owner_private`` may NEVER be attached into any other KB
    (``public_reference``, ``topical_corpus``, another ``engagement_airgap``, or ``owner_private``).
Any forbidden attachment fails closed with ``CustodyLatticeViolation`` (``custody_lattice_violation``).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import duckdb

from ..errors import NoesisError
from .registry import RESTRICTED_CUSTODY_CLASSES, KbManifest, KbRecord, KbRegistry, assert_sql_allowed

_SAFE_ALIAS_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class CustodyLatticeViolation(NoesisError):
    """Fail-closed exception raised when an attach, network egress, or export violates the custody lattice."""

    def __init__(
        self,
        host_kb: KbManifest,
        target_kb: KbManifest | None,
        reason: str,
        *,
        action: str = "attach",
    ) -> None:
        self.host_kb_id = host_kb.kb_id
        self.target_kb_id = target_kb.kb_id if target_kb is not None else None
        self.host_custody = host_kb.custody_class
        self.target_custody = target_kb.custody_class if target_kb is not None else host_kb.custody_class
        self.action = action
        if target_kb is not None:
            detail = (
                f"cannot attach {target_kb.kb_id!r} ({target_kb.custody_class}) into "
                f"{host_kb.kb_id!r} ({host_kb.custody_class}): {reason}"
            )
        else:
            detail = f"cannot perform {action} on {host_kb.kb_id!r} ({host_kb.custody_class}): {reason}"
        super().__init__("custody_lattice_violation", detail)

    @classmethod
    def for_action(cls, kb: KbManifest, action: str, reason: str) -> CustodyLatticeViolation:
        return cls(kb, None, reason, action=action)


def check_live_network_allowed(manifest: KbManifest, *, destination: str | None = None) -> None:
    """Fail closed with ``custody_lattice_violation`` if live network egress is forbidden for ``manifest``."""
    if manifest.custody_class == "engagement_airgap" or not manifest.policy.allow_live_network:
        dest_hint = f" to {destination!r}" if destination else ""
        raise CustodyLatticeViolation.for_action(
            manifest,
            "live_network_egress",
            f"live network egress{dest_hint} is forbidden when custody_class={manifest.custody_class!r} "
            f"and allow_live_network={manifest.policy.allow_live_network}",
        )


def check_public_garden_export_allowed(manifest: KbManifest, *, destination: str | None = None) -> None:
    """Fail closed with ``custody_lattice_violation`` if Public garden export is forbidden for ``manifest``."""
    if manifest.custody_class in RESTRICTED_CUSTODY_CLASSES or not manifest.policy.allow_public_garden_export:
        dest_hint = f" to {destination!r}" if destination else ""
        raise CustodyLatticeViolation.for_action(
            manifest,
            "public_garden_export",
            f"Public garden export{dest_hint} is forbidden when custody_class={manifest.custody_class!r} "
            f"and allow_public_garden_export={manifest.policy.allow_public_garden_export}",
        )


def check_attach_allowed(host: KbManifest, target: KbManifest) -> None:
    """Validate that attaching ``target`` READ_ONLY inside ``host`` obeys the ADR-009 custody lattice."""
    if host.kb_id == target.kb_id:
        raise NoesisError("invalid_federation", f"KB {host.kb_id!r} cannot attach itself")

    if target.custody_class == "public_reference":
        return

    if target.custody_class == "engagement_airgap":
        raise CustodyLatticeViolation(
            host,
            target,
            "engagement_airgap KBs are strictly isolated and may never be attached into another KB",
        )

    if target.custody_class == "owner_private":
        raise CustodyLatticeViolation(
            host,
            target,
            "owner_private KBs may never be attached into another KB",
        )

    if target.custody_class == "topical_corpus":
        if host.custody_class == "public_reference":
            raise CustodyLatticeViolation(
                host,
                target,
                "topical_corpus KBs cannot be attached into a public_reference KB",
            )
        return

    raise CustodyLatticeViolation(host, target, f"unrecognized custody class {target.custody_class!r}")


def _attach_alias(kb_id: str) -> str:
    alias = f"kb_{kb_id.replace('-', '_')}"
    if not _SAFE_ALIAS_RE.fullmatch(alias):
        raise NoesisError("invalid_kb_id", f"cannot derive safe SQL attach alias from {kb_id!r}")
    return alias


def _sql_literal_path(path_str: str) -> str:
    return "'" + path_str.replace("'", "''") + "'"


@dataclass(frozen=True)
class AttachedKb:
    kb_id: str
    alias: str
    custody_class: str
    db_path: str


class FederatedKbSession:
    """Read-only federated DuckDB session over a host KB plus custody-validated READ_ONLY attached KBs."""

    def __init__(
        self,
        registry: KbRegistry,
        host_kb_id: str,
        *,
        attach_kb_ids: Sequence[str] | None = None,
        memory: str = "512MB",
        threads: int = 2,
    ) -> None:
        self.registry = registry
        self.host_record: KbRecord = registry.kb_get(host_kb_id)
        requested = (
            list(attach_kb_ids)
            if attach_kb_ids is not None
            else list(self.host_record.manifest.federation.attach_readonly_kbs)
        )
        self._targets: list[KbRecord] = []
        seen: set[str] = set()
        for target_id in requested:
            if target_id in seen:
                continue
            seen.add(target_id)
            target_record = registry.kb_get(target_id)
            # Fail closed BEFORE opening any DuckDB handles.
            check_attach_allowed(self.host_record.manifest, target_record.manifest)
            self._targets.append(target_record)

        self._conn = duckdb.connect(
            str(self.host_record.db_path),
            read_only=True,
            config={"memory_limit": memory, "threads": str(threads)},
        )
        self.attached: list[AttachedKb] = []
        try:
            for target_record in self._targets:
                alias = _attach_alias(target_record.manifest.kb_id)
                self._conn.execute(f"ATTACH {_sql_literal_path(str(target_record.db_path))} AS {alias} (READ_ONLY)")
                self.attached.append(
                    AttachedKb(
                        kb_id=target_record.manifest.kb_id,
                        alias=alias,
                        custody_class=target_record.manifest.custody_class,
                        db_path=str(target_record.db_path),
                    )
                )
        except BaseException:
            self._conn.close()
            raise

    def __enter__(self) -> FederatedKbSession:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def catalogs(self) -> list[tuple[str, str]]:
        """Return ``[(kb_id, catalog_prefix)]`` starting with host (``main``) followed by attached KBs."""
        items: list[tuple[str, str]] = [(self.host_record.manifest.kb_id, "")]
        for one in self.attached:
            items.append((one.kb_id, f"{one.alias}."))
        return items

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> duckdb.DuckDBPyConnection:
        assert_sql_allowed(sql)
        if params is None:
            return self._conn.execute(sql)
        return self._conn.execute(sql, params)

    def resolve_entities(self, query: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Resolve surface strings, QIDs, LEIs, RORs, PURLs, or aliases across host + attached KBs."""
        q = query.strip()
        if not q:
            return []
        q_lower = q.lower()
        q_like = f"%{q_lower}%"
        matches: dict[tuple[str, str], dict[str, Any]] = {}

        for kb_id, prefix in self.catalogs():
            rows = self._conn.execute(
                f"""SELECT entity_id, kb_id, entity_kind, canonical_name, wiki_slug, summary_cited,
                           decimal_division, wikidata_qid, lei, ror_id, cpe_or_purl, superseded_by
                    FROM {prefix}kg_entities
                    WHERE superseded_by IS NULL
                      AND (
                           lower(entity_id) = ?
                        OR lower(canonical_name) = ?
                        OR lower(wiki_slug) = ?
                        OR lower(coalesce(wikidata_qid, '')) = ?
                        OR lower(coalesce(lei, '')) = ?
                        OR lower(coalesce(ror_id, '')) = ?
                        OR lower(coalesce(cpe_or_purl, '')) = ?
                        OR lower(canonical_name) LIKE ?
                      )
                    ORDER BY canonical_name, entity_id
                    LIMIT ?""",
                [q_lower, q_lower, q_lower, q_lower, q_lower, q_lower, q_lower, q_like, limit],
            ).fetchall()
            for row in rows:
                exact = any(
                    str(v).lower() == q_lower
                    for v in (row[0], row[3], row[4], row[7], row[8], row[9], row[10])
                    if v is not None
                )
                key = (kb_id, str(row[0]))
                matches[key] = {
                    "kb_id": kb_id,
                    "entity_id": str(row[0]),
                    "entity_kind": str(row[2]),
                    "canonical_name": str(row[3]),
                    "wiki_slug": str(row[4]),
                    "summary_cited": row[5],
                    "decimal_division": str(row[6]),
                    "wikidata_qid": row[7],
                    "lei": row[8],
                    "ror_id": row[9],
                    "cpe_or_purl": row[10],
                    "match_source": "canonical_exact" if exact else "canonical_substring",
                    "score": 1.0 if exact else 0.8,
                }

            alias_rows = self._conn.execute(
                f"""SELECT a.raw_identifier, a.source_pack, a.resolution_method, a.confidence,
                           e.entity_id, e.entity_kind, e.canonical_name, e.wiki_slug, e.summary_cited,
                           e.decimal_division, e.wikidata_qid, e.lei, e.ror_id, e.cpe_or_purl
                    FROM {prefix}kg_entity_aliases a
                    JOIN {prefix}kg_entities e ON e.entity_id = a.entity_id
                    WHERE e.superseded_by IS NULL
                      AND (lower(a.raw_identifier) = ? OR lower(a.raw_identifier) LIKE ?)
                    ORDER BY a.confidence DESC, e.canonical_name, e.entity_id
                    LIMIT ?""",
                [q_lower, q_like, limit],
            ).fetchall()
            for row in alias_rows:
                key = (kb_id, str(row[4]))
                exact_alias = str(row[0]).lower() == q_lower
                score = float(row[3]) * (0.98 if exact_alias else 0.75)
                if key not in matches or score > float(matches[key]["score"]):
                    matches[key] = {
                        "kb_id": kb_id,
                        "entity_id": str(row[4]),
                        "entity_kind": str(row[5]),
                        "canonical_name": str(row[6]),
                        "wiki_slug": str(row[7]),
                        "summary_cited": row[8],
                        "decimal_division": str(row[9]),
                        "wikidata_qid": row[10],
                        "lei": row[11],
                        "ror_id": row[12],
                        "cpe_or_purl": row[13],
                        "matched_alias": str(row[0]),
                        "alias_source_pack": str(row[1]),
                        "resolution_method": str(row[2]),
                        "match_source": "alias_exact" if exact_alias else "alias_substring",
                        "score": round(score, 6),
                    }

        ranked = sorted(
            matches.values(),
            key=lambda item: (
                -float(item["score"]),
                item["kb_id"] != self.host_record.manifest.kb_id,
                item["canonical_name"],
                item["entity_id"],
            ),
        )
        return ranked[:limit]
