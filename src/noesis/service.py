"""What Noesis can do, once, for the MCP server and the command line. Each public method up to ``list_monitor_alerts`` is
one of the 13 tools."""

from __future__ import annotations

import difflib
import json
import logging
import threading
from collections.abc import Mapping, Sequence
from functools import cached_property
from pathlib import Path
from typing import Any

from . import monitors
from .control import (
    Control,
    command_intake_mode,
    export_intake_mode,
    export_modulo_intake_handoff,
    inspect_intake_mode,
    list_intake_modes,
    preflight_intake_mode,
    route_intake_mode,
    start_intake_mode,
    verify_intake_mode_export,
)
from .errors import NoesisError
from .federation import Federation, Table
from .kb.search import search
from .kb.store import Document, Publication, Warehouse
from .kb.text import sha256
from .kg import (
    AirgapAuditScopeRegistry,
    AuditKb,
    ChoraHttpClient,
    ChoraModelRunner,
    DatasheetCustodyMode,
    DatasheetKb,
    FederatedKbSession,
    KbRegistry,
    LaplaceCustodyTier,
    LogosHttpClient,
    PurgeableCustodyTier,
    analyze_bitemporal_kg_via_chora,
    apply_wiki_sync,
    audit_path,
    audit_quantitative_claim,
    career,
    check_airgap_exclusion,
    check_public_garden_export_allowed,
    check_regulatory_crosswalk,
    check_spdx_license_compliance,
    compile_wiki,
    compute_epistemic_fragility_cutset,
    correlate_laplace_crash_signatures,
    datasheet_pin_errata_crosswalk,
    distill_session_artifacts,
    export_bitemporal_csr,
    export_engagement_airgap_bloom,
    export_wiki_bundle,
    index_lockfile_apis,
    ingest_laplace_postmortem,
    init_audit_kb,
    init_d008_datasheet_kb,
    lookup_pinned_api,
    purge_enclave,
    query_subgraph,
    run_bitemporal_kg_deduction,
    spec_claim_crosswalk,
    sync_wiki_against_existing,
    verify_duckdb_bitemporal_hygiene,
    verify_epistemic_publish_gate,
)
from .kg.airgap_registry import DEFAULT_BLOOM_FPR, DEFAULT_BLOOM_MIN_BITS, EngagementStatus
from .mcp import auth as mcp_auth
from .origins import OriginRegistry
from .packs import Dataset, Pack, Packs, triage_reachable_cves
from .settings import Settings
from .times import AsOf
from .verifier import bundle, engine, steganos, verify_quantitative_claim
from .verifier.spans import check_span, cite

log = logging.getLogger("noesis")
MAX_REVIEW, MAX_LIMIT = 10_000, 200


def _limit(value: int, most: int = MAX_LIMIT) -> int:
    if not 1 <= value <= most:
        raise NoesisError("invalid_query", f"limit is 1 to {most}")
    return value


class Service:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.packs = Packs(settings.packs, settings.areas)
        self.federation = Federation(settings)
        self.origin_registry = OriginRegistry()

    @cached_property
    def warehouse(self) -> Warehouse:
        return Warehouse(self.settings.warehouse, self.settings.memory, self.settings.threads)

    @cached_property
    def control(self) -> Control:
        return Control(self.settings.control)

    @cached_property
    def kb_registry(self) -> KbRegistry:
        return KbRegistry(self.settings.kbs, memory=self.settings.memory, threads=self.settings.threads)

    @cached_property
    def airgap_registry(self) -> AirgapAuditScopeRegistry:
        return AirgapAuditScopeRegistry(
            self.settings.airgap_registry,
            memory=self.settings.memory,
            threads=self.settings.threads,
        )

    def close(self) -> None:
        for name in ("warehouse", "control"):
            if name in self.__dict__:
                getattr(self, name).close()

    # Discovery and tables

    def list_areas(self, status: str | None = None, tier: str | None = None) -> dict[str, Any]:
        found = [
            pack.as_dict()
            for pack in self.packs.all().values()
            if status in (None, pack.status) and tier in (None, pack.tier)
        ]
        listed = {"areas": sorted(found, key=lambda one: str(one["area"])), "count": len(found)}
        # Not an error: areas of Noesis itself, such as ownership, have no pack. A typing mistake shows up here.
        missing = sorted(self.packs.wanted - set(self.packs.all()))
        return listed | ({"wanted_without_pack": missing} if missing else {})

    def describe_area_schema(self, area: str, dataset: str | None = None) -> dict[str, Any]:
        pack = self.packs.get(area)
        chosen = [pack.dataset(dataset)] if dataset else list(pack.datasets.values())
        described = []
        for one in chosen:
            entry: dict[str, Any] = {
                "id": one.id,
                "title": one.title,
                "key": list(one.key),
                "valid_column": one.valid_column,
                "recorded_column": one.recorded_column,
                "statistics": dict(one.statistics) if one.statistics else None,
            }
            try:
                table = self.federation.table(pack, one.id)
                entry |= {
                    "columns": [
                        {"name": name, "type": kind, **({"unit": table.units[name]} if name in table.units else {})}
                        for name, kind in self.federation.columns(table).items()
                    ],
                    "citation": table.citation(),
                }
            except NoesisError as error:
                entry["problem"] = {"code": error.code, "message": error.message}
            described.append(entry)
        return pack.as_dict() | {
            "min_independent_origins": self._least(pack),
            "datasets": described,
            "matchers": dict(pack.matchers),
            "monitors": [dict(one) for one in pack.monitors],
        }

    def query_area_tables(
        self,
        area: str,
        dataset: str,
        columns: Sequence[str] = (),
        filters: Sequence[Mapping[str, Any]] = (),
        order_by: Sequence[str] = (),
        limit: int = 50,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        snapshot_id: str | None = None,
    ) -> dict[str, Any]:
        pack, as_of = self.packs.get(area), AsOf.of(valid_at, recorded_at)
        table = self.federation.table(pack, dataset, as_of, snapshot_id)
        found = self.federation.query(
            table, columns=columns, filters=filters, order_by=order_by, limit=limit, as_of=as_of
        )
        return {"area": area, "status": pack.status, "dataset": dataset, "as_of": as_of.as_dict()} | found

    # Evidence

    def search_evidence(
        self,
        query: str,
        area: str | None = None,
        limit: int = 10,
        valid_at: str | None = None,
        recorded_at: str | None = None,
    ) -> dict[str, Any]:
        as_of = AsOf.of(valid_at, recorded_at)
        hits = search(self.warehouse, query, as_of, area=area, limit=_limit(limit))
        return {"query": query, "as_of": as_of.as_dict(), "hits": [hit.as_dict() for hit in hits]}

    def _least(self, pack: Pack | None) -> int:
        return pack.min_origins if pack and pack.min_origins else self.settings.min_origins

    def evidence(
        self,
        claim: str,
        area: str | None = None,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        evidence: Sequence[Mapping[str, Any]] = (),
        quantity: Mapping[str, Any] | None = None,
        caller: str = "local",
    ) -> engine.Evidence:
        as_of, pack = AsOf.of(valid_at, recorded_at), self.packs.get(area) if area else None
        if quantity is not None:
            if pack is None:
                raise NoesisError("invalid_quantity", "a quantity needs the area of its dataset")
            if evidence:
                raise NoesisError(
                    "invalid_evidence", "a claim is checked against a table or against documents, not both"
                )
            return engine.verify_figure(self.federation, pack, claim, as_of, quantity)
        return engine.verify(
            self.warehouse,
            claim,
            as_of,
            area=area,
            min_origins=self._least(pack),
            evidence=evidence,
            caller=caller,
            registry=None if self.origin_registry.empty() else self.origin_registry,
        )

    def verify_claim(
        self,
        claim: str,
        area: str | None = None,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        evidence: Sequence[Mapping[str, Any]] = (),
        quantity: Mapping[str, Any] | None = None,
        caller: str = "local",
    ) -> dict[str, Any]:
        answer = self.evidence(claim, area, valid_at, recorded_at, evidence, quantity, caller).answer
        if answer["ledger"]["contradictions"]:
            sides = {stance: found["clusters"] for stance, found in answer["origins"].items()}
            self.control.propose(
                "claim_conflict", area, {answer["claim"]: (1.0, {"claim": answer["claim"], "sides": sides})}
            )
        return answer

    def get_citation_span(
        self, pub_id: str, start_char: int, end_char: int, quote_sha256: str | None = None, context: int = 200
    ) -> dict[str, Any]:
        """With a digest this proves a citation. Without one it reads a passage and returns the digest to cite it."""
        source = self.warehouse.publication(pub_id)
        body = self.warehouse.body(source.doc_sha256)
        if not 0 <= start_char < end_char <= len(body):
            raise NoesisError(
                "span_out_of_range", f"[{start_char}, {end_char}) is not inside a document of {len(body)} characters"
            )
        if end_char - start_char > 20_000 or not 0 <= context <= 5000:
            raise NoesisError("invalid_query", "a span has at most 20000 characters, and a context 0 to 5000")
        digest = quote_sha256 or sha256(body[start_char:end_char])
        said = check_span(body, source.doc_sha256, start_char, end_char, digest)
        return cite(source, start_char, end_char, said, None, "none") | {
            "verified": quote_sha256 is not None,
            "before": body[max(0, start_char - context) : start_char],
            "after": body[end_char : end_char + context],
            "document_chars": len(body),
        }

    def diff_vintage(
        self,
        from_recorded_at: str,
        to_recorded_at: str | None = None,
        area: str | None = None,
        dataset: str | None = None,
        source_key: str | None = None,
        filters: Sequence[Mapping[str, Any]] = (),
        limit: int = 50,
    ) -> dict[str, Any]:
        """What changed between two moments, in a table or in a document."""
        when = AsOf.of(None, from_recorded_at), AsOf.of(None, to_recorded_at)
        head = {"from_as_of": when[0].as_dict(), "to_as_of": when[1].as_dict()}
        if when[0].recorded_at > when[1].recorded_at:
            raise NoesisError("invalid_time", "from_recorded_at is later than to_recorded_at")
        if source_key and not (area or dataset):
            return head | {"source_key": source_key} | self._diff_source(source_key, when)
        if not (area and dataset) or source_key:
            raise NoesisError("invalid_query", "give area and dataset, or source_key")
        pack = self.packs.get(area)
        tables = (self.federation.table(pack, dataset, when[0]), self.federation.table(pack, dataset, when[1]))
        return (
            head
            | {"area": area, "dataset": dataset}
            | self.federation.diff(tables, when, filters=filters, limit=_limit(limit))
        )

    def _diff_source(self, source_key: str, when: tuple[AsOf, AsOf]) -> dict[str, Any]:
        found: list[Publication | None] = []
        for one in when:
            there = self.warehouse.publications("source_key = $key", {"key": source_key}, one)
            found.append(there[0] if there else None)
        if found == [None, None]:
            raise NoesisError("unknown_source", f"{source_key!r} was visible at neither time")
        old, new = [self.warehouse.body(one.doc_sha256).splitlines() if one else [] for one in found]
        change = (
            "added"
            if found[0] is None
            else "removed"
            if found[1] is None
            else "unchanged"
            if found[0].doc_sha256 == found[1].doc_sha256
            else "changed"
        )
        return {
            "change": change,
            "from": found[0] and found[0].as_dict(),
            "to": found[1] and found[1].as_dict(),
            "diff": list(difflib.unified_diff(old, new, "from", "to", lineterm="", n=1)),
        }

    def export_evidence_bundle(
        self,
        claim: str,
        area: str | None = None,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        evidence: Sequence[Mapping[str, Any]] = (),
        quantity: Mapping[str, Any] | None = None,
        caller: str = "local",
    ) -> dict[str, Any]:
        made = bundle.make(self.evidence(claim, area, valid_at, recorded_at, evidence, quantity, caller))
        bundle.verify(
            made, registry=None if self.origin_registry.empty() else self.origin_registry
        )  # what cannot be checked offline is not handed out
        return made

    def export_redacted_attested_bundle(
        self,
        claim: str,
        area: str | None = None,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        evidence: Sequence[Mapping[str, Any]] = (),
        quantity: Mapping[str, Any] | None = None,
        caller: str = "local",
        *,
        target_tlp: str = "TLP:GREEN",
        default_source_tlp: str = "TLP:RED",
        source_tlp_by_doc: Mapping[str, str] | None = None,
        commitment_salts: Mapping[str, str] | None = None,
        predicate_summary: Mapping[str, Any] | None = None,
        attestation_quote: steganos.AttestationQuote | Mapping[str, Any] | None = None,
        attestation_kind: steganos.AttestationKind = "intel_tdx",
        measurement_digest: str | None = None,
        attester_key_id: str | None = None,
        attester_private_key: steganos.SigningPrivateKey | None = None,
        image_ref: str | None = None,
        pinned_measurements: Sequence[str] = (),
        pinned_attester_keys: Mapping[str, steganos.TrustedKey | Mapping[str, Any] | str] | None = None,
        allow_unredacted_restricted: bool = False,
        production_profile: bool = True,
    ) -> dict[str, Any]:
        """Export a Steganos ``redacted_attested`` bundle with zero restricted-TLP plaintext leakage."""
        found = self.evidence(claim, area, valid_at, recorded_at, evidence, quantity, caller)
        return bundle.make_redacted_attested(
            found,
            target_tlp=target_tlp,
            default_source_tlp=default_source_tlp,
            source_tlp_by_doc=source_tlp_by_doc,
            commitment_salts=commitment_salts,
            predicate_summary=predicate_summary,
            attestation_quote=attestation_quote,
            attestation_kind=attestation_kind,
            measurement_digest=measurement_digest,
            attester_key_id=attester_key_id,
            attester_private_key=attester_private_key,
            image_ref=image_ref,
            pinned_measurements=pinned_measurements,
            pinned_attester_keys=pinned_attester_keys,
            allow_unredacted_restricted=allow_unredacted_restricted,
            production_profile=production_profile,
        )

    def verify_zktls_presentation(
        self,
        presentation: steganos.ZkTlsPresentation | Mapping[str, Any],
        *,
        pinned_notary_keys: Mapping[str, steganos.TrustedKey | Mapping[str, Any] | str],
        pinned_root_certs: Sequence[str | bytes],
        verified_at: str | None = None,
        production_profile: bool = True,
        raise_on_error: bool = True,
    ) -> dict[str, Any]:
        """Verify a Steganos ``zktls_presentation`` fail-closed and return its serialized report."""
        return steganos.verify_zktls_presentation(
            presentation,
            pinned_notary_keys=pinned_notary_keys,
            pinned_root_certs=pinned_root_certs,
            verified_at=verified_at,
            production_profile=production_profile,
            raise_on_error=raise_on_error,
        ).as_dict()

    # Matching, reviews and monitors

    def run_entity_match(self, area: str, matcher: str | None = None, record_key: str | None = None) -> dict[str, Any]:
        """Take over what Metron's matcher published: pairs a person should look at go to the review queue."""
        pack = self.packs.get(area)
        if pack.status == "frozen":
            raise NoesisError("frozen_area", f"{area} is frozen: it can be read, but not matched or monitored")
        if not pack.matchers:
            raise NoesisError("not_matched", f"{area} has no match.toml")
        if matcher and matcher not in pack.matchers:
            raise NoesisError(
                "unknown_matcher", f"{area} has no matcher {matcher!r}; it has: {', '.join(pack.matchers)}"
            )
        return {
            "area": area,
            "matchers": [self._matched(pack, one, record_key) for one in ([matcher] if matcher else pack.matchers)],
        }

    def _published(self, pack: Pack, name: str, key: tuple[str, ...]) -> Table:
        shadow = Pack(pack.area, pack.status, datasets={name: Dataset(name, name, key, name, "")})
        return self.federation.table(shadow, name)

    def _matched(self, pack: Pack, matcher: str, record_key: str | None = None) -> dict[str, Any]:
        review = self._published(pack, f"{matcher}_review", ("left_key", "right_key"))
        clusters = self._published(pack, f"{matcher}_clusters", ("record_key",))
        items: dict[str, tuple[float, dict[str, Any]]] = {}
        with self.federation.open(review) as db:
            rows = db.execute(
                "SELECT left_key, right_key, score, evidence FROM t0 ORDER BY score DESC, left_key, right_key "
                f"LIMIT {MAX_REVIEW + 1}"
            ).fetchall()
        for left, right, score, why in rows[:MAX_REVIEW]:
            items[f"{matcher}:{json.dumps([left, right], ensure_ascii=False)}"] = (
                float(score),
                {
                    "matcher": matcher,
                    "asset": pack.matchers[matcher],
                    "left_key": left,
                    "right_key": right,
                    "score": float(score),
                    "evidence": json.loads(why),
                    "snapshot_id": review.snapshot_id,
                },
            )
        queued = self.control.propose(
            "entity_match", pack.area, items, complete=None if len(rows) > MAX_REVIEW else f"{matcher}:"
        )
        self.control.set_cursor(f"match:{pack.area}:{matcher}", review.snapshot_id)
        with self.federation.open(clusters) as db:
            totals = db.execute("SELECT count(*), count(DISTINCT cluster_id) FROM t0").fetchone() or (0, 0)
            members = (
                db.execute(
                    "SELECT record_key FROM t0 WHERE cluster_id IN (SELECT cluster_id FROM t0 WHERE record_key = ?) "
                    f"ORDER BY 1 LIMIT {MAX_LIMIT}",
                    [record_key],
                ).fetchall()
                if record_key
                else []
            )
        found = {
            "matcher": matcher,
            "records": totals[0],
            "clusters": totals[1],
            "pairs_to_review": len(items),
            "queue": queued,
            "citation": clusters.citation(),
        }
        if len(rows) > MAX_REVIEW:
            found["truncated"] = True
        return found | ({"cluster_of": {record_key: [row[0] for row in members]}} if record_key else {})

    def list_review_queue(
        self,
        area: str | None = None,
        kind: str | None = None,
        status: str | None = "open",
        limit: int = 20,
        after: int | None = None,
    ) -> dict[str, Any]:
        """The queue; or with ``after`` every change since that event, for an inbox that keeps up with it."""
        if after is not None:
            return self.control.review_events(after, _limit(limit))
        return self.control.reviews(
            area=area, kind=kind, status=None if status == "all" else status, limit=_limit(limit)
        )

    def resolve_review_item(
        self, item_id: str, decision: str, note: str | None = None, actor: str = "local"
    ) -> dict[str, Any]:
        return self.control.resolve(item_id, decision, actor, note)

    def manage_monitor(
        self,
        action: str,
        monitor_id: str | None = None,
        kind: str | None = None,
        area: str | None = None,
        spec: Mapping[str, Any] | None = None,
        actor: str = "local",
    ) -> dict[str, Any]:
        if action == "list":
            return {"monitors": self.control.watches(area)}
        if action == "create":
            checked = monitors.define(self, kind, area, spec or {})
            made = self.control.add_watch(str(kind), area, checked, actor)
            monitors.check(self, made)
            return self.control.watch(made["id"])
        if action not in ("pause", "resume", "delete", "run") or not monitor_id:
            raise NoesisError(
                "invalid_action", "action is list, create, or with a monitor_id: pause, resume, delete, run"
            )
        watch = self.control.watch(monitor_id)
        if action == "run":
            return {"monitor_id": monitor_id, "new_alerts": monitors.check(self, watch)}
        status = {"pause": "paused", "resume": "active", "delete": "deleted"}[action]
        self.control.set_watch(monitor_id, status)
        return {"monitor_id": monitor_id, "status": status}

    def list_monitor_alerts(
        self, after: int = 0, area: str | None = None, monitor_id: str | None = None, limit: int = 50
    ) -> dict[str, Any]:
        return self.control.alerts(after=after, area=area, watch=monitor_id, limit=_limit(limit))

    # 10-Mode Information Intake (NOESIS-3201)

    def route_intake_mode(
        self,
        prompt_or_signals: str | Mapping[str, Any] | None = None,
        *,
        signals: Mapping[str, Any] | None = None,
        override: str | None = None,
        decimal_packs: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return route_intake_mode(prompt_or_signals, signals=signals, override=override, decimal_packs=decimal_packs)

    def preflight_intake_mode(
        self,
        mode: str,
        *,
        decimal_packs: Sequence[str] | None = None,
        token_scopes: Sequence[str] | None = None,
        max_metron_age_hours: float | None = None,
        licenses_accepted: Sequence[str] | Mapping[str, bool] | None = None,
    ) -> dict[str, Any]:
        return preflight_intake_mode(
            mode,
            decimal_packs=decimal_packs,
            metron_root=self.settings.metron,
            packs_root=self.settings.packs,
            packs=self.packs,
            token_scopes=token_scopes,
            max_metron_age_hours=max_metron_age_hours,
            licenses_accepted=licenses_accepted,
        )

    def start_intake_mode(
        self,
        mode: str,
        *,
        intent: str = "",
        time_budget_min: int | None = None,
        origin_session_id: str | None = None,
        decimal_packs: Sequence[str] | None = None,
        owner: str = "local",
        metadata: Mapping[str, Any] | None = None,
        namespace: str = "internal_eng",
        request_key: str | None = None,
        references: Sequence[Any] | None = None,
        workspace_links: Sequence[Any] | None = None,
        plugin_links: Sequence[Any] | None = None,
    ) -> dict[str, Any]:
        return start_intake_mode(
            self.control,
            mode,
            intent=intent,
            time_budget_min=time_budget_min,
            origin_session_id=origin_session_id,
            decimal_packs=decimal_packs,
            owner=owner,
            metadata=metadata,
            namespace=namespace,
            request_key=request_key,
            references=references,
            workspace_links=workspace_links,
            plugin_links=plugin_links,
        )

    def command_intake_mode(
        self,
        session_id: str,
        action: str,
        *,
        artifact: Mapping[str, Any] | None = None,
        extend_minutes: int | None = None,
        promote_to_mode: str | None = None,
        promote_intent: str | None = None,
        promote_budget_min: int | None = None,
        note: str | None = None,
        actor: str = "local",
        expected_revision: int | None = None,
        scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return command_intake_mode(
            self.control,
            session_id,
            action,
            artifact=artifact,
            extend_minutes=extend_minutes,
            promote_to_mode=promote_to_mode,
            promote_intent=promote_intent,
            promote_budget_min=promote_budget_min,
            note=note,
            actor=actor,
            expected_revision=expected_revision,
            scopes=scopes,
        )

    def inspect_intake_mode(
        self, session_id: str, *, scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        return inspect_intake_mode(self.control, session_id, scopes=scopes)

    def list_intake_modes(
        self,
        *,
        mode: str | None = None,
        status: str | None = None,
        owner: str | None = None,
        limit: int = 50,
        scopes: Sequence[str] | None = None,
    ) -> list[dict[str, Any]]:
        return list_intake_modes(
            self.control, mode=mode, status=status, owner=owner, limit=limit, scopes=scopes
        )

    def export_intake_mode(
        self, session_id: str, *, scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        return export_intake_mode(self.control, session_id, scopes=scopes)

    def export_modulo_intake_handoff(
        self, session_id: str, *, scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        return export_modulo_intake_handoff(self.control, session_id, scopes=scopes)

    def verify_intake_mode_export(self, bundle: Mapping[str, Any] | str | bytes | bytearray) -> dict[str, Any]:
        return verify_intake_mode_export(bundle)

    # Bitemporal Metron Vintage Claim Verifier (NOESIS-3202)

    def verify_quantitative_claim(
        self,
        asset: str,
        series_id: str,
        period_start: str,
        claimed_value: str | int | float,
        claim_timestamp: str,
        *,
        comparison: Any = "equals",
        tolerance: float | None = None,
        claim: str | None = None,
        where: Mapping[str, Any] | None = None,
        value_column: str = "value",
        series_column: str = "series_id",
        period_column: str = "period_start",
        released_column: str = "released_at",
        honesty_metadata: Mapping[str, Any] | None = None,
        statistical: bool = True,
    ) -> dict[str, Any]:
        return verify_quantitative_claim(
            asset,
            series_id,
            period_start,
            claimed_value,
            claim_timestamp,
            metron_root=self.settings.metron,
            comparison=comparison,
            tolerance=tolerance,
            claim=claim,
            where=where,
            value_column=value_column,
            series_column=series_column,
            period_column=period_column,
            released_column=released_column,
            honesty_metadata=honesty_metadata,
            statistical=statistical,
        )

    # ADR-009 Bitemporal Knowledge Graph & Multi-KB Operations (NOESIS-3302)

    def _check_kb_access(
        self,
        kb_id: str,
        action: Any,
        token_scopes: Sequence[str] | None,
    ) -> str | None:
        custody_class: str | None = None
        try:
            custody_class = self.kb_registry.kb_get(kb_id).manifest.custody_class
        except NoesisError:
            custody_class = None
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, kb_id, action, custody_class=custody_class)
        return custody_class

    def kb_manage_corpora(
        self,
        action: str,
        kb_id: str | None = None,
        *,
        manifest: Mapping[str, Any] | str | Path | None = None,
        output_path: str | Path | None = None,
        include_private: bool = False,
        public_garden: bool = False,
        overwrite: bool = False,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if action == "list":
            items = self.kb_registry.kb_list()
            if token_scopes is not None:
                items = [
                    item
                    for item in items
                    if mcp_auth.has_kb_scope(
                        token_scopes,
                        str(item["kb_id"]),
                        "read",
                        custody_class=str(item["custody_class"]),
                    )
                ]
            return {"action": "list", "count": len(items), "kbs": items}
        if action == "create":
            if manifest is None:
                raise NoesisError("invalid_query", "action='create' requires manifest")
            target_kb_id = (
                str(manifest["kb_id"]) if isinstance(manifest, Mapping) and "kb_id" in manifest else (kb_id or "")
            )
            if token_scopes is not None:
                mcp_auth.require_kb_scope(token_scopes, target_kb_id or "*", "admin")
            created = self.kb_registry.kb_create(manifest, overwrite=overwrite)
            return {"action": "create", "kb": created.as_dict(), "kb_id": created.manifest.kb_id}
        if not kb_id:
            raise NoesisError("invalid_query", f"action={action!r} requires kb_id")
        if action == "status":
            self._check_kb_access(kb_id, "read", token_scopes)
            return {"action": "status"} | self.kb_registry.kb_status(kb_id)
        if action == "verify":
            self._check_kb_access(kb_id, "read", token_scopes)
            return {"action": "verify"} | self.kb_registry.kb_verify(kb_id)
        if action == "public_garden_export":
            if token_scopes is not None:
                mcp_auth.require_kb_scope(token_scopes, kb_id, "admin")
            record = self.kb_registry.kb_get(kb_id)
            dest = Path(output_path) if output_path is not None else self.settings.artifacts / f"{kb_id}_garden.tar.gz"
            check_public_garden_export_allowed(record.manifest, destination=str(dest))
            return {"action": "public_garden_export"} | self.kb_registry.kb_export_snapshot(
                kb_id, dest, include_private=False, public_garden=True
            )
        if action == "snapshot_export":
            if token_scopes is not None:
                mcp_auth.require_kb_scope(token_scopes, kb_id, "admin")
            dest = (
                Path(output_path) if output_path is not None else self.settings.artifacts / f"{kb_id}_snapshot.tar.gz"
            )
            return {"action": "snapshot_export"} | self.kb_registry.kb_export_snapshot(
                kb_id, dest, include_private=include_private, public_garden=public_garden
            )
        raise NoesisError(
            "invalid_action",
            "action must be list, create, status, verify, snapshot_export, or public_garden_export",
        )

    def kg_resolve_entity(
        self,
        query: str,
        *,
        kb_id: str = "main",
        attach_kbs: Sequence[str] | None = None,
        limit: int = 20,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        if attach_kbs:
            for extra in attach_kbs:
                self._check_kb_access(extra, "read", token_scopes)
        with FederatedKbSession(self.kb_registry, kb_id, attach_kb_ids=attach_kbs) as session:
            matches = session.resolve_entities(query, limit=_limit(limit))
            attached = [a.kb_id for a in session.attached]
            custody = session.host_record.manifest.custody_class
        return {
            "kb_id": kb_id,
            "custody_class": custody,
            "attached_kbs": attached,
            "query": query,
            "count": len(matches),
            "matches": matches,
        }

    def kg_query_subgraph(
        self,
        *,
        kb_id: str = "main",
        query: str | None = None,
        seed_entities: Sequence[str] = (),
        mode: str = "ppr",
        hops: int = 2,
        top_k: int = 20,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        alpha: float = 0.85,
        tol: float = 1e-7,
        attach_kbs: Sequence[str] | None = None,
        chora_url: str | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        if attach_kbs:
            for extra in attach_kbs:
                self._check_kb_access(extra, "read", token_scopes)
        return query_subgraph(
            self.kb_registry,
            kb_id,
            query=query,
            seed_entities=seed_entities,
            mode=mode,
            hops=hops,
            top_k=top_k,
            valid_at=valid_at,
            recorded_at=recorded_at,
            alpha=alpha,
            tol=tol,
            attach_kb_ids=attach_kbs,
            artifacts_dir=self.settings.artifacts,
            chora_url=chora_url,
        )

    def kg_audit_path(
        self,
        source_entity: str,
        target_entity: str,
        *,
        kb_id: str = "main",
        max_hops: int = 4,
        valid_at: str | None = None,
        recorded_at: str | None = None,
        attach_kbs: Sequence[str] | None = None,
        logos_url: str | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        if attach_kbs:
            for extra in attach_kbs:
                self._check_kb_access(extra, "read", token_scopes)
        return audit_path(
            self.kb_registry,
            kb_id,
            source_entity,
            target_entity,
            max_hops=max_hops,
            valid_at=valid_at,
            recorded_at=recorded_at,
            attach_kb_ids=attach_kbs,
            logos_url=logos_url,
            artifacts_dir=self.settings.artifacts,
        )

    def kg_compile_wiki(
        self,
        kb_id: str = "main",
        *,
        decimal_division: str | None = None,
        cluster_id: str | None = None,
        query: str | None = None,
        seed_entities: Sequence[str] = (),
        valid_at: str | None = None,
        recorded_at: str | None = None,
        attach_kbs: Sequence[str] | None = None,
        existing_dir: str | Path | None = None,
        apply_sync: bool = False,
        output_path: str | Path | None = None,
        export_format: str | None = None,
        public_garden: bool = False,
        include_content: bool = False,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        if attach_kbs:
            for extra in attach_kbs:
                self._check_kb_access(extra, "read", token_scopes)
        compiled = compile_wiki(
            self.kb_registry,
            kb_id,
            decimal_division=decimal_division,
            cluster_id=cluster_id,
            query=query,
            seed_entities=seed_entities,
            valid_at=valid_at,
            recorded_at=recorded_at,
            attach_kb_ids=attach_kbs,
        )
        result: dict[str, Any] = compiled.as_summary()
        if include_content:
            result["page_contents"] = compiled.page_map()
        if existing_dir is not None:
            sync_plan = sync_wiki_against_existing(compiled, Path(existing_dir))
            result["sync"] = {
                "counts": sync_plan["counts"],
                "writes_required": sync_plan["writes_required"],
                "has_conflicts": sync_plan["has_conflicts"],
                "items": [
                    {k: v for k, v in item.items() if k not in ("content", "proposed_content")}
                    for item in sync_plan["items"]
                ],
            }
            if apply_sync:
                result["applied"] = apply_wiki_sync(Path(existing_dir), compiled, sync_plan)
        if output_path is not None:
            fmt = export_format or ("zip" if str(output_path).lower().endswith(".zip") else "dir")
            result["export"] = export_wiki_bundle(
                compiled, Path(output_path), export_format=fmt, public_garden=public_garden
            )
        elif public_garden and compiled.public_garden_blocked:
            check_public_garden_export_allowed(self.kb_registry.kb_get(kb_id).manifest)
        return result

    # ADR-0015 Basanos Noesis Seams (BASANOS-214, BASANOS-224, BASANOS-229)

    def init_audit_kb(
        self,
        engagement_id: str,
        spec_files: Sequence[str | Path] = (),
        *,
        root_dir: str | Path | None = None,
        title: str | None = None,
        overwrite: bool = False,
        live_network: bool = False,
        allow_public_garden_export: bool = False,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        target_kb_id = (
            engagement_id.strip().lower()
            if engagement_id.strip().lower().startswith("kb_audit_")
            else f"kb_audit_{engagement_id.strip().lower()}"
        )
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, target_kb_id, "admin")
        audit_kb = init_audit_kb(
            engagement_id,
            Path(root_dir) if root_dir is not None else self.settings.kbs,
            spec_files,
            title=title,
            overwrite=overwrite,
            live_network=live_network,
            allow_public_garden_export=allow_public_garden_export,
            memory=self.settings.memory,
            threads=self.settings.threads,
        )
        return audit_kb.as_dict()

    def spec_claim_crosswalk(
        self,
        kb_id: str,
        symbols: Sequence[Mapping[str, Any]],
        *,
        min_score: float = 0.25,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        audit_kb = AuditKb.open(self.kb_registry, kb_id)
        return spec_claim_crosswalk(audit_kb, symbols, min_score=min_score)

    def triage_reachable_cves(
        self,
        dependencies: Sequence[Mapping[str, Any]],
        advisories: Sequence[Mapping[str, Any]],
        call_edges: Sequence[Mapping[str, Any]],
        *,
        entrypoints: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        return triage_reachable_cves(dependencies, advisories, call_edges, entrypoints=entrypoints)

    # Domain I v3.0 Air-Gap Audit Scope Custody Registry & Gate G0 Exclusion (MEV-101 / SAB-MEV-01)

    def register_airgap_audit_scope(
        self,
        engagement_id: str,
        *,
        contract_addresses: Sequence[str] = (),
        bytecode_hashes: Sequence[str] = (),
        repo_remotes: Sequence[str] = (),
        deployers: Sequence[str] = (),
        employers: Sequence[str] = (),
        status: EngagementStatus = "active",
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        target_kb_id = (
            engagement_id.strip().lower()
            if engagement_id.strip().lower().startswith("kb_audit_")
            else f"kb_audit_{engagement_id.strip().lower()}"
        )
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, target_kb_id, "admin")
        return self.airgap_registry.register_audit_scope(
            engagement_id,
            contract_addresses=contract_addresses,
            bytecode_hashes=bytecode_hashes,
            repo_remotes=repo_remotes,
            deployers=deployers,
            employers=employers,
            status=status,
        )

    def export_engagement_airgap_bloom(
        self,
        output_path: str | Path | None = None,
        *,
        false_positive_rate: float = DEFAULT_BLOOM_FPR,
        min_bits: int = DEFAULT_BLOOM_MIN_BITS,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, "kb_audit_*", "admin")
        dest = Path(output_path) if output_path is not None else self.settings.airgap_bloom
        return export_engagement_airgap_bloom(
            self.airgap_registry,
            dest,
            false_positive_rate=false_positive_rate,
            min_bits=min_bits,
        )

    def check_airgap_exclusion(
        self,
        candidate: Mapping[str, Any] | str,
        *,
        bloom_path: str | Path | None = None,
        use_registry: bool = False,
        raise_on_block: bool = False,
    ) -> dict[str, Any]:
        source: AirgapAuditScopeRegistry | Path = (
            self.airgap_registry
            if use_registry
            else (Path(bloom_path) if bloom_path is not None else self.settings.airgap_bloom)
        )
        return check_airgap_exclusion(source, candidate, raise_on_block=raise_on_block)

    # ADR-0018 Hardware/EDA d008 Datasheets & PDK Seams (MORPHE-108)

    def init_d008_datasheet_kb(
        self,
        kb_or_pdk_id: str,
        datasheet_files: Sequence[str | Path] = (),
        *,
        custody_mode: DatasheetCustodyMode = "open_pdk_local",
        pdk_name: str | None = None,
        root_dir: str | Path | None = None,
        title: str | None = None,
        overwrite: bool = False,
        live_network: bool = False,
        allow_public_garden_export: bool | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        raw_slug = kb_or_pdk_id.strip().lower()
        target_kb_id = raw_slug if raw_slug.startswith("d008_") else f"d008_{raw_slug}"
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, target_kb_id, "admin")
        kb = init_d008_datasheet_kb(
            kb_or_pdk_id,
            Path(root_dir) if root_dir is not None else self.settings.kbs,
            datasheet_files,
            custody_mode=custody_mode,
            pdk_name=pdk_name,
            title=title,
            overwrite=overwrite,
            live_network=live_network,
            allow_public_garden_export=allow_public_garden_export,
            memory=self.settings.memory,
            threads=self.settings.threads,
        )
        return kb.as_dict()

    def datasheet_pin_errata_crosswalk(
        self,
        kb_id: str,
        design_pins_or_queries: Sequence[Mapping[str, Any] | str],
        *,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        kb = DatasheetKb.open(self.kb_registry, kb_id)
        return datasheet_pin_errata_crosswalk(kb, design_pins_or_queries)

    # ADR-0019 Modulo Session Distillation & Enclave Cryptographic Purge (MODULO-205, MODULO-208)

    def distill_session_artifacts(
        self,
        session_bundle: Mapping[str, Any],
        *,
        target_custody_tier: str | None = None,
        target_tlp: str | None = None,
        model_profile: str | None = None,
        allow_cloud_llm: bool = False,
    ) -> dict[str, Any]:
        return distill_session_artifacts(
            session_bundle,
            target_custody_tier=target_custody_tier,
            target_tlp=target_tlp,
            model_profile=model_profile,
            allow_cloud_llm=allow_cloud_llm,
        )

    def purge_enclave(
        self,
        enclave_id: str,
        custody_tier: PurgeableCustodyTier | str,
        stores: Mapping[str, Any] | Sequence[Any],
        *,
        signed_order: Mapping[str, Any] | None,
        trusted_public_keys: Mapping[str, str] | None = None,
        shred_passes: int = 2,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if token_scopes is not None:
            mcp_auth.require_kb_scope(token_scopes, enclave_id, "admin")
        resolved_stores: Mapping[str, Any] | Sequence[Any] = stores
        if isinstance(stores, Mapping) and ("kb_ids" in stores or "kb_id" in stores):
            expanded = dict(stores)
            kb_ids_raw = expanded.pop("kb_ids", None)
            single_kb_id = expanded.pop("kb_id", None)
            kb_id_list: list[str] = []
            if isinstance(single_kb_id, str) and single_kb_id.strip():
                kb_id_list.append(single_kb_id.strip())
            if isinstance(kb_ids_raw, Sequence) and not isinstance(kb_ids_raw, (str, bytes)):
                kb_id_list.extend(str(x).strip() for x in kb_ids_raw if str(x).strip())
            existing_kbs = list(expanded.get("noesis_kbs", ()))
            for kb_id in kb_id_list:
                existing_kbs.append(self.kb_registry.kb_get(kb_id))
            expanded["noesis_kbs"] = existing_kbs
            resolved_stores = expanded
        return purge_enclave(
            enclave_id,
            custody_tier,
            resolved_stores,
            signed_order=signed_order,
            trusted_public_keys=trusted_public_keys,
            shred_passes=shred_passes,
        )

    # ADR-0017 Chora CSR Graph Kernel & Quantitative Claim Auditing (NOESIS-3510)

    def export_bitemporal_csr(
        self,
        kb_id: str,
        *,
        valid_at: str,
        known_at: str,
        custody_class: str | None = None,
        edge_types: Sequence[str] | None = None,
        weight_attr: str = "confidence",
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        record = self.kb_registry.kb_get(kb_id)
        effective_custody = custody_class or record.manifest.custody_class
        with self.kb_registry.open_store(kb_id, read_only=True) as store:
            return export_bitemporal_csr(
                store,
                valid_at=valid_at,
                known_at=known_at,
                custody_class=effective_custody,
                edge_types=edge_types,
                weight_attr=weight_attr,
            )

    def analyze_bitemporal_kg_via_chora(
        self,
        csr_payload: Mapping[str, Any] | None = None,
        *,
        kb_id: str | None = None,
        valid_at: str | None = None,
        known_at: str | None = None,
        custody_class: str | None = None,
        edge_types: Sequence[str] | None = None,
        weight_attr: str = "confidence",
        operators: Sequence[str] = ("pagerank", "centrality", "wcc"),
        chora_endpoint: str | None = None,
        traceparent: str | None = None,
        http_client: ChoraHttpClient | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        payload_to_send: Mapping[str, Any]
        if csr_payload is not None:
            payload_to_send = csr_payload
        else:
            if not kb_id or not valid_at or not known_at:
                raise NoesisError(
                    "invalid_query",
                    "analyze_bitemporal_kg_via_chora requires either csr_payload or (kb_id, valid_at, known_at)",
                )
            payload_to_send = self.export_bitemporal_csr(
                kb_id,
                valid_at=valid_at,
                known_at=known_at,
                custody_class=custody_class,
                edge_types=edge_types,
                weight_attr=weight_attr,
                token_scopes=token_scopes,
            )
        return analyze_bitemporal_kg_via_chora(
            payload_to_send,
            operators=operators,
            chora_endpoint=chora_endpoint,
            traceparent=traceparent,
            http_client=http_client,
        )

    def audit_quantitative_claim(
        self,
        claim_spec: Mapping[str, Any],
        *,
        chora_runner: ChoraModelRunner | None = None,
        kb_spans: Mapping[str, Any] | Sequence[Any] | None = None,
        allow_caller_assumed: bool = False,
    ) -> dict[str, Any]:
        return audit_quantitative_claim(
            claim_spec,
            chora_runner=chora_runner,
            kb_spans=kb_spans,
            allow_caller_assumed=allow_caller_assumed,
        )

    # ADR-0021 Logos Bitemporal KG Deduction, Epistemic Fragility Cutsets & Normative Z3 (LOGOS-228, LOGOS-229)

    def run_bitemporal_kg_deduction(
        self,
        kb_id: str,
        *,
        valid_at: str | None,
        known_at: str,
        templates: Sequence[str] = ("ownership_rollup.dl", "bitemporal_conflict.dl"),
        custody_class: str | None = None,
        functional_predicates: Sequence[str] | None = None,
        control_threshold: float = 0.25,
        logos_endpoint: str | None = None,
        logos_client: LogosHttpClient | None = None,
        traceparent: str | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        record = self.kb_registry.kb_get(kb_id)
        effective_custody = custody_class or record.manifest.custody_class
        with self.kb_registry.open_store(kb_id, read_only=True) as store:
            return run_bitemporal_kg_deduction(
                store,
                valid_at=valid_at,
                known_at=known_at,
                templates=templates,
                custody_class=effective_custody,
                functional_predicates=functional_predicates,
                control_threshold=control_threshold,
                logos_endpoint=logos_endpoint,
                logos_client=logos_client,
                traceparent=traceparent,
            )

    def compute_epistemic_fragility_cutset(
        self,
        kb_id: str,
        claim_assertion_id: str,
        *,
        valid_at: str,
        known_at: str,
        custody_class: str | None = None,
        max_hops: int = 6,
        support_paths: Sequence[Sequence[str]] | None = None,
        logos_endpoint: str | None = None,
        logos_client: LogosHttpClient | None = None,
        traceparent: str | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        record = self.kb_registry.kb_get(kb_id)
        effective_custody = custody_class or record.manifest.custody_class
        with self.kb_registry.open_store(kb_id, read_only=True) as store:
            return compute_epistemic_fragility_cutset(
                store,
                claim_assertion_id,
                valid_at=valid_at,
                known_at=known_at,
                custody_class=effective_custody,
                max_hops=max_hops,
                support_paths=support_paths,
                logos_endpoint=logos_endpoint,
                logos_client=logos_client,
                traceparent=traceparent,
            )

    def check_spdx_license_compliance(
        self,
        dependencies: Sequence[Mapping[str, Any]],
        target_license: str,
        *,
        linking_mode: str = "static",
        dependency_edges: Sequence[Mapping[str, Any]] | None = None,
        root_package: str | None = None,
        normative_rules: Sequence[Mapping[str, Any]] | None = None,
        custody_class: str = "topical_corpus",
        logos_endpoint: str | None = None,
        logos_client: LogosHttpClient | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        return check_spdx_license_compliance(
            dependencies,
            target_license,
            linking_mode=linking_mode,
            dependency_edges=dependency_edges,
            root_package=root_package,
            normative_rules=normative_rules,
            custody_class=custody_class,
            logos_endpoint=logos_endpoint,
            logos_client=logos_client,
            traceparent=traceparent,
        )

    def check_regulatory_crosswalk(
        self,
        frameworks: Sequence[str],
        evidence_artifacts: Sequence[Mapping[str, Any]],
        *,
        retention_mandates: Sequence[Mapping[str, Any]] | None = None,
        controls: Sequence[Mapping[str, Any]] | None = None,
        normative_rules: Sequence[Mapping[str, Any]] | None = None,
        as_of: str | None = None,
        custody_class: str = "topical_corpus",
        logos_endpoint: str | None = None,
        logos_client: LogosHttpClient | None = None,
        traceparent: str | None = None,
    ) -> dict[str, Any]:
        return check_regulatory_crosswalk(
            frameworks,
            evidence_artifacts,
            retention_mandates=retention_mandates,
            controls=controls,
            normative_rules=normative_rules,
            as_of=as_of,
            custody_class=custody_class,
            logos_endpoint=logos_endpoint,
            logos_client=logos_client,
            traceparent=traceparent,
        )

    # ADR-0022 Laplace Verified Postmortem & Crash Signature Store (#3041)

    def ingest_laplace_postmortem(
        self,
        kb_id: str,
        *,
        receipt: Mapping[str, Any],
        slice_v1: Mapping[str, Any],
        custody_tier: LaplaceCustodyTier | str = "d005_software_security",
        transcript_sha256: str | None = None,
        audit_id: str | None = None,
        engagement_id: str | None = None,
        target_name: str | None = None,
        valid_from: str | None = None,
        valid_to: str | None = None,
        recorded_at: str | None = None,
        origin_cluster_id: str | None = None,
        include_sanitized_slice: bool = False,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "write", token_scopes)
        with self.kb_registry.open_store(kb_id, read_only=False) as store:
            return ingest_laplace_postmortem(
                store,
                receipt=receipt,
                slice_v1=slice_v1,
                custody_tier=custody_tier,
                transcript_sha256=transcript_sha256,
                audit_id=audit_id,
                engagement_id=engagement_id,
                target_name=target_name,
                valid_from=valid_from,
                valid_to=valid_to,
                recorded_at=recorded_at,
                origin_cluster_id=origin_cluster_id,
                include_sanitized_slice=include_sanitized_slice,
            )

    def correlate_laplace_crash_signatures(
        self,
        kb_id: str,
        *,
        slice_v1_or_signature: Mapping[str, Any] | str,
        custody_tier: LaplaceCustodyTier | str = "d005_software_security",
        limit: int = 10,
        min_score: float = 0.2,
        engagement_id: str | None = None,
        valid_at: str | None = None,
        known_at: str | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        with self.kb_registry.open_store(kb_id, read_only=True) as store:
            return correlate_laplace_crash_signatures(
                store,
                slice_v1_or_signature=slice_v1_or_signature,
                custody_tier=custody_tier,
                limit=limit,
                min_score=min_score,
                engagement_id=engagement_id,
                valid_at=valid_at,
                known_at=known_at,
            )

    # NOESIS-3501 Lockfile-Pinned API Grounding, NOESIS-3502 Temporal Audit & Wave 4 #049 Publish Gate

    def index_lockfile_apis(
        self,
        kb_id: str,
        lockfile_paths: Sequence[str | Path] = (),
        *,
        api_docs: Sequence[str | Path | Mapping[str, Any]] | None = None,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "write", token_scopes)
        with self.kb_registry.open_store(kb_id, read_only=False) as store:
            return index_lockfile_apis(store, lockfile_paths, api_docs=api_docs)

    def lookup_pinned_api(
        self,
        kb_id: str,
        *,
        ecosystem: str,
        package: str,
        version: str,
        symbol: str | None = None,
        max_bytes: int = 2048,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        self._check_kb_access(kb_id, "read", token_scopes)
        with self.kb_registry.open_store(kb_id, read_only=True) as store:
            return lookup_pinned_api(
                store,
                ecosystem=ecosystem,
                package=package,
                version=version,
                symbol=symbol,
                max_bytes=max_bytes,
            )

    def verify_epistemic_publish_gate(
        self,
        manuscript_claims: Sequence[Mapping[str, Any]],
        *,
        kb_id: str | None = None,
        target_tlp: str = "TLP:CLEAR",
        valid_at: str | None = None,
        known_at: str | None = None,
        source_documents: Mapping[str, str] | None = None,
        custody_class: str | None = None,
        custody_tier: str | None = None,
        raise_on_error: bool = False,
        token_scopes: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        if kb_id is not None:
            self._check_kb_access(kb_id, "read", token_scopes)
            record = self.kb_registry.kb_get(kb_id)
            return verify_epistemic_publish_gate(
                record,
                manuscript_claims,
                target_tlp=target_tlp,
                valid_at=valid_at,
                known_at=known_at,
                source_documents=source_documents,
                custody_class=custody_class,
                custody_tier=custody_tier,
                raise_on_error=raise_on_error,
            )
        return verify_epistemic_publish_gate(
            None,
            manuscript_claims,
            target_tlp=target_tlp,
            valid_at=valid_at,
            known_at=known_at,
            source_documents=source_documents,
            custody_class=custody_class,
            custody_tier=custody_tier,
            raise_on_error=raise_on_error,
        )

    # ADR-0023 career dossier: import, employer conflicts, grounding and ranking

    def import_career_dossier(
        self, notes: Sequence[Mapping[str, Any]], *, token_scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        self._check_kb_access(career.DOSSIER_KB, "admin", token_scopes)
        return career.import_dossier(self.kb_registry, notes)

    def read_career_dossier(self, *, token_scopes: Sequence[str] | None = None) -> dict[str, Any]:
        self._check_kb_access(career.DOSSIER_KB, "read", token_scopes)
        return career.read_dossier(self.kb_registry.kb_get(career.DOSSIER_KB))

    def check_employer_conflict(self, vacancy: Mapping[str, Any]) -> dict[str, Any]:
        return career.check_employer_conflict(self.settings.airgap_bloom, vacancy)

    def verify_career_bundle(
        self, bundle: Mapping[str, Any], *, token_scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        self._check_kb_access(career.DOSSIER_KB, "read", token_scopes)
        return career.verify_career_bundle(
            self.kb_registry.kb_get(career.DOSSIER_KB),
            bundle,
            signing_key=career.load_key(self.settings.publish_gate_key),
        )

    def rank_vacancies(
        self, vacancies: Sequence[Mapping[str, Any]], *, most: int = 20, token_scopes: Sequence[str] | None = None
    ) -> dict[str, Any]:
        self._check_kb_access(career.DOSSIER_KB, "read", token_scopes)
        return career.rank_vacancies(self.kb_registry.kb_get(career.DOSSIER_KB), vacancies, most=most)

    def verify_duckdb_bitemporal_hygiene(self) -> dict[str, Any]:
        return verify_duckdb_bitemporal_hygiene()

    # Work in the background

    def drain(self) -> int:
        """Take documents from the queue. One that is wrong is marked failed, with the reason."""
        done = 0
        while waiting := self.control.waiting():
            jobs: list[tuple[int, Any]] = []
            for row in waiting:
                try:
                    given = json.loads(row["document"])
                    at = given.pop("recorded_at", None)
                    jobs.append(
                        (
                            row["sequence"],
                            self.warehouse.ingest_later(
                                Document(**given | {"upstream": tuple(given.get("upstream", ()))}), recorded_at=at
                            ),
                        )
                    )
                except (NoesisError, TypeError, ValueError) as error:
                    self.control.ingested(row["sequence"], "failed", str(error))
            for sequence, job in jobs:
                try:
                    self.control.ingested(sequence, "done", job.result().pub_id)
                    done += 1
                except NoesisError as error:
                    self.control.ingested(sequence, "failed", str(error))
        return done

    def tick(self) -> dict[str, int]:
        """One round of what the server does on its own. A part that fails is logged, and the others still run."""
        found = {"ingested": 0, "matchers": 0, "alerts": 0}

        def attempt(name: str, what: str, work: Any) -> None:
            try:
                found[name] += work()
            except Exception as error:  # noqa: BLE001 - one bad pack or monitor must not stop the rest
                log.warning("%s: %s", what, error)

        attempt("ingested", "ingest queue", self.drain)
        for pack in self.packs.all().values():
            for matcher in pack.matchers if pack.status == "active" else ():
                attempt("matchers", f"matcher {matcher}", lambda p=pack, m=matcher: self._take_over(p, m))
        attempt("alerts", "Metron's alerts", lambda: monitors.from_metron(self))
        for watch in self.control.watches(active=True):
            attempt("alerts", f"monitor {watch['id']}", lambda w=watch: monitors.check(self, w))
        return found

    def _take_over(self, pack: Pack, matcher: str) -> int:
        """Only if Metron published something new."""
        try:
            current = self.federation.manifest(f"{matcher}_review").get("current")
        except NoesisError as error:
            if error.code == "not_published":
                return 0
            raise
        if current == self.control.cursor(f"match:{pack.area}:{matcher}"):
            return 0
        self._matched(pack, matcher)
        return 1


class Worker(threading.Thread):
    """Calls ``tick`` again and again until it is stopped."""

    def __init__(self, service: Service) -> None:
        super().__init__(name="noesis-worker", daemon=True)
        self.service = service
        self._stop_now = threading.Event()

    def run(self) -> None:
        while not self._stop_now.is_set():
            try:
                self.service.tick()
            except Exception:
                log.exception("the background round failed")
            self._stop_now.wait(self.service.settings.tick_seconds)

    def stop(self) -> None:
        self._stop_now.set()
        if self.is_alive():
            self.join(timeout=60)
