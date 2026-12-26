"""Multi-Corpus Knowledge Base Registry & Append-Only KG Store (ADR-009 / NOESIS-3301).

Manages isolated DuckDB Knowledge Bases (``kb_id``) backed by declarative ``kb.toml`` manifests
(``noesis.kb-manifest-v1``), four custody classes, fail-closed append-only assertion guards,
and verifiable snapshot export/verification.
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import duckdb

from ..errors import NoesisError
from ..times import now, parse

MANIFEST_SCHEMA = "noesis.kb-manifest-v1"
SNAPSHOT_SCHEMA = "noesis.kb-snapshot-v1"
PREDICATES_SCHEMA = "noesis.kg-predicates-v1"

CUSTODY_CLASSES: tuple[str, ...] = (
    "public_reference",
    "topical_corpus",
    "engagement_airgap",
    "owner_private",
)
RESTRICTED_CUSTODY_CLASSES: frozenset[str] = frozenset({"engagement_airgap", "owner_private"})
VALID_STANCES: frozenset[str] = frozenset({"SUPPORTS", "REFUTES"})
VALID_DERIVATIONS: frozenset[str] = frozenset({"EXTRACTED", "TABULAR_METRON", "LOGOS_INFERRED"})
VALID_LOCATOR_KINDS: frozenset[str] = frozenset({"utf8_char_range", "pdf_bbox", "metron_row_key", "zktls_presentation"})
VALID_ENTITY_KINDS: frozenset[str] = frozenset(
    {"organization", "person_public", "location", "software_pkg", "statute", "asset", "concept", "event"}
)

_KB_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_DECIMAL_RE = re.compile(r"^[0-9]{3}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_KG_DIR = Path(__file__).resolve().parent
SCHEMA_SQL_PATH = _KG_DIR / "schema.sql"
DEFAULT_PREDICATES_PATH = _KG_DIR / "predicates.toml"

_PROTECTED_TABLES = ("kg_assertions", "kg_evidence_spans")
_FORBIDDEN_VERBS_RE = re.compile(
    r"\b(UPDATE|DELETE|TRUNCATE|DROP|ALTER|MERGE|REPLACE)\b",
    re.IGNORECASE,
)
_ON_CONFLICT_UPDATE_RE = re.compile(r"\bON\s+CONFLICT\b[\s\S]*\bDO\s+UPDATE\b", re.IGNORECASE)
_INSERT_OR_REPLACE_RE = re.compile(r"\bINSERT\s+OR\s+REPLACE\b", re.IGNORECASE)


class ImmutableAssertionError(NoesisError):
    """Raised fail-closed whenever arbitrary SQL attempts to mutate or delete ``kg_assertions``."""

    def __init__(self, message: str) -> None:
        super().__init__("immutable_assertion_error", message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _strip_sql_literals_and_comments(sql: str) -> str:
    """Remove comments and single-quoted string literals so table/verb detection cannot be bypassed."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", sql)
    no_line = re.sub(r"--[^\n]*", " ", no_block)
    return re.sub(r"'(?:''|[^'])*'", "''", no_line)


def assert_sql_allowed(sql: str) -> None:
    """Fail-closed SQL guard enforcing append-only immutability on ``kg_assertions`` and ``kg_evidence_spans``."""
    cleaned = _strip_sql_literals_and_comments(sql)
    for stmt in cleaned.split(";"):
        text = stmt.strip()
        if not text:
            continue
        lowered = text.lower()
        targets_protected = any(
            re.search(rf"(?:^|[\s.,\"`(]){table}(?:$|[\s.,\"`)])", lowered) for table in _PROTECTED_TABLES
        )
        if not targets_protected:
            continue
        if (
            _FORBIDDEN_VERBS_RE.search(text)
            or _INSERT_OR_REPLACE_RE.search(text)
            or _ON_CONFLICT_UPDATE_RE.search(text)
        ):
            raise ImmutableAssertionError(
                "kg_assertions and kg_evidence_spans are append-only; use supersede_assertion() instead of UPDATE/DELETE"
            )


def slugify_wiki_title(name: str) -> str:
    """Create a deterministic, collision-safe Modulo wiki slug."""
    cleaned = re.sub(r"[\[\]|#^<>:/\\]+", " ", name.strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if not cleaned:
        raise NoesisError("invalid_entity", "canonical_name cannot be empty")
    return cleaned


@dataclass(frozen=True)
class PredicateDef:
    name: str
    display_label: str
    inverse_label: str
    functional: bool = False
    symmetric: bool = False
    requires_unit: bool = False
    allow_object_entity: bool = True
    allow_literal_num: bool = False
    allow_literal_text: bool = False
    decimal_divisions: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return asdict(self) | {"decimal_divisions": list(self.decimal_divisions)}


def load_predicates(path: Path | None = None) -> dict[str, PredicateDef]:
    target = path or DEFAULT_PREDICATES_PATH
    if not target.is_file():
        raise NoesisError("missing_predicates", f"predicate profile not found: {target}")
    raw = tomllib.loads(target.read_text(encoding="utf-8"))
    if raw.get("schema") != PREDICATES_SCHEMA:
        raise NoesisError("invalid_predicates", f"{target} must declare schema = {PREDICATES_SCHEMA!r}")
    table = raw.get("predicates")
    if not isinstance(table, Mapping) or not table:
        raise NoesisError("invalid_predicates", f"{target} defines no predicates")
    found: dict[str, PredicateDef] = {}
    for name, cfg in table.items():
        if not isinstance(cfg, Mapping):
            raise NoesisError("invalid_predicates", f"predicate {name!r} must be a TOML table")
        found[str(name)] = PredicateDef(
            name=str(name),
            display_label=str(cfg.get("display_label", name)),
            inverse_label=str(cfg.get("inverse_label", name)),
            functional=bool(cfg.get("functional", False)),
            symmetric=bool(cfg.get("symmetric", False)),
            requires_unit=bool(cfg.get("requires_unit", False)),
            allow_object_entity=bool(cfg.get("allow_object_entity", True)),
            allow_literal_num=bool(cfg.get("allow_literal_num", False)),
            allow_literal_text=bool(cfg.get("allow_literal_text", False)),
            decimal_divisions=tuple(str(d) for d in cfg.get("decimal_divisions", ())),
        )
    return found


@dataclass(frozen=True)
class KbFederationConfig:
    attach_readonly_kbs: tuple[str, ...] = ()
    metron_packs: tuple[str, ...] = ()
    entity_crosswalk: str = "d000_identifiers"

    def as_dict(self) -> dict[str, Any]:
        return {
            "attach_readonly_kbs": list(self.attach_readonly_kbs),
            "metron_packs": list(self.metron_packs),
            "entity_crosswalk": self.entity_crosswalk,
        }


@dataclass(frozen=True)
class KbPolicyConfig:
    allow_live_network: bool = False
    allow_public_garden_export: bool = False
    person_research: bool = False
    min_independent_origins: int = 2
    predicate_profile: str = "predicates.toml"

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KbCorpusSpec:
    id: str
    kind: str = "local_dir"
    path: str = ""
    decimal_division: str = "000"
    extract_kg: bool = True

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KbManifest:
    kb_id: str
    title: str
    custody_class: str
    db_path: str
    capture_root: str
    federation: KbFederationConfig = field(default_factory=KbFederationConfig)
    policy: KbPolicyConfig = field(default_factory=KbPolicyConfig)
    corpora: tuple[KbCorpusSpec, ...] = ()
    schema: str = MANIFEST_SCHEMA

    def __post_init__(self) -> None:
        if self.schema != MANIFEST_SCHEMA:
            raise NoesisError("invalid_kb_manifest", f"manifest schema must be {MANIFEST_SCHEMA!r}")
        if not _KB_ID_RE.fullmatch(self.kb_id):
            raise NoesisError(
                "invalid_kb_id",
                f"kb_id {self.kb_id!r} must match [a-z][a-z0-9_-]{{0,63}}",
            )
        if not self.title.strip():
            raise NoesisError("invalid_kb_manifest", "title must be non-empty")
        if self.custody_class not in CUSTODY_CLASSES:
            raise NoesisError(
                "invalid_custody_class",
                f"custody_class {self.custody_class!r} must be one of {', '.join(CUSTODY_CLASSES)}",
            )
        if self.policy.min_independent_origins < 1:
            raise NoesisError("invalid_kb_manifest", "min_independent_origins must be >= 1")
        for corpus in self.corpora:
            if not _DECIMAL_RE.fullmatch(corpus.decimal_division):
                raise NoesisError(
                    "invalid_kb_manifest",
                    f"corpus {corpus.id!r} decimal_division {corpus.decimal_division!r} must be 3 digits",
                )
        # Enforce automatic custody invariants unconditionally.
        enforced_garden = (
            False if self.custody_class in RESTRICTED_CUSTODY_CLASSES else self.policy.allow_public_garden_export
        )
        enforced_network = False if self.custody_class == "engagement_airgap" else self.policy.allow_live_network
        if (
            enforced_garden != self.policy.allow_public_garden_export
            or enforced_network != self.policy.allow_live_network
        ):
            object.__setattr__(
                self,
                "policy",
                KbPolicyConfig(
                    allow_live_network=enforced_network,
                    allow_public_garden_export=enforced_garden,
                    person_research=self.policy.person_research,
                    min_independent_origins=self.policy.min_independent_origins,
                    predicate_profile=self.policy.predicate_profile,
                ),
            )

    @property
    def is_restricted(self) -> bool:
        return self.custody_class in RESTRICTED_CUSTODY_CLASSES

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "kb_id": self.kb_id,
            "title": self.title,
            "custody_class": self.custody_class,
            "db_path": self.db_path,
            "capture_root": self.capture_root,
            "federation": self.federation.as_dict(),
            "policy": self.policy.as_dict(),
            "corpora": [c.as_dict() for c in self.corpora],
        }

    def to_toml(self) -> str:
        return dump_kb_manifest(self)

    def sha256(self) -> str:
        return _sha256_text(self.to_toml())


def _toml_str(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _toml_list(values: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_str(v) for v in values) + "]"


def _toml_bool(value: bool) -> str:
    return "true" if value else "false"


def dump_kb_manifest(manifest: KbManifest) -> str:
    lines = [
        f"schema = {_toml_str(manifest.schema)}",
        f"kb_id = {_toml_str(manifest.kb_id)}",
        f"title = {_toml_str(manifest.title)}",
        f"custody_class = {_toml_str(manifest.custody_class)}",
        f"db_path = {_toml_str(manifest.db_path)}",
        f"capture_root = {_toml_str(manifest.capture_root)}",
        "",
        "[federation]",
        f"attach_readonly_kbs = {_toml_list(manifest.federation.attach_readonly_kbs)}",
        f"metron_packs = {_toml_list(manifest.federation.metron_packs)}",
        f"entity_crosswalk = {_toml_str(manifest.federation.entity_crosswalk)}",
        "",
        "[policy]",
        f"allow_live_network = {_toml_bool(manifest.policy.allow_live_network)}",
        f"allow_public_garden_export = {_toml_bool(manifest.policy.allow_public_garden_export)}",
        f"person_research = {_toml_bool(manifest.policy.person_research)}",
        f"min_independent_origins = {manifest.policy.min_independent_origins}",
        f"predicate_profile = {_toml_str(manifest.policy.predicate_profile)}",
    ]
    for corpus in manifest.corpora:
        lines.extend(
            [
                "",
                "[[corpora]]",
                f"id = {_toml_str(corpus.id)}",
                f"kind = {_toml_str(corpus.kind)}",
                f"path = {_toml_str(corpus.path)}",
                f"decimal_division = {_toml_str(corpus.decimal_division)}",
                f"extract_kg = {_toml_bool(corpus.extract_kg)}",
            ]
        )
    return "\n".join(lines) + "\n"


def _default_db_path(kb_id: str, custody_class: str) -> str:
    if custody_class == "engagement_airgap":
        return f"airgap_{kb_id}.duckdb"
    if custody_class == "owner_private":
        return f"private/{kb_id}.duckdb"
    return f"{kb_id}.duckdb"


def parse_kb_manifest(raw: Mapping[str, Any] | str | Path) -> KbManifest:
    if isinstance(raw, Path):
        if not raw.is_file():
            raise NoesisError("missing_kb_manifest", f"manifest file not found: {raw}")
        data: Mapping[str, Any] = tomllib.loads(raw.read_text(encoding="utf-8"))
    elif isinstance(raw, str):
        data = tomllib.loads(raw)
    else:
        data = raw

    schema = str(data.get("schema", MANIFEST_SCHEMA))
    kb_id = str(data.get("kb_id", "")).strip()
    title = str(data.get("title", kb_id)).strip()
    custody_class = str(data.get("custody_class", "topical_corpus")).strip()
    db_path = str(data.get("db_path") or _default_db_path(kb_id, custody_class)).strip()
    capture_root = str(data.get("capture_root") or f"captures/{kb_id}").strip()

    fed_raw = data.get("federation") or {}
    if not isinstance(fed_raw, Mapping):
        raise NoesisError("invalid_kb_manifest", "[federation] must be a mapping")
    federation = KbFederationConfig(
        attach_readonly_kbs=tuple(str(x) for x in fed_raw.get("attach_readonly_kbs", ())),
        metron_packs=tuple(str(x) for x in fed_raw.get("metron_packs", ())),
        entity_crosswalk=str(fed_raw.get("entity_crosswalk", "d000_identifiers")),
    )

    pol_raw = data.get("policy") or {}
    if not isinstance(pol_raw, Mapping):
        raise NoesisError("invalid_kb_manifest", "[policy] must be a mapping")
    default_garden = custody_class not in RESTRICTED_CUSTODY_CLASSES
    policy = KbPolicyConfig(
        allow_live_network=bool(pol_raw.get("allow_live_network", False)),
        allow_public_garden_export=bool(pol_raw.get("allow_public_garden_export", default_garden)),
        person_research=bool(pol_raw.get("person_research", False)),
        min_independent_origins=int(pol_raw.get("min_independent_origins", 2)),
        predicate_profile=str(pol_raw.get("predicate_profile", "predicates.toml")),
    )

    corpora_raw = data.get("corpora") or ()
    corpora: list[KbCorpusSpec] = []
    for item in corpora_raw:
        if not isinstance(item, Mapping):
            raise NoesisError("invalid_kb_manifest", "[[corpora]] entries must be mappings")
        corpora.append(
            KbCorpusSpec(
                id=str(item.get("id", "")).strip(),
                kind=str(item.get("kind", "local_dir")).strip(),
                path=str(item.get("path", "")).strip(),
                decimal_division=str(item.get("decimal_division", "000")).strip(),
                extract_kg=bool(item.get("extract_kg", True)),
            )
        )

    return KbManifest(
        kb_id=kb_id,
        title=title,
        custody_class=custody_class,
        db_path=db_path,
        capture_root=capture_root,
        federation=federation,
        policy=policy,
        corpora=tuple(corpora),
        schema=schema,
    )


@dataclass(frozen=True)
class EntityInput:
    entity_id: str
    entity_kind: str
    canonical_name: str
    decimal_division: str = "000"
    wiki_slug: str | None = None
    summary_cited: str | None = None
    wikidata_qid: str | None = None
    lei: str | None = None
    ror_id: str | None = None
    cpe_or_purl: str | None = None
    person_research_flag: bool = False
    recorded_at: str | None = None


@dataclass(frozen=True)
class EvidenceSpanInput:
    span_id: str
    artifact_sha256: str
    locator_kind: str
    quote_sha256: str
    start_offset: int | None = None
    end_offset: int | None = None
    bbox_json: str | None = None
    row_primary_key: str | None = None


@dataclass(frozen=True)
class AssertionInput:
    subject_id: str
    predicate: str
    origin_cluster_id: str
    object_entity_id: str | None = None
    literal_num: float | None = None
    literal_text: str | None = None
    unit_ucum: str | None = None
    ci_lower: float | None = None
    ci_upper: float | None = None
    sample_size_n: int | None = None
    stance: str = "SUPPORTS"
    derivation_kind: str = "EXTRACTED"
    valid_from: str | None = None
    valid_to: str | None = None
    recorded_at: str | None = None
    logos_receipt_id: str | None = None
    assertion_id: str | None = None


def compute_assertion_id(kb_id: str, assertion: AssertionInput) -> str:
    payload = {
        "kb_id": kb_id,
        "subject_id": assertion.subject_id,
        "predicate": assertion.predicate,
        "object_entity_id": assertion.object_entity_id,
        "literal_num": assertion.literal_num,
        "literal_text": assertion.literal_text,
        "unit_ucum": assertion.unit_ucum,
        "stance": assertion.stance,
        "derivation_kind": assertion.derivation_kind,
        "origin_cluster_id": assertion.origin_cluster_id,
        "valid_from": assertion.valid_from,
        "valid_to": assertion.valid_to,
        "recorded_at": assertion.recorded_at or "",
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return f"asrt_{_sha256_text(canonical)[:24]}"


def _validate_sha256(value: str, field_name: str) -> None:
    if not _SHA256_RE.fullmatch(value):
        raise NoesisError("invalid_digest", f"{field_name} must be a 64-char lowercase hex SHA-256")


def _normalize_arrow_value(value: Any) -> Any:
    if isinstance(value, datetime.datetime):
        aware = value if value.tzinfo else value.replace(tzinfo=datetime.UTC)
        return aware.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value


def _cursor_rows_via_arrow(cursor: duckdb.DuckDBPyConnection) -> list[tuple[Any, ...]]:
    table = cursor.arrow().read_all()
    columns = table.column_names
    return [tuple(_normalize_arrow_value(row[col]) for col in columns) for row in table.to_pylist()]


class KgStore:
    """Guarded DuckDB store for one isolated Knowledge Base (append-only assertions)."""

    def __init__(
        self,
        db_path: Path,
        manifest: KbManifest | None = None,
        *,
        read_only: bool = False,
        predicates_path: Path | None = None,
        memory: str = "512MB",
        threads: int = 2,
    ) -> None:
        self.db_path = db_path
        self.read_only = read_only
        self.manifest = manifest
        self.predicates = load_predicates(predicates_path)
        if not read_only:
            db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._conn = duckdb.connect(
                str(db_path),
                read_only=read_only,
                config={"memory_limit": memory, "threads": str(threads)},
            )
        except duckdb.IOException as error:
            raise NoesisError("kb_unavailable", f"cannot open KB database {db_path}: {error}") from error
        if not read_only:
            self._init_schema()
            if manifest is not None:
                self._sync_metadata(manifest)
                if manifest.is_restricted:
                    with contextlib.suppress(OSError):
                        os.chmod(db_path, 0o600)

    def __enter__(self) -> KgStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    @property
    def kb_id(self) -> str:
        if self.manifest is not None:
            return self.manifest.kb_id
        row = self._conn.execute("SELECT kb_id FROM kb_metadata LIMIT 1").fetchone()
        if row is None:
            raise NoesisError("invalid_kb", f"KB at {self.db_path} has no kb_metadata row")
        return str(row[0])

    def _init_schema(self) -> None:
        ddl = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
        self._conn.execute(ddl)

    def _sync_metadata(self, manifest: KbManifest) -> None:
        existing = self._conn.execute("SELECT kb_id FROM kb_metadata WHERE kb_id = ?", [manifest.kb_id]).fetchone()
        digest = manifest.sha256()
        if existing is None:
            self._conn.execute(
                """INSERT INTO kb_metadata
                   (kb_id, title, custody_class, manifest_sha256, allow_garden_export, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                [
                    manifest.kb_id,
                    manifest.title,
                    manifest.custody_class,
                    digest,
                    manifest.policy.allow_public_garden_export,
                    now(),
                ],
            )
        else:
            self._conn.execute(
                """UPDATE kb_metadata
                   SET title = ?, custody_class = ?, manifest_sha256 = ?, allow_garden_export = ?
                   WHERE kb_id = ?""",
                [
                    manifest.title,
                    manifest.custody_class,
                    digest,
                    manifest.policy.allow_public_garden_export,
                    manifest.kb_id,
                ],
            )

    def execute(self, sql: str, params: Sequence[Any] | Mapping[str, Any] | None = None) -> duckdb.DuckDBPyConnection:
        """Execute SQL through the fail-closed append-only assertion guard."""
        assert_sql_allowed(sql)
        if params is None:
            return self._conn.execute(sql)
        return self._conn.execute(sql, params)

    def fetchall(self, sql: str, params: Sequence[Any] | Mapping[str, Any] | None = None) -> list[tuple[Any, ...]]:
        cursor = self.execute(sql, params)
        try:
            return cursor.fetchall()
        except duckdb.InvalidInputException as error:
            if "pytz" not in str(error):
                raise
            return _cursor_rows_via_arrow(self.execute(sql, params))

    def fetchone(self, sql: str, params: Sequence[Any] | Mapping[str, Any] | None = None) -> tuple[Any, ...] | None:
        cursor = self.execute(sql, params)
        try:
            return cursor.fetchone()
        except duckdb.InvalidInputException as error:
            if "pytz" not in str(error):
                raise
            rows = _cursor_rows_via_arrow(self.execute(sql, params))
            return rows[0] if rows else None

    def _ensure_writable(self) -> None:
        if self.read_only:
            raise NoesisError("kb_read_only", f"KB {self.db_path} is opened read-only")

    def add_entity(self, entity: EntityInput) -> dict[str, Any]:
        self._ensure_writable()
        if entity.entity_kind not in VALID_ENTITY_KINDS:
            raise NoesisError(
                "invalid_entity",
                f"entity_kind {entity.entity_kind!r} must be one of {sorted(VALID_ENTITY_KINDS)}",
            )
        if not _DECIMAL_RE.fullmatch(entity.decimal_division):
            raise NoesisError("invalid_entity", f"decimal_division {entity.decimal_division!r} must be 3 digits")
        if entity.lei is not None and len(entity.lei) != 20:
            raise NoesisError("invalid_entity", "lei must be exactly 20 characters")
        slug = slugify_wiki_title(entity.wiki_slug or entity.canonical_name)
        recorded = parse(entity.recorded_at) if entity.recorded_at else now()
        self._conn.execute(
            """INSERT INTO kg_entities
               (entity_id, kb_id, entity_kind, canonical_name, wiki_slug, summary_cited,
                decimal_division, wikidata_qid, lei, ror_id, cpe_or_purl,
                person_research_flag, recorded_at, superseded_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CAST(? AS TIMESTAMPTZ), NULL)""",
            [
                entity.entity_id,
                self.kb_id,
                entity.entity_kind,
                entity.canonical_name,
                slug,
                entity.summary_cited,
                entity.decimal_division,
                entity.wikidata_qid,
                entity.lei,
                entity.ror_id,
                entity.cpe_or_purl,
                entity.person_research_flag,
                recorded,
            ],
        )
        return {
            "entity_id": entity.entity_id,
            "kb_id": self.kb_id,
            "entity_kind": entity.entity_kind,
            "canonical_name": entity.canonical_name,
            "wiki_slug": slug,
            "decimal_division": entity.decimal_division,
            "recorded_at": recorded,
        }

    def merge_entity(self, obsolete_entity_id: str, surviving_entity_id: str) -> None:
        self._ensure_writable()
        if obsolete_entity_id == surviving_entity_id:
            raise NoesisError("invalid_entity_merge", "cannot merge an entity into itself")
        for eid in (obsolete_entity_id, surviving_entity_id):
            if not self._conn.execute("SELECT 1 FROM kg_entities WHERE entity_id = ?", [eid]).fetchone():
                raise NoesisError("unknown_entity", f"unknown entity_id: {eid!r}")
        self._conn.execute(
            "UPDATE kg_entities SET superseded_by = ? WHERE entity_id = ?",
            [surviving_entity_id, obsolete_entity_id],
        )

    def add_alias(
        self,
        *,
        source_pack: str,
        raw_identifier: str,
        entity_id: str,
        resolution_method: str = "exact_authority",
        confidence: float = 1.0,
        receipt_or_card_id: str = "local",
        recorded_at: str | None = None,
    ) -> None:
        self._ensure_writable()
        if not 0.0 <= confidence <= 1.0:
            raise NoesisError("invalid_alias", "confidence must be between 0.0 and 1.0")
        recorded = parse(recorded_at) if recorded_at else now()
        self._conn.execute(
            """INSERT INTO kg_entity_aliases
               (source_pack, raw_identifier, entity_id, resolution_method, confidence, receipt_or_card_id, recorded_at)
               VALUES (?, ?, ?, ?, ?, ?, CAST(? AS TIMESTAMPTZ))""",
            [
                source_pack,
                raw_identifier,
                entity_id,
                resolution_method,
                float(confidence),
                receipt_or_card_id,
                recorded,
            ],
        )

    def _validate_assertion(self, assertion: AssertionInput) -> tuple[str, str, str | None, str | None]:
        pred = self.predicates.get(assertion.predicate)
        if pred is None:
            raise NoesisError(
                "unknown_predicate",
                f"predicate {assertion.predicate!r} is not in closed predicates.toml",
            )
        if assertion.stance not in VALID_STANCES:
            raise NoesisError("invalid_assertion", f"stance {assertion.stance!r} must be SUPPORTS or REFUTES")
        if assertion.derivation_kind not in VALID_DERIVATIONS:
            raise NoesisError(
                "invalid_assertion",
                f"derivation_kind {assertion.derivation_kind!r} must be one of {sorted(VALID_DERIVATIONS)}",
            )
        if assertion.literal_num is not None and not (assertion.unit_ucum and assertion.unit_ucum.strip()):
            raise NoesisError("missing_unit", "unit_ucum is mandatory whenever literal_num is non-null (INV-05/d500)")
        if pred.requires_unit and assertion.literal_num is not None and not assertion.unit_ucum:
            raise NoesisError("missing_unit", f"predicate {pred.name!r} requires unit_ucum")
        if assertion.object_entity_id is None and assertion.literal_num is None and assertion.literal_text is None:
            raise NoesisError("invalid_assertion", "assertion requires object_entity_id, literal_num, or literal_text")
        if assertion.derivation_kind == "LOGOS_INFERRED" and not assertion.logos_receipt_id:
            raise NoesisError("invalid_assertion", "LOGOS_INFERRED assertions require logos_receipt_id")
        if assertion.derivation_kind != "LOGOS_INFERRED" and assertion.logos_receipt_id is not None:
            raise NoesisError(
                "invalid_assertion", "logos_receipt_id is only allowed when derivation_kind='LOGOS_INFERRED'"
            )
        if not assertion.origin_cluster_id.strip():
            raise NoesisError("invalid_assertion", "origin_cluster_id is required (INV-03)")
        recorded = parse(assertion.recorded_at) if assertion.recorded_at else now()
        valid_from = parse(assertion.valid_from) if assertion.valid_from else None
        valid_to = parse(assertion.valid_to) if assertion.valid_to else None
        if valid_from and valid_to and valid_from > valid_to:
            raise NoesisError("invalid_time", "valid_from cannot be later than valid_to")
        assertion_id = assertion.assertion_id or compute_assertion_id(
            self.kb_id,
            AssertionInput(
                subject_id=assertion.subject_id,
                predicate=assertion.predicate,
                origin_cluster_id=assertion.origin_cluster_id,
                object_entity_id=assertion.object_entity_id,
                literal_num=assertion.literal_num,
                literal_text=assertion.literal_text,
                unit_ucum=assertion.unit_ucum,
                stance=assertion.stance,
                derivation_kind=assertion.derivation_kind,
                valid_from=valid_from,
                valid_to=valid_to,
                recorded_at=recorded,
            ),
        )
        return assertion_id, recorded, valid_from, valid_to

    def _insert_assertion_raw(
        self,
        assertion: AssertionInput,
        evidence_spans: Sequence[EvidenceSpanInput] = (),
    ) -> str:
        assertion_id, recorded, valid_from, valid_to = self._validate_assertion(assertion)
        self._conn.execute(
            """INSERT INTO kg_assertions
               (assertion_id, subject_id, predicate, object_entity_id, literal_num, literal_text,
                unit_ucum, ci_lower, ci_upper, sample_size_n, stance, derivation_kind,
                origin_cluster_id, valid_from, valid_to, recorded_at, superseded_at, superseded_by,
                logos_receipt_id)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                       CAST(? AS TIMESTAMPTZ), CAST(? AS TIMESTAMPTZ), CAST(? AS TIMESTAMPTZ), NULL, NULL, ?)""",
            [
                assertion_id,
                assertion.subject_id,
                assertion.predicate,
                assertion.object_entity_id,
                assertion.literal_num,
                assertion.literal_text,
                assertion.unit_ucum,
                assertion.ci_lower,
                assertion.ci_upper,
                assertion.sample_size_n,
                assertion.stance,
                assertion.derivation_kind,
                assertion.origin_cluster_id,
                valid_from,
                valid_to,
                recorded,
                assertion.logos_receipt_id,
            ],
        )
        for span in evidence_spans:
            self._insert_span_raw(assertion_id, span)
        return assertion_id

    def _insert_span_raw(self, assertion_id: str, span: EvidenceSpanInput) -> None:
        if span.locator_kind not in VALID_LOCATOR_KINDS:
            raise NoesisError(
                "invalid_span", f"locator_kind {span.locator_kind!r} not in {sorted(VALID_LOCATOR_KINDS)}"
            )
        _validate_sha256(span.artifact_sha256, "artifact_sha256")
        _validate_sha256(span.quote_sha256, "quote_sha256")
        self._conn.execute(
            """INSERT INTO kg_evidence_spans
               (assertion_id, span_id, artifact_sha256, locator_kind, start_offset, end_offset,
                bbox_json, row_primary_key, quote_sha256)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                assertion_id,
                span.span_id,
                span.artifact_sha256,
                span.locator_kind,
                span.start_offset,
                span.end_offset,
                span.bbox_json,
                span.row_primary_key,
                span.quote_sha256,
            ],
        )

    def add_assertion(
        self,
        assertion: AssertionInput,
        evidence_spans: Sequence[EvidenceSpanInput] = (),
    ) -> str:
        self._ensure_writable()
        self._conn.execute("BEGIN")
        try:
            assertion_id = self._insert_assertion_raw(assertion, evidence_spans)
            self._conn.execute("COMMIT")
            return assertion_id
        except BaseException:
            with contextlib.suppress(duckdb.Error):
                self._conn.execute("ROLLBACK")
            raise

    def add_evidence_span(self, assertion_id: str, span: EvidenceSpanInput) -> None:
        self._ensure_writable()
        self._insert_span_raw(assertion_id, span)

    def add_passage_mention(
        self,
        *,
        passage_id: str,
        entity_id: str,
        mention_weight: float = 1.0,
        recorded_at: str | None = None,
    ) -> None:
        self._ensure_writable()
        if mention_weight <= 0.0:
            raise NoesisError("invalid_mention", "mention_weight must be > 0")
        recorded = parse(recorded_at) if recorded_at else now()
        self._conn.execute(
            """INSERT INTO kg_passage_mentions (passage_id, entity_id, mention_weight, recorded_at)
               VALUES (?, ?, ?, CAST(? AS TIMESTAMPTZ))""",
            [passage_id, entity_id, float(mention_weight), recorded],
        )

    def supersede_assertion(
        self,
        prior_assertion_id: str,
        replacement: AssertionInput,
        *,
        evidence_spans: Sequence[EvidenceSpanInput] = (),
        superseded_at: str | None = None,
    ) -> dict[str, str]:
        """Audited append-only supersession: appends replacement row and stamps superseded_at + superseded_by."""
        self._ensure_writable()
        row = self._conn.execute(
            "SELECT assertion_id, superseded_at IS NOT NULL FROM kg_assertions WHERE assertion_id = ?",
            [prior_assertion_id],
        ).fetchone()
        if row is None:
            raise NoesisError("unknown_assertion", f"cannot supersede unknown assertion {prior_assertion_id!r}")
        if bool(row[1]):
            raise NoesisError("already_superseded", f"assertion {prior_assertion_id!r} was already superseded")
        when = parse(superseded_at) if superseded_at else now()
        self._conn.execute("BEGIN")
        try:
            new_id = self._insert_assertion_raw(replacement, evidence_spans)
            if new_id == prior_assertion_id:
                raise NoesisError("invalid_supersession", "replacement assertion must have a distinct assertion_id")
            self._conn.execute(
                "UPDATE kg_assertions SET superseded_at = CAST(? AS TIMESTAMPTZ), superseded_by = ? WHERE assertion_id = ?",
                [when, new_id, prior_assertion_id],
            )
            self._conn.execute("COMMIT")
            return {
                "prior_assertion_id": prior_assertion_id,
                "superseded_by": new_id,
                "superseded_at": when,
            }
        except BaseException:
            with contextlib.suppress(duckdb.Error):
                self._conn.execute("ROLLBACK")
            raise

    def retract_assertion(
        self,
        assertion_id: str,
        *,
        retracted_at: str | None = None,
        reason: str = "RETRACTED",
    ) -> dict[str, str]:
        """Audited append-only bitemporal retraction: stamps ``superseded_at`` without deleting history."""
        self._ensure_writable()
        row = self._conn.execute(
            "SELECT assertion_id, superseded_at IS NOT NULL FROM kg_assertions WHERE assertion_id = ?",
            [assertion_id],
        ).fetchone()
        if row is None:
            raise NoesisError("unknown_assertion", f"cannot retract unknown assertion {assertion_id!r}")
        if bool(row[1]):
            raise NoesisError("already_superseded", f"assertion {assertion_id!r} was already superseded or retracted")
        when = parse(retracted_at) if retracted_at else now()
        marker = f"retracted:{reason.strip() or 'RETRACTED'}"
        self._conn.execute("BEGIN")
        try:
            self._conn.execute(
                "UPDATE kg_assertions SET superseded_at = CAST(? AS TIMESTAMPTZ), superseded_by = ? WHERE assertion_id = ?",
                [when, marker, assertion_id],
            )
            self._conn.execute("COMMIT")
            return {
                "assertion_id": assertion_id,
                "retracted_at": when,
                "superseded_by": marker,
            }
        except BaseException:
            with contextlib.suppress(duckdb.Error):
                self._conn.execute("ROLLBACK")
            raise

    def counts(self) -> dict[str, int]:
        def _count(sql: str) -> int:
            row = self._conn.execute(sql).fetchone()
            return int(row[0]) if row else 0

        return {
            "entities": _count("SELECT count(*) FROM kg_entities WHERE superseded_by IS NULL"),
            "entities_total": _count("SELECT count(*) FROM kg_entities"),
            "aliases": _count("SELECT count(*) FROM kg_entity_aliases"),
            "assertions": _count("SELECT count(*) FROM kg_assertions"),
            "active_assertions": _count("SELECT count(*) FROM kg_assertions WHERE superseded_at IS NULL"),
            "superseded_assertions": _count("SELECT count(*) FROM kg_assertions WHERE superseded_at IS NOT NULL"),
            "evidence_spans": _count("SELECT count(*) FROM kg_evidence_spans"),
            "passage_mentions": _count("SELECT count(*) FROM kg_passage_mentions"),
        }


@dataclass(frozen=True)
class KbRecord:
    manifest: KbManifest
    manifest_path: Path
    db_path: Path
    capture_root: Path

    def as_dict(self) -> dict[str, Any]:
        return self.manifest.as_dict() | {
            "manifest_path": str(self.manifest_path),
            "resolved_db_path": str(self.db_path),
            "resolved_capture_root": str(self.capture_root),
            "manifest_sha256": self.manifest.sha256(),
        }


def _resolve_contained(base: Path, raw_path: str) -> Path:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate.resolve()
    resolved = (base / candidate).resolve()
    base_resolved = base.resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise NoesisError("invalid_kb_path", f"path {raw_path!r} escapes KB root {base_resolved}")
    return resolved


class KbRegistry:
    """Catalog of physically isolated Knowledge Bases under ``root`` (default: ``<NOESIS_HOME>/kbs``)."""

    def __init__(self, root: Path, *, memory: str = "512MB", threads: int = 2) -> None:
        self.root = root
        self.memory = memory
        self.threads = threads

    def _kb_dir(self, kb_id: str) -> Path:
        if not _KB_ID_RE.fullmatch(kb_id):
            raise NoesisError("invalid_kb_id", f"kb_id {kb_id!r} must match [a-z][a-z0-9_-]{{0,63}}")
        return self.root / kb_id

    def _manifest_path(self, kb_id: str) -> Path:
        return self._kb_dir(kb_id) / "kb.toml"

    def _record_from_manifest(self, manifest: KbManifest, manifest_path: Path) -> KbRecord:
        kb_dir = manifest_path.parent
        db_path = _resolve_contained(kb_dir, manifest.db_path)
        capture_root = _resolve_contained(kb_dir, manifest.capture_root)
        return KbRecord(manifest=manifest, manifest_path=manifest_path, db_path=db_path, capture_root=capture_root)

    def kb_create(
        self,
        manifest_or_spec: KbManifest | Mapping[str, Any] | str | Path,
        *,
        overwrite: bool = False,
    ) -> KbRecord:
        manifest = manifest_or_spec if isinstance(manifest_or_spec, KbManifest) else parse_kb_manifest(manifest_or_spec)
        kb_dir = self._kb_dir(manifest.kb_id)
        manifest_path = self._manifest_path(manifest.kb_id)
        if manifest_path.exists() and not overwrite:
            raise NoesisError("kb_exists", f"Knowledge Base {manifest.kb_id!r} already exists")
        kb_dir.mkdir(parents=True, exist_ok=True)
        record = self._record_from_manifest(manifest, manifest_path)
        record.db_path.parent.mkdir(parents=True, exist_ok=True)
        record.capture_root.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(manifest.to_toml(), encoding="utf-8")
        if manifest.is_restricted:
            with contextlib.suppress(OSError):
                os.chmod(kb_dir, 0o700)
                os.chmod(manifest_path, 0o600)
                os.chmod(record.capture_root, 0o700)
        predicates_path = self._resolve_predicates(kb_dir, manifest.policy.predicate_profile)
        with KgStore(
            record.db_path,
            manifest,
            predicates_path=predicates_path,
            memory=self.memory,
            threads=self.threads,
        ):
            pass
        return record

    def _resolve_predicates(self, kb_dir: Path, profile: str) -> Path:
        if profile == "predicates.toml":
            local = kb_dir / "predicates.toml"
            return local if local.is_file() else DEFAULT_PREDICATES_PATH
        candidate = Path(profile)
        if candidate.is_file():
            return candidate
        local = kb_dir / profile
        if local.is_file():
            return local
        raise NoesisError("missing_predicates", f"predicate profile {profile!r} not found")

    def kb_get(self, kb_id: str) -> KbRecord:
        manifest_path = self._manifest_path(kb_id)
        if not manifest_path.is_file():
            raise NoesisError("unknown_kb", f"Knowledge Base {kb_id!r} does not exist")
        manifest = parse_kb_manifest(manifest_path)
        return self._record_from_manifest(manifest, manifest_path)

    def kb_list(self) -> list[dict[str, Any]]:
        if not self.root.is_dir():
            return []
        records: list[dict[str, Any]] = []
        for entry in sorted(self.root.iterdir(), key=lambda p: p.name):
            manifest_path = entry / "kb.toml"
            if entry.is_dir() and manifest_path.is_file():
                manifest = parse_kb_manifest(manifest_path)
                records.append(self._record_from_manifest(manifest, manifest_path).as_dict())
        return records

    def open_store(self, kb_id: str, *, read_only: bool = False) -> KgStore:
        record = self.kb_get(kb_id)
        predicates_path = self._resolve_predicates(
            record.manifest_path.parent, record.manifest.policy.predicate_profile
        )
        return KgStore(
            record.db_path,
            record.manifest,
            read_only=read_only,
            predicates_path=predicates_path,
            memory=self.memory,
            threads=self.threads,
        )

    def kb_status(self, kb_id: str) -> dict[str, Any]:
        record = self.kb_get(kb_id)
        with self.open_store(kb_id, read_only=True) as store:
            counts = store.counts()
            meta_row = store.fetchone(
                "SELECT kb_id, title, custody_class, manifest_sha256, allow_garden_export, "
                "strftime(created_at AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') "
                "FROM kb_metadata WHERE kb_id = ?",
                [kb_id],
            )
        return {
            "kb_id": record.manifest.kb_id,
            "title": record.manifest.title,
            "custody_class": record.manifest.custody_class,
            "allow_public_garden_export": record.manifest.policy.allow_public_garden_export,
            "allow_live_network": record.manifest.policy.allow_live_network,
            "manifest_sha256": record.manifest.sha256(),
            "db_manifest_sha256": str(meta_row[3]) if meta_row else None,
            "created_at": str(meta_row[5]) if meta_row else None,
            "federation": record.manifest.federation.as_dict(),
            "counts": counts,
            "db_bytes": record.db_path.stat().st_size if record.db_path.is_file() else 0,
        }

    def kb_export_snapshot(
        self,
        kb_id: str,
        output_path: Path,
        *,
        include_private: bool = False,
        public_garden: bool = False,
    ) -> dict[str, Any]:
        record = self.kb_get(kb_id)
        if public_garden:
            from .federation import check_public_garden_export_allowed

            check_public_garden_export_allowed(record.manifest, destination=str(output_path))
        if record.manifest.custody_class == "owner_private" and not include_private:
            raise NoesisError(
                "private_export_blocked",
                f"KB {kb_id!r} has custody_class='owner_private'; pass include_private=True to export",
            )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        files_to_pack: list[tuple[str, Path]] = [
            ("kb.toml", record.manifest_path),
            (record.manifest.db_path, record.db_path),
        ]
        if record.capture_root.is_dir():
            for file in sorted(record.capture_root.rglob("*")):
                if file.is_file():
                    rel = file.relative_to(record.capture_root).as_posix()
                    files_to_pack.append((f"capture/{rel}", file))

        file_digests: dict[str, dict[str, Any]] = {}
        for arcname, src in files_to_pack:
            file_digests[arcname] = {
                "sha256": _sha256_file(src),
                "bytes": src.stat().st_size,
            }

        snapshot_manifest = {
            "schema": SNAPSHOT_SCHEMA,
            "kb_id": record.manifest.kb_id,
            "custody_class": record.manifest.custody_class,
            "manifest_sha256": record.manifest.sha256(),
            "created_at": now(),
            "files": file_digests,
        }
        manifest_bytes = (json.dumps(snapshot_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

        suffix = "".join(output_path.suffixes[-2:]).lower()
        if suffix == ".tar.zst":
            self._write_tar_zst(output_path, files_to_pack, manifest_bytes)
        elif suffix in (".tar.gz", ".tgz") or output_path.suffix.lower() in (".gz", ".tgz"):
            with tarfile.open(output_path, "w:gz") as archive:
                _populate_tar(archive, files_to_pack, manifest_bytes)
        else:
            with tarfile.open(output_path, "w:gz") as archive:
                _populate_tar(archive, files_to_pack, manifest_bytes)

        return {
            "kb_id": kb_id,
            "output": str(output_path),
            "archive_sha256": _sha256_file(output_path),
            "manifest_sha256": record.manifest.sha256(),
            "file_count": len(files_to_pack),
        }

    def _write_tar_zst(
        self,
        output_path: Path,
        files_to_pack: Sequence[tuple[str, Path]],
        manifest_bytes: bytes,
    ) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as archive:
            _populate_tar(archive, files_to_pack, manifest_bytes)
        raw_tar = buf.getvalue()
        zstd_bin = shutil.which("zstd")
        if zstd_bin is not None:
            proc = subprocess.run(
                [zstd_bin, "-q", "-f", "-o", str(output_path)],
                input=raw_tar,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise NoesisError("snapshot_export_failed", proc.stderr.decode("utf-8", errors="replace").strip())
            return
        try:
            zstandard = importlib.import_module("zstandard")
            compressor = zstandard.ZstdCompressor(level=3)
            output_path.write_bytes(compressor.compress(raw_tar))
        except ImportError as error:
            raise NoesisError(
                "unsupported_compression",
                ".tar.zst export requires either the `zstd` binary or the `zstandard` package; use .tar.gz instead",
            ) from error

    def kb_verify(self, target: str | Path) -> dict[str, Any]:
        candidate = Path(target)
        if candidate.is_file():
            return _verify_snapshot_archive(candidate)
        return self._verify_live_kb(str(target))

    def _verify_live_kb(self, kb_id: str) -> dict[str, Any]:
        errors: list[str] = []
        record = self.kb_get(kb_id)
        if not record.db_path.is_file():
            return {"ok": False, "kb_id": kb_id, "errors": [f"missing database file: {record.db_path}"]}
        predicates = load_predicates(
            self._resolve_predicates(record.manifest_path.parent, record.manifest.policy.predicate_profile)
        )
        with self.open_store(kb_id, read_only=True) as store:
            tables = {
                str(row[0])
                for row in store.fetchall(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
                )
            }
            required_tables = {
                "kb_metadata",
                "kg_entities",
                "kg_entity_aliases",
                "kg_assertions",
                "kg_evidence_spans",
                "kg_passage_mentions",
            }
            missing_tables = sorted(required_tables - tables)
            if missing_tables:
                errors.append(f"missing tables: {', '.join(missing_tables)}")
            meta = store.fetchone(
                "SELECT kb_id, custody_class, manifest_sha256, allow_garden_export FROM kb_metadata WHERE kb_id = ?",
                [kb_id],
            )
            if meta is None:
                errors.append("missing kb_metadata row")
            else:
                if str(meta[1]) != record.manifest.custody_class:
                    errors.append(f"custody_class mismatch: db={meta[1]} manifest={record.manifest.custody_class}")
                if str(meta[2]) != record.manifest.sha256():
                    errors.append("manifest_sha256 mismatch between kb.toml and kb_metadata")
                if record.manifest.is_restricted and bool(meta[3]):
                    errors.append("restricted KB must have allow_garden_export=false")
            bad_predicates = [
                str(row[0])
                for row in store.fetchall("SELECT DISTINCT predicate FROM kg_assertions")
                if str(row[0]) not in predicates
            ]
            if bad_predicates:
                errors.append(f"unknown predicates in kg_assertions: {', '.join(sorted(bad_predicates))}")
            missing_units = store.fetchone(
                "SELECT count(*) FROM kg_assertions WHERE literal_num IS NOT NULL AND (unit_ucum IS NULL OR trim(unit_ucum) = '')"
            )
            if missing_units and int(missing_units[0]) > 0:
                errors.append(f"{missing_units[0]} numeric assertions missing unit_ucum")
            counts = store.counts()
        return {
            "ok": not errors,
            "kb_id": kb_id,
            "custody_class": record.manifest.custody_class,
            "manifest_sha256": record.manifest.sha256(),
            "counts": counts,
            "errors": errors,
        }


def _populate_tar(
    archive: tarfile.TarFile,
    files_to_pack: Sequence[tuple[str, Path]],
    manifest_bytes: bytes,
) -> None:
    info = tarfile.TarInfo(name="snapshot_manifest.json")
    info.size = len(manifest_bytes)
    info.mtime = 0
    archive.addfile(info, io.BytesIO(manifest_bytes))
    for arcname, src in files_to_pack:
        archive.add(src, arcname=arcname)


def _open_snapshot_tar(archive_path: Path) -> tarfile.TarFile:
    suffix = "".join(archive_path.suffixes[-2:]).lower()
    if suffix == ".tar.zst":
        zstd_bin = shutil.which("zstd")
        if zstd_bin is not None:
            proc = subprocess.run([zstd_bin, "-d", "-c", str(archive_path)], capture_output=True, check=False)
            if proc.returncode != 0:
                raise NoesisError("invalid_snapshot", proc.stderr.decode("utf-8", errors="replace").strip())
            return tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:")
        try:
            zstandard = importlib.import_module("zstandard")
            raw = zstandard.ZstdDecompressor().decompress(archive_path.read_bytes())
            return tarfile.open(fileobj=io.BytesIO(raw), mode="r:")
        except ImportError as error:
            raise NoesisError(
                "unsupported_compression",
                ".tar.zst verification requires either the `zstd` binary or `zstandard` package",
            ) from error
    return tarfile.open(archive_path, "r:*")


def _verify_snapshot_archive(archive_path: Path) -> dict[str, Any]:
    errors: list[str] = []
    with _open_snapshot_tar(archive_path) as archive:
        try:
            manifest_member = archive.extractfile("snapshot_manifest.json")
        except KeyError:
            return {"ok": False, "archive": str(archive_path), "errors": ["missing snapshot_manifest.json"]}
        if manifest_member is None:
            return {
                "ok": False,
                "archive": str(archive_path),
                "errors": ["snapshot_manifest.json is not a regular file"],
            }
        snap = json.loads(manifest_member.read().decode("utf-8"))
        if snap.get("schema") != SNAPSHOT_SCHEMA:
            errors.append(f"unexpected snapshot schema: {snap.get('schema')!r}")
        expected_files = snap.get("files", {})
        for arcname, meta in expected_files.items():
            try:
                member = archive.extractfile(arcname)
            except KeyError:
                errors.append(f"missing archived file: {arcname}")
                continue
            if member is None:
                errors.append(f"archived entry is not a file: {arcname}")
                continue
            data = member.read()
            actual_sha = _sha256_bytes(data)
            if actual_sha != meta.get("sha256"):
                errors.append(f"sha256 mismatch for {arcname}: expected {meta.get('sha256')}, got {actual_sha}")
            if len(data) != meta.get("bytes"):
                errors.append(f"size mismatch for {arcname}")
        with tempfile.TemporaryDirectory(prefix="noesis-kb-verify-") as tmp:
            kb_toml = archive.extractfile("kb.toml")
            if kb_toml is None:
                errors.append("missing kb.toml in snapshot")
            else:
                parsed = parse_kb_manifest(kb_toml.read().decode("utf-8"))
                if parsed.sha256() != snap.get("manifest_sha256"):
                    errors.append("kb.toml digest does not match snapshot_manifest.json manifest_sha256")
                tmp_path = Path(tmp) / "verify.duckdb"
                db_member = archive.extractfile(parsed.db_path)
                if db_member is None:
                    errors.append(f"missing database {parsed.db_path} in snapshot")
                else:
                    tmp_path.write_bytes(db_member.read())
                    with KgStore(tmp_path, parsed, read_only=True) as store:
                        meta_row = store.fetchone(
                            "SELECT manifest_sha256 FROM kb_metadata WHERE kb_id = ?", [parsed.kb_id]
                        )
                        if meta_row is None or str(meta_row[0]) != parsed.sha256():
                            errors.append("archived DuckDB kb_metadata.manifest_sha256 mismatch")
    return {
        "ok": not errors,
        "archive": str(archive_path),
        "kb_id": snap.get("kb_id"),
        "custody_class": snap.get("custody_class"),
        "manifest_sha256": snap.get("manifest_sha256"),
        "errors": errors,
    }


def kb_create(
    root: Path,
    manifest_or_spec: KbManifest | Mapping[str, Any] | str | Path,
    *,
    overwrite: bool = False,
) -> KbRecord:
    return KbRegistry(root).kb_create(manifest_or_spec, overwrite=overwrite)


def kb_list(root: Path) -> list[dict[str, Any]]:
    return KbRegistry(root).kb_list()


def kb_status(root: Path, kb_id: str) -> dict[str, Any]:
    return KbRegistry(root).kb_status(kb_id)


def kb_export_snapshot(
    root: Path,
    kb_id: str,
    output_path: Path,
    *,
    include_private: bool = False,
) -> dict[str, Any]:
    return KbRegistry(root).kb_export_snapshot(kb_id, output_path, include_private=include_private)


def kb_verify(root: Path, target: str | Path) -> dict[str, Any]:
    return KbRegistry(root).kb_verify(target)
