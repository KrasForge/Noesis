-- ADR-009 Canonical Bitemporal Knowledge Graph Schema (DuckDB)
-- Every isolated <kb_id>.duckdb initializes these exact normalized tables.
-- Append-only immutability on kg_assertions and kg_evidence_spans is enforced
-- fail-closed by KgStore's SQL write guard (immutable_assertion_error);
-- corrections append a new row and record superseded_at + superseded_by via
-- the audited supersede_assertion API only.

-- 0. KB Self-Describing Metadata Header
CREATE TABLE IF NOT EXISTS kb_metadata (
    kb_id                VARCHAR PRIMARY KEY,
    title                VARCHAR NOT NULL,
    custody_class        VARCHAR NOT NULL CHECK (custody_class IN ('public_reference', 'topical_corpus', 'engagement_airgap', 'owner_private')),
    manifest_sha256      CHAR(64) NOT NULL,
    allow_garden_export  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMPTZ NOT NULL
);

-- 1. Canonical Entities (merged with federated Metron d000_identifiers clusters when attached)
CREATE TABLE IF NOT EXISTS kg_entities (
    entity_id            VARCHAR PRIMARY KEY,
    kb_id                VARCHAR NOT NULL,
    entity_kind          VARCHAR NOT NULL,
    canonical_name       VARCHAR NOT NULL,
    wiki_slug            VARCHAR NOT NULL UNIQUE,
    summary_cited        VARCHAR,
    decimal_division     CHAR(3) NOT NULL,
    wikidata_qid         VARCHAR,
    lei                  CHAR(20),
    ror_id               VARCHAR,
    cpe_or_purl          VARCHAR,
    person_research_flag BOOLEAN NOT NULL DEFAULT FALSE,
    recorded_at          TIMESTAMPTZ NOT NULL,
    superseded_by        VARCHAR
);

-- 2. Surface Mentions & Pack-Specific Alias Crosswalks
CREATE TABLE IF NOT EXISTS kg_entity_aliases (
    source_pack          VARCHAR NOT NULL,
    raw_identifier       VARCHAR NOT NULL,
    entity_id            VARCHAR NOT NULL REFERENCES kg_entities(entity_id),
    resolution_method    VARCHAR NOT NULL,
    confidence           DOUBLE NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
    receipt_or_card_id   VARCHAR NOT NULL,
    recorded_at          TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source_pack, raw_identifier)
);

-- 3. Reified Bitemporal Assertions (Edges & Valued Attributes)
CREATE TABLE IF NOT EXISTS kg_assertions (
    assertion_id         VARCHAR PRIMARY KEY,
    subject_id           VARCHAR NOT NULL REFERENCES kg_entities(entity_id),
    predicate            VARCHAR NOT NULL,
    object_entity_id     VARCHAR REFERENCES kg_entities(entity_id),
    literal_num          DOUBLE,
    literal_text         VARCHAR,
    unit_ucum            VARCHAR,
    ci_lower             DOUBLE,
    ci_upper             DOUBLE,
    sample_size_n        BIGINT,
    stance               VARCHAR NOT NULL CHECK (stance IN ('SUPPORTS', 'REFUTES')),
    derivation_kind      VARCHAR NOT NULL CHECK (derivation_kind IN ('EXTRACTED', 'TABULAR_METRON', 'LOGOS_INFERRED')),
    origin_cluster_id    VARCHAR NOT NULL,
    valid_from           TIMESTAMPTZ,
    valid_to             TIMESTAMPTZ,
    recorded_at          TIMESTAMPTZ NOT NULL,
    superseded_at        TIMESTAMPTZ,
    superseded_by        VARCHAR,
    logos_receipt_id     VARCHAR
);

-- 4. Mandatory Byte/Page/Row Evidence Grounding (INV-01)
CREATE TABLE IF NOT EXISTS kg_evidence_spans (
    assertion_id         VARCHAR NOT NULL REFERENCES kg_assertions(assertion_id),
    span_id              VARCHAR NOT NULL,
    artifact_sha256      CHAR(64) NOT NULL,
    locator_kind         VARCHAR NOT NULL CHECK (locator_kind IN ('utf8_char_range', 'pdf_bbox', 'metron_row_key', 'zktls_presentation')),
    start_offset         INTEGER,
    end_offset           INTEGER,
    bbox_json            VARCHAR,
    row_primary_key      VARCHAR,
    quote_sha256         CHAR(64) NOT NULL,
    PRIMARY KEY (assertion_id, span_id)
);

-- 5. Bipartite Passage-to-Entity Index (Drives HippoRAG-2 Personalized PageRank)
CREATE TABLE IF NOT EXISTS kg_passage_mentions (
    passage_id           VARCHAR NOT NULL,
    entity_id            VARCHAR NOT NULL REFERENCES kg_entities(entity_id),
    mention_weight       DOUBLE NOT NULL DEFAULT 1.0,
    recorded_at          TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (passage_id, entity_id)
);
