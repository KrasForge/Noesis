"""Search for sentences: BM25 and vector similarity, merged by rank.

Word frequencies are counted over what was visible at ``as_of``. Otherwise documents that came later would change the
order of an old answer.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..times import AsOf
from ..verifier.statement import stems
from . import text as texts
from .store import _FIELDS, LISTED, VISIBLE, Publication, Warehouse, publication

K1, B, RANK = 1.2, 0.75, 60


@dataclass(frozen=True)
class Hit:
    publication: Publication
    start: int
    end: int
    quote: str
    quote_sha256: str
    score: float
    matched: int

    def as_dict(self) -> dict[str, Any]:
        one = self.publication
        return {
            "pub_id": one.pub_id,
            "doc_sha256": one.doc_sha256,
            "start_char": self.start,
            "end_char": self.end,
            "quote": self.quote,
            "quote_sha256": self.quote_sha256,
            "score": round(self.score, 6),
            "title": one.title,
            "url": one.url,
            "publisher": one.publisher,
            "area": one.area,
            "valid_at": one.valid_at,
            "recorded_at": one.recorded_at,
            "revision": one.revision,
        }


def search(warehouse: Warehouse, query: str, as_of: AsOf, *, area: str | None = None, limit: int = 10) -> list[Hit]:
    """The best sentences. Each publication of the same text is a hit of its own: who printed it matters."""
    terms = sorted(set(stems(query)))
    if not terms:
        return []
    pool = max(50, limit * 4)
    sql = f"""WITH {VISIBLE},
      docs AS (SELECT DISTINCT doc_sha256 FROM visible WHERE $area IS NULL OR area = $area),
      pool AS MATERIALIZED (SELECT s.* FROM spans s JOIN docs USING (doc_sha256)),
      size AS (SELECT count(*) AS n, avg(words) AS mean FROM pool),
      hits AS (SELECT p.term, p.span_id, p.tf, pool.words FROM postings p JOIN pool USING (span_id)
               WHERE p.term IN {LISTED.format("$terms::JSON")}),
      frequency AS (SELECT term, count(*) AS df FROM hits GROUP BY term),
      lexical AS (SELECT span_id, count(*) AS matched, sum(ln(1 + (n - df + 0.5) / (df + 0.5)) * tf * {K1 + 1}
                    / (tf + {K1} * (1 - {B} + {B} * hits.words / mean))) AS score
                  FROM hits JOIN frequency USING (term), size GROUP BY span_id),
      by_words AS (SELECT span_id, matched, row_number() OVER (ORDER BY score DESC, span_id) AS place FROM lexical
                   ORDER BY place LIMIT {pool}),
      by_vector AS (SELECT span_id, row_number() OVER (ORDER BY near DESC, span_id) AS place FROM
                    (SELECT span_id, array_cosine_similarity(vector, $vector::FLOAT[{texts.DIMENSIONS}]) AS near FROM pool)
                    WHERE near > 0.2 ORDER BY place LIMIT {pool}),
      merged AS (SELECT span_id, coalesce(matched, 0) AS matched, coalesce(1.0 / ({RANK} + w.place), 0)
                   + coalesce(1.0 / ({RANK} + v.place), 0) AS score
                 FROM by_words w FULL OUTER JOIN by_vector v USING (span_id))
      SELECT {", ".join(f"v.{name}" for name in _FIELDS)}, s.start_char, s.end_char,
             substring(d.body, s.start_char + 1, s.end_char - s.start_char), s.quote_sha256, m.score, m.matched
      FROM merged m JOIN pool s USING (span_id) JOIN documents d ON d.doc_sha256 = s.doc_sha256
      JOIN visible v ON v.doc_sha256 = s.doc_sha256 AND ($area IS NULL OR v.area = $area)
      ORDER BY m.score DESC, v.recorded_at, v.pub_id, s.start_char LIMIT $limit"""
    with warehouse.read() as db:
        rows = db.execute(
            sql,
            {
                "valid": as_of.valid_at,
                "recorded": as_of.recorded_at,
                "area": area,
                "terms": json.dumps(terms),
                "vector": str(texts.embed(query)),
                "limit": limit,
            },
        ).fetchall()
    wide = len(_FIELDS)
    return [Hit(publication(row[:wide]), *row[wide:]) for row in rows]
