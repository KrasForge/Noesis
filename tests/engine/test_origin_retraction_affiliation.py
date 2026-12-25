"""Tests for Retraction & Corporate-Affiliation Origin Graph (NOESIS-3203 / #3021 / INV-03)."""

from __future__ import annotations

import json
from pathlib import Path

from support import CLAIM, REPORTS, article, two_reports

from noesis.kb.store import Document
from noesis.origins import OriginRegistry, canonical, graph
from noesis.schemas import problems


def test_corporate_affiliation_collapses_subsidiaries_and_blogs_to_one_origin(service, tmp_path: Path) -> None:
    # Three distinct outlets / sponsored blogs controlled by the same parent entity
    service.warehouse.ingest(
        article(
            1,
            "Independent desk report: Acme acquired Beta in 2024.",
            publisher="Alpha Financial Daily",
            url="https://alphafinancial.example/acme-deal",
        )
    )
    service.warehouse.ingest(
        article(
            2,
            "Market briefing: In 2024 Acme acquired Beta according to filings.",
            publisher="BetaTech Insights",
            url="https://blog.betatech-media.example/posts/acme",
        )
    )
    service.warehouse.ingest(
        article(
            3,
            "Sponsored research note: Acme acquired Beta in 2024 in an all-cash transaction.",
            publisher="Gamma Ventures Research",
            url="https://sponsored.gammablog.example/2024/acme",
        )
    )

    # Without corporate ownership edges they look like 3 independent origins
    assert service.verify_claim(CLAIM)["effective_origins"] == 3

    # Ingest d070_news_media / d380_commerce_transport corporate-affiliation edges (including transitive chain)
    edges_file = tmp_path / "d070_ownership.json"
    edges_file.write_text(
        json.dumps(
            [
                {"publisher": "Alpha Financial Daily", "origin_org": "org.umbrella_holdings", "source_pack": "d070_news_media"},
                {"host": "betatech-media.example", "origin_org": "SubMedia Group", "source_pack": "d070_news_media"},
                {"publisher": "SubMedia Group", "origin_org": "org.umbrella_holdings", "source_pack": "d380_commerce_transport"},
                {"host": "gammablog.example", "origin_org": "org.umbrella_holdings", "source_pack": "d380_commerce_transport"},
            ]
        ),
        encoding="utf-8",
    )
    assert service.origin_registry.ingest_affiliation_file(edges_file) == 4

    answer = service.verify_claim(CLAIM)
    assert answer["effective_origins"] == 1
    assert answer["verdict"] == "ABSTAIN"
    assert any(link["reason"] == "corporate_affiliation" for link in answer["origins"]["supports"]["links"])
    assert problems("noesis.answer-v1", answer) == []


def test_anonymous_and_unattributed_sources_collapse_to_at_most_one_unknown_origin(service) -> None:
    # Three unattributed / anonymous web pages across different domains cannot reach >= 2 origins
    service.warehouse.ingest(
        Document(
            text="Forum rumor thread: Acme acquired Beta in 2024.",
            source_key="anon1",
            url="https://anon-site-one.example/post/1",
            publisher=None,
            valid_at="2024-06-01",
        )
    )
    service.warehouse.ingest(
        Document(
            text="Unnamed blog says: In 2024 Acme acquired Beta.",
            source_key="anon2",
            url="https://different-anon-blog.example/note/2",
            publisher="Anonymous",
            valid_at="2024-06-01",
        )
    )
    service.warehouse.ingest(
        Document(
            text="Unattributed newsletter: Acme acquired Beta in 2024.",
            source_key="anon3",
            url="https://third-unattributed.example/issue/3",
            publisher="Unknown",
            valid_at="2024-06-01",
        )
    )

    answer = service.verify_claim(CLAIM)
    assert answer["effective_origins"] == 1
    assert answer["verdict"] == "ABSTAIN"
    assert any(link["reason"] == "unknown_origin" for link in answer["origins"]["supports"]["links"])


def test_d010_retraction_by_doi_flips_dependent_claim_to_abstain_with_retracted_origin(service, tmp_path: Path) -> None:
    # Two independent reports -> initially SUPPORTED
    service.warehouse.ingest(
        article(
            1,
            "Journal study (doi:10.1038/s41586-024-99999-1): Acme acquired Beta in 2024.",
            publisher="Journal of Industrial Economics",
            url="https://doi.org/10.1038/s41586-024-99999-1",
        )
    )
    service.warehouse.ingest(article(2, REPORTS[1]))

    before = service.verify_claim(CLAIM)
    assert before["verdict"] == "SUPPORTED"
    assert before["effective_origins"] == 2

    # Ingest d010_bibliography retraction notice for that DOI
    retractions_file = tmp_path / "d010_retractions.jsonl"
    retractions_file.write_text(
        json.dumps(
            {
                "doi": "https://doi.org/10.1038/S41586-024-99999-1",
                "status": "retracted",
                "reason": "data fabrication",
                "notice_id": "rw-2025-001",
                "retracted_at": "2025-01-10T00:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assert service.origin_registry.ingest_retraction_file(retractions_file) == 1

    after = service.verify_claim(CLAIM)
    assert after["verdict"] == "ABSTAIN"
    assert after["effective_origins"] == 1
    assert "retracted_origin" in after["reason"]
    assert "retracted_origin" in after["ledger"]["missing"]
    assert len(after["origins"]["supports"]["retracted"]) == 1
    assert after["origins"]["supports"]["retracted"][0]["identifier"] == "10.1038/s41586-024-99999-1"
    assert problems("noesis.answer-v1", after) == []


def test_retraction_by_canonical_url_and_doc_id_and_upstream_propagation(service) -> None:
    first, second = two_reports(service)
    # Retract second report by source_key / doc_id
    service.origin_registry.ingest_retractions([{"source_key": second.source_key, "reason": "editorial retraction"}])
    answer = service.verify_claim(CLAIM)
    assert answer["verdict"] == "ABSTAIN"
    assert answer["effective_origins"] == 1
    assert "retracted_origin" in answer["reason"]

    # Also test canonical URL retraction and upstream propagation directly on graph.trace
    reg = OriginRegistry()
    reg.ingest_retractions([{"canonical_url": "https://www.bad-source.example/paper?utm_source=x"}])
    upstream_pub = service.warehouse.ingest(
        article(10, "Primary paper body.", url="https://bad-source.example/paper", publisher="Bad Press")
    )
    downstream_pub = service.warehouse.ingest(
        article(
            11,
            "Secondary blog repeating Acme acquired Beta in 2024.",
            url="https://blog.example/recap",
            publisher="Recap Blog",
            upstream=("https://bad-source.example/paper",),
        )
    )
    traced = graph.trace(
        [downstream_pub],
        {
            upstream_pub.doc_sha256: service.warehouse.body(upstream_pub.doc_sha256),
            downstream_pub.doc_sha256: service.warehouse.body(downstream_pub.doc_sha256),
        },
        {downstream_pub.pub_id: ["Acme acquired Beta in 2024."]},
        lineage=[upstream_pub],
        registry=reg,
    )
    assert traced.effective == 0
    assert len(traced.retracted) == 1
    assert traced.retracted[0]["pub_id"] == downstream_pub.pub_id


def test_canonical_doi_and_anonymous_helpers() -> None:
    assert canonical.doi("https://doi.org/10.1000/XYZ.123.") == "10.1000/xyz.123"
    assert canonical.doi("doi: 10.1038/s41586-020-0001-1") == "10.1038/s41586-020-0001-1"
    assert canonical.doi("not-a-doi") is None
    assert canonical.extract_dois("See https://dx.doi.org/10.1126/science.abc1234 for details.") == {
        "10.1126/science.abc1234"
    }
    assert canonical.is_anonymous_publisher(None) is True
    assert canonical.is_anonymous_publisher("Anonymous") is True
    assert canonical.is_anonymous_publisher("Reuters") is False
