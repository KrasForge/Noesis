"""Widths from official rules: exact spans, stable bundles, and no export when a rule changed."""

from __future__ import annotations

import hashlib

import pytest

from src.evidence_bundle import EvidenceBundleError, verify_file
from src.evidence_bundle.spatial_civic import export_spatial_civic, plain_text, write

ADA = """<DIV5 N="1191"><DIV9 N="Appendix B to Part 1191"><P>Not this one.</P></DIV9>
<DIV9 N="Appendix D to Part 1191"><HEAD>Appendix D</HEAD><P>403.5.1 Clear Width. Except as provided in 403.5.2 and
403.5.3, {width}</P></DIV9></DIV5>"""
OSHA = """<DIV8 N="1910.36"><HEAD>\u00a7 1910.36</HEAD><P>(g) <I>Width.</I> (2) An exit access must be at least
28 inches (71.1 cm) wide at all points. More.</P></DIV8>"""
WIDTH = "the clear width of walking surfaces shall be 36 inches (915 mm) minimum."


def source(width: str = WIDTH):
    return lambda url: (ADA.format(width=width) if "title-36" in url else OSHA).encode()


def test_every_span_holds_its_quote(tmp_path):
    bundle, documents = export_spatial_civic(
        "2026-12-21", created_at_ms=1, fetcher=source()
    )
    evidence = [
        item["payload"] for item in bundle["objects"] if item["type"] == "evidence"
    ]
    assert {item["edition"] for item in evidence} == {
        "36 CFR Part 1191, Appendix D, 403.5.1, eCFR as of 2026-12-21",
        "29 CFR 1910.36(g)(2), eCFR as of 2026-12-21",
    }
    for item in evidence:
        locator = item["locator"]
        raw = documents[locator["doc_sha256"]]
        assert hashlib.sha256(raw).hexdigest() == locator["doc_sha256"]
        assert (
            raw.decode()[locator["char_start"] : locator["char_end"]] == item["quote"]
        )
        assert item["jurisdiction"] == "US"
    again, _ = export_spatial_civic("2026-12-21", created_at_ms=1, fetcher=source())
    assert again == bundle
    path = write(tmp_path, bundle, documents)
    assert verify_file(path).valid
    assert len(list((tmp_path / "documents").iterdir())) == 2


@pytest.mark.parametrize("width", [WIDTH.replace("915", "920"), f"{WIDTH} {WIDTH}"])
def test_a_changed_or_ambiguous_rule_is_not_exported(width):
    with pytest.raises(EvidenceBundleError, match="a person has to review"):
        export_spatial_civic("2026-12-21", fetcher=source(width))


def test_the_node_must_exist_once():
    with pytest.raises(EvidenceBundleError, match="0 nodes"):
        plain_text(OSHA.encode(), "1910.37")
