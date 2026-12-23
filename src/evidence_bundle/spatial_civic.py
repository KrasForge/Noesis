"""Evidence bundles for widths that building and workplace rules state (``spatial_civic``).

    python -m src.evidence_bundle.spatial_civic OUT --as-of 2026-12-21

writes ``OUT/bundles/<bundle id>.json`` (``noesis-evidence-bundle-v1``) and ``OUT/documents/<sha256>.txt``.
Every evidence object names its document by digest and its sentence by character span, so a consumer such
as Chora can check a limit offline. The sentences are listed in ``config/spatial_civic.json``. One that is
no longer in the text exactly once stops the export: a changed rule needs a person, not a guess.

Only the US eCFR is read. The export quotes what a text states. It does not say that a rule applies or
that a building complies.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from gzip import decompress
from pathlib import Path
from typing import Any

from defusedxml import ElementTree

from .builder import EvidenceBundleBuilder, EvidenceBundleError
from .canonical import sha256_bytes
from .verifier import verify_bundle

CONFIG = Path(__file__).resolve().parents[2] / "config/spatial_civic.json"
ECFR = "https://www.ecfr.gov/api/versioner/v1/full"
LARGEST_BYTES = 32 * 1024 * 1024
_BLOCKS = {"HEAD", "P", "FP", "HED", "PSPACE", "CITA"}

Fetch = Callable[[str], bytes]


def source_url(source: Mapping[str, Any], as_of: str) -> str:
    query = urllib.parse.urlencode(source["query"])
    return f"{ECFR}/{as_of}/title-{int(source['title'])}.xml?{query}"


def fetch(url: str) -> bytes:
    request = urllib.request.Request(
        url, headers={"Accept": "application/xml", "Accept-Encoding": "gzip"}
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read(LARGEST_BYTES + 1)
        if len(body) > LARGEST_BYTES:
            raise EvidenceBundleError("the source is larger than expected")
        return (
            decompress(body)
            if response.headers.get("Content-Encoding") == "gzip"
            else body
        )


def plain_text(xml: bytes, node: str) -> str:
    """The headings and paragraphs of one node, one per line, with white space collapsed."""
    found = [
        item for item in ElementTree.fromstring(xml).iter() if item.get("N") == node
    ]
    if len(found) != 1:
        raise EvidenceBundleError(f"the source has {len(found)} nodes {node!r}")
    lines = [
        re.sub(r"\s+", " ", "".join(item.itertext())).strip()
        for item in found[0].iter()
        if item.tag in _BLOCKS
    ]
    return "\n".join(line for line in lines if line) + "\n"


def export_spatial_civic(
    as_of: str,
    *,
    created_at_ms: int | None = None,
    fetcher: Fetch = fetch,
    config: Path = CONFIG,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The bundle, and the documents it cites by SHA-256."""
    day = dt.date.fromisoformat(as_of)
    midnight = dt.datetime.combine(day, dt.time(), dt.UTC)
    passages = json.loads(config.read_text(encoding="utf-8"))["passages"]
    builder = EvidenceBundleBuilder(
        "answer",
        {"export": "spatial_civic", "as_of": as_of},
        created_at_ms=created_at_ms,
        as_of_ms=int(midnight.timestamp() * 1000),
    )
    documents: dict[str, bytes] = {}
    texts: dict[tuple[str, str], str] = {}
    statements = []
    for passage in passages:
        source, quote = passage["source"], passage["quote"]
        url = source_url(source, as_of)
        key = (url, source["node"])
        if key not in texts:
            texts[key] = plain_text(fetcher(url), source["node"])
        text = texts[key]
        if text.count(quote) != 1:
            raise EvidenceBundleError(
                f"{passage['id']}: the sentence is in the text {text.count(quote)} times on {as_of}; "
                "a person has to review the rule"
            )
        raw = text.encode("utf-8")
        digest = sha256_bytes(raw).removeprefix("sha256:")
        documents[digest] = raw
        start = text.index(quote)
        locator = {
            "cited": True,
            "document_id": f"ecfr:title-{source['title']}:{source['node']}:{as_of}",
            "doc_sha256": digest,
            "char_start": start,
            "char_end": start + len(quote),
            "source": "ecfr",
            "url": url,
            "path": f"documents/{digest}.txt",
        }
        evidence = builder.add_object(
            "evidence",
            {
                "locator": locator,
                "quote": quote,
                "jurisdiction": passage["jurisdiction"],
                "edition": f"{passage['citation']}, eCFR as of {as_of}",
            },
            object_id=f"evidence:{passage['id']}",
        )
        stated = {
            name: passage[name]
            for name in ("id", "parameter", "value", "unit", "caveat")
        }
        statements.append(
            {"text": quote, "stated": stated, "evidence_refs": [evidence]}
        )
    builder.add_object(
        "answer",
        {
            "statements": statements,
            "scope": "Quoted as published. No statement that a rule applies, and no compliance decision.",
        },
        object_id="answer:spatial-civic",
        references=[
            ref for statement in statements for ref in statement["evidence_refs"]
        ],
        root=True,
    )
    bundle = builder.build()
    result = verify_bundle(bundle)
    if not result.valid:
        raise EvidenceBundleError("; ".join(result.errors))
    return bundle, documents


def write(
    folder: Path, bundle: Mapping[str, Any], documents: Mapping[str, bytes]
) -> Path:
    for name in ("bundles", "documents"):
        (folder / name).mkdir(parents=True, exist_ok=True)
    for digest, raw in documents.items():
        (folder / "documents" / f"{digest}.txt").write_bytes(raw)
    path = folder / "bundles" / f"{bundle['bundle_id'].removeprefix('sha256:')}.json"
    path.write_text(
        json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=1),
        encoding="utf-8",
    )
    return path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export cited widths of building rules."
    )
    parser.add_argument("folder", type=Path)
    parser.add_argument("--as-of", required=True, help="day of the text, YYYY-MM-DD")
    args = parser.parse_args(argv)
    try:
        print(write(args.folder, *export_spatial_civic(args.as_of)))
    except (EvidenceBundleError, OSError, ValueError) as error:
        print(f"not exported: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
