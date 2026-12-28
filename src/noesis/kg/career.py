"""The owner's career dossier: what an application may say, and which employers it may go to (ADR-0023).

``kb_career_dossier`` holds the shareable half of the career notes. Five things happen here:

- ``import_dossier`` stores notes as cited documents. Anything of the personal vault is refused (CAREER-INV-01).
- ``read_dossier`` gives the notes as numbered passages with their bytes, to choose from and to cite.
- ``check_employer_conflict`` compares an employer with the clients under NDA (CAREER-INV-02). It blocks when the list
  cannot be read, names no clients although there are engagements, or when the posting does not say who the employer is.
- ``verify_career_bundle`` is gate #049 for an application (CAREER-INV-03). Every statement cites bytes of the dossier.
  The bytes have to be there, *and* each number, name, abbreviation and claim of rank in the statement has to stand in
  them. There is no language model here. A rewording that drops something passes; one that adds something does not.
- ``rank_vacancies`` orders postings by meaning and by words, with a model that runs on this machine.

What the gate cannot see: a sentence that only uses words of its source but turns their meaning around ("led by" and
"led"). The person who signs the application sees each statement next to its source for that reason.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import os
import re
import struct
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .. import embeddings
from ..errors import NoesisError
from ..kb.text import normalise, sha256, words
from ..verifier.statement import numbers, stem, stems
from .airgap_registry import EngagementAirgapBloom, check_airgap_exclusion, load_engagement_airgap_bloom
from .publish_gate import BROKEN_PROVENANCE_SPAN, _sign_publish_receipt, verify_epistemic_publish_gate
from .registry import KbManifest, KbRecord, KbRegistry

DOSSIER_KB = "kb_career_dossier"
BUNDLE_SCHEMA = "aristoteles.career.bundle-v1"
RECEIPT_SCHEMA = "noesis.career_grounding_receipt-v1"
CONFLICT_SCHEMA = "aristoteles.career.employer_conflict-v1"
RANKING_SCHEMA = "aristoteles.career.vacancy_ranking-v1"
UNSUPPORTED_CLAIM_SPAN = "UNSUPPORTED_CLAIM_SPAN"
CUSTODY_CONFLICT_EMPLOYER_BLOCKED = "CUSTODY_CONFLICT_EMPLOYER_BLOCKED"
DOSSIER_SCHEMA = "aristoteles.career.dossier-v1"
NOTE_KINDS = ("career.role", "career.project", "career.publication", "career.skill_evidence", "career.education")
INDEX = "dossier.json"  # which documents are the present notes; the others are what an older application cites
KEY_ID = "noesis-career-gate-v1"

#: Without "one", which is mostly no number ("one of the first").
_NUMBER_WORDS = {
    word: value
    for value, names in enumerate(
        ("", "", "two zwei", "three drei", "four vier", "five fünf", "six sechs", "seven sieben", "eight acht",
         "nine neun", "ten zehn", "eleven elf", "twelve zwölf")
    )
    for word in names.split()
}  # fmt: skip
#: "a decade" is as much a number as "10 years".
_VAGUE_NUMBERS = frozenset(
    "decade decades dozen dozens hundreds thousands millions jahrzehnt jahrzehnte dutzend".split()
)
#: Words that raise the rank, the share or the size of what somebody did. They have to be in the source.
_RANK = frozenset(
    stem(word)
    for word in """led lead leading leader headed head founder founded cofounder director principal chief staff senior expert
    expertise specialist sole solely single-handedly owner owned managed manager supervised mentored award awarded winning
    first largest fastest best pioneer pioneered fluent native certified accredited proven production
    leitete leiter leiterin gründer gründerin experte expertin verantwortlich fließend muttersprache zertifiziert""".split()
)
#: German writes every noun with a capital, so an ordinary one looks like a name. These say nothing that needs a source. No
#: tools, trades, degrees or ranks; a noun that is missing here is refused like a name, and the writer takes another word.
_PLAIN_NOUNS = frozenset(
    stem(word)
    for word in """ich sie ihr ihre ihrem ihren ihrer ihres ihnen damen herren guten tag anliegen anschreiben ansprechpartner anwendung
    anwendungen arbeit arbeiten arbeitsweise art aspekt aufgabe aufgaben austausch bedarf beispiel beispiele beitrag bereich
    bereiche bereitschaft betrieb bewerbung blick code daten dabei detail details dinge ebene einblick einsatz einstieg entwicklung
    erfahrung erfahrungen ergebnis ergebnisse fall fehler fokus frage fragen freude funktion funktionen gebiet gespräch gespräche
    grund grundlage hintergrund ihrerseits inhalt inhalte interesse kenntnisse kern komponente komponenten kontakt kontext kopf
    lösung lösungen menschen methode methoden mittelpunkt möglichkeit motivation nutzen nutzer nutzung person personen praxis
    problem probleme produkt produkte projekt projekte prozess prozesse punkt qualität rahmen reihe richtung rolle rückmeldung
    schnittstelle schnittstellen schritt schritte schwerpunkt schwerpunkte seite software stelle stellen struktur system systeme
    systemen team teams technik teil teile termin text thema themen tests umfeld umgang umsetzung unternehmen unterlagen
    verbindung verfügung vorgehen vorgaben vorstellung weg weise werkzeug werkzeuge wert wissen woche zeit ziel ziele
    zusammenarbeit zusammenhang zusammenspiel""".split()
)
_MONTHS = "january february march april may june july august september october november december".split()
_YES_NO = frozenset({"yes", "no", "ja", "nein"})


def dossier_manifest() -> KbManifest:
    return KbManifest(
        kb_id=DOSSIER_KB,
        title="Career dossier",
        custody_class="owner_private",
        db_path=f"{DOSSIER_KB}.duckdb",
        capture_root="captures",
    )


def _index(record: KbRecord) -> dict[str, dict[str, str]]:
    try:
        known = json.loads((record.capture_root / INDEX).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    return {str(k): dict(v) for k, v in known.items()}


def _present(record: KbRecord) -> list[tuple[str, str, str, str]]:
    """note_id, kind, digest and text of each present note. A dossier from before there was an index has all its documents."""
    index = _index(record)
    rows = [(n, v["kind"], v["doc_sha256"]) for n, v in index.items()] or [
        (path.stem, "", path.stem) for path in sorted(record.capture_root.glob("*.txt"))
    ]
    return [(n, kind, d, (record.capture_root / f"{d}.txt").read_text(encoding="utf-8")) for n, kind, d in rows]


def import_dossier(
    registry: KbRegistry, notes: Sequence[Mapping[str, Any]], *, replace: bool = False
) -> dict[str, Any]:
    """Store ``notes`` (note_id, kind, body, custody_class, tlp). All of them or, if one is not allowed, none.

    A note with a known ``note_id`` takes the place of the older one. With ``replace`` these notes are the whole dossier.
    """
    found: list[tuple[str, str, str]] = []
    kinds: dict[str, str] = {}
    for note in notes:
        note_id, body = str(note.get("note_id") or ""), note.get("body")
        if not note_id or not isinstance(body, str) or not body.strip():
            raise NoesisError("invalid_career_note", "a career note has a note_id and a body")
        if note.get("kind") not in NOTE_KINDS:
            raise NoesisError("invalid_career_note", f"{note_id}: the kind is one of {', '.join(NOTE_KINDS)}")
        # Said outright and never assumed: a note without these two could be anything.
        if note.get("custody_class") != "owner_private" or note.get("tlp") not in (
            "TLP:AMBER",
            "TLP:GREEN",
            "TLP:CLEAR",
        ):
            raise NoesisError(
                "CUSTODY_EGRESS_DENIED", f"{note_id}: only owner_private notes up to TLP:AMBER belong in the dossier"
            )
        text = normalise(body)
        if note_id in kinds:
            raise NoesisError("invalid_career_note", f"{note_id}: two notes have this note_id")
        kinds[note_id] = str(note["kind"])
        found.append((note_id, sha256(text), text))
    if not found:
        raise NoesisError("invalid_career_note", "there is no note to import")
    try:
        record = registry.kb_get(DOSSIER_KB)
    except NoesisError as error:
        if error.code != "unknown_kb":
            raise
        record = registry.kb_create(dossier_manifest())
    stored = []
    for note_id, digest, text in found:
        path = record.capture_root / f"{digest}.txt"
        new = not path.is_file()
        if new:
            partial = path.with_suffix(".partial")
            with contextlib.suppress(FileNotFoundError):
                partial.unlink()
            with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
                out.write(text)
            os.replace(partial, path)
        stored.append({"note_id": note_id, "doc_sha256": digest, "bytes": len(text.encode()), "new": new})
    index = {} if replace else _index(record)
    index |= {row["note_id"]: {"kind": kinds[row["note_id"]], "doc_sha256": row["doc_sha256"]} for row in stored}
    partial = record.capture_root / f"{INDEX}.partial"
    with contextlib.suppress(FileNotFoundError):
        partial.unlink()
    with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as out:
        json.dump(index, out, ensure_ascii=False, sort_keys=True)
    os.replace(partial, record.capture_root / INDEX)
    return {"kb_id": DOSSIER_KB, "documents": stored}


#: A bullet, a heading, or lines that belong together.
_PASSAGE = re.compile(
    r"[ \t]*(?:[-*•][ \t]|#)[^\n]*(?:\n(?![ \t]*(?:[-*•][ \t]|#|\n))[^\n]+)*|[^\n]+(?:\n(?![ \t]*(?:[-*•][ \t]|#|\n))[^\n]+)*"
)


def read_dossier(kb: KbRecord) -> dict[str, Any]:
    """The present notes in passages. Each has a number and the bytes a claim cites when it rests on it."""
    notes, number = [], 0
    for note_id, kind, digest, text in _present(kb):
        rows = []
        for match in _PASSAGE.finditer(text):
            said = match.group()
            if not re.search(r"\w", said):
                continue
            number += 1
            start = len(text[: match.start()].encode())
            rows.append(
                {"id": f"p{number}", "text": said.strip(), "byte_start": start, "byte_end": start + len(said.encode())}
            )
        notes.append({"note_id": note_id, "kind": kind, "doc_sha256": digest, "passages": rows})
    if not notes:
        raise NoesisError("career_dossier_empty", "import the career notes first")
    return {"schema": DOSSIER_SCHEMA, "kb_id": DOSSIER_KB, "notes": notes}


def notes_of(directory: Path) -> list[dict[str, Any]]:
    """Markdown files that say in their first lines what they are: ``kind``, ``custody_class`` and ``tlp``, between ``---``."""
    notes = []
    for path in sorted(directory.glob("*.md")):
        head = re.match(r"---\n(.*?)\n---\n", text := path.read_text(encoding="utf-8"), re.S)
        if head is None:
            raise NoesisError("invalid_career_note", f"{path.name} does not begin with kind, custody_class and tlp")
        given = dict(line.split(":", 1) for line in head[1].splitlines() if ":" in line)
        notes.append(
            {
                "note_id": path.stem,
                "body": text[head.end() :].strip() + "\n",
                **{k.strip(): v.strip() for k, v in given.items()},
            }
        )
    return notes


def employer_identifiers(vacancy: Mapping[str, Any]) -> list[str]:
    """Everything a posting says about who the employer is. The address of the job board says nothing about that."""
    given = [
        vacancy.get(key) for key in ("employer", "employer_domain", "employer_d000_id", "lei", "wikidata_qid", "ror_id")
    ]
    return sorted({str(value).strip() for value in given if isinstance(value, str) and value.strip()})


def check_employer_conflict(
    bloom: EngagementAirgapBloom | Mapping[str, Any] | str | Path | None, vacancy: Mapping[str, Any]
) -> dict[str, Any]:
    names = employer_identifiers(vacancy)
    reason, found = None, None
    try:
        loaded = (
            bloom
            if isinstance(bloom, EngagementAirgapBloom)
            else EngagementAirgapBloom.from_dict(bloom)
            if isinstance(bloom, Mapping)
            else load_engagement_airgap_bloom(bloom)
            if bloom is not None
            else None
        )
    except (NoesisError, OSError, ValueError):
        loaded = None
    if loaded is None:
        reason = "client_list_unreadable"
    elif not names:
        reason = "employer_unknown"
    elif loaded.engagement_count and not loaded.kind_counts.get("employer", 0):
        # The list was made before clients were part of it. "No match" would only mean that nobody wrote them down.
        reason = "clients_not_registered"
    else:
        found = check_airgap_exclusion(loaded, {"employers": names})
        if found["blocked"]:
            reason = "client_under_nda"
    return {
        "schema": CONFLICT_SCHEMA,
        "vacancy_id": vacancy.get("vacancy_id"),
        "employer_sha256": employer_digest(vacancy),
        "allowed": reason is None,
        "reason_code": None if reason is None else CUSTODY_CONFLICT_EMPLOYER_BLOCKED,
        "reason": reason,
        "airgap_registry_sha256": None if loaded is None else loaded.airgap_registry_sha256,
    }


def employer_digest(vacancy: Mapping[str, Any]) -> str:
    """Ties a decision to the employer it was made for, without its name."""
    return hashlib.sha256(json.dumps(employer_identifiers(vacancy), ensure_ascii=False).encode()).hexdigest()


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def bundle_sha256(bundle: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical(bundle)).hexdigest()


def load_key(path: Path | None) -> ed25519.Ed25519PrivateKey:
    """Without a key of its own the gate would sign with one nobody knows, and the receipt would prove nothing."""
    if path is None:
        raise NoesisError(
            "publish_gate_key_missing", "NOESIS_PUBLISH_GATE_KEY names the Ed25519 key of the career gate"
        )
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), None)
    except (OSError, ValueError, TypeError) as error:
        raise NoesisError("publish_gate_key_invalid", "NOESIS_PUBLISH_GATE_KEY is no readable PEM key") from error
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise NoesisError("publish_gate_key_invalid", "NOESIS_PUBLISH_GATE_KEY is no Ed25519 key")
    return key


def _amounts(text: str) -> list[tuple[str, tuple[str, ...]]]:
    """Each number as (value and unit, the content words after it). "5 years" and "5 teams" are not the same fact."""
    text = re.sub(r"[-–—][ \t]+(?=\d)", " ", text)  # the mark of a list or a range, not a minus
    spelled = re.sub(r"[^\W\d_]+", lambda m: str(_NUMBER_WORDS.get(m.group().lower(), m.group())), text)
    found = []
    for number, _, end in numbers(spelled):
        rest = re.split(r"[.;:!?](?:\s|$)", spelled[end:])[0]
        after = [] if number.unit or number.year else [w for w in stems(rest) if not w.isdigit()][:3]
        found.append((f"{number.value.normalize():f}{number.unit}", tuple(after)))
    return found


def _versions(text: str) -> set[tuple[str, str]]:
    """A number right behind a name belongs to it: ``Lean 4``, ``Python 3.12``."""
    return {(m[1].lower(), m[2]) for m in re.finditer(r"\b([A-Z][\w+#]*) (\d+(?:\.\d+)*)\b", text)}


def _counts_the_same(claim: tuple[str, ...], source: tuple[str, ...]) -> bool:
    """The thing one of them counts stands close behind the number in the other: "13 repositories", "13 Git repositories"."""
    return not claim or (bool(source) and (claim[0] in source or source[0] in claim))


def _names(text: str) -> set[str]:
    """Words that name something: ``Kubernetes``, ``eBPF``, ``C++``. A capital that only starts a sentence does not count."""
    found = set()
    for match in re.finditer(r"[^\W_][\w+#./-]*[\w+#]|[^\W\d_]", text):
        word = match.group()
        if word == "I" or not any(c.isupper() for c in word):
            continue
        starts = (
            not text[: match.start()].strip()
            or re.search(r"(?:[.!?:]\s*|\n[\s*•-]*)$", text[: match.start()]) is not None
        )
        if starts and word[1:].islower():
            continue
        found.add(word)
    return found


def _tokens(text: str) -> set[str]:
    pieces = re.findall(r"[^\W_][\w+#./-]*[\w+#]|[^\W_]", text.lower())
    return {stem(p) for piece in pieces for p in (piece, *re.split(r"[./-]", piece)) if p}


def unsupported(claim: str, evidence: str, addressed: str = "") -> list[str]:
    """What a statement says that its evidence does not. Empty: everything in it has a source.

    ``addressed``: the employer and the role a letter is about. It may name them without a source."""
    problems = []
    have = _amounts(evidence)
    # Only versions the source gives as well; any other number behind a name is a count like the rest.
    counted_text = claim
    for name, number in _versions(claim) & _versions(evidence):
        counted_text = re.sub(rf"\b{re.escape(name)} {re.escape(number)}\b", name, counted_text, flags=re.I)
    for value, after in _amounts(counted_text):
        if not any(there == value and _counts_the_same(after, counted) for there, counted in have):
            problems.append(f"number {value}")
    there = _tokens(evidence)
    named = there | _tokens(addressed) | _PLAIN_NOUNS
    lower = {stem(w) for w in words(claim)}
    problems += [f"number {w}" for w in sorted(_VAGUE_NUMBERS & set(words(claim)) - set(words(evidence)))]
    for name in sorted(_names(claim)):
        parts = [stem(p) for p in re.split(r"[./-]", name.lower()) if p]
        if stem(name.lower()) not in named and not all(p in named for p in parts):
            problems.append(f"name {name}")
    problems += [f"rank {word}" for word in sorted((_RANK & lower) - there)]
    return problems


def _month(value: str, text: str) -> bool:
    """Whether a document names this month, in one of the ways people write it."""
    match = re.fullmatch(r"(\d{4})(?:-(\d{2}))?", value)
    if match is None:
        return False
    year, month = match.groups()
    if month is None:
        return re.search(rf"\b{year}\b", text) is not None
    if not 1 <= int(month) <= 12:
        return False
    name = _MONTHS[int(month) - 1]
    return (
        re.search(rf"\b(?:{year}-{month}|{month}[./]{year}|(?:{name}|{name[:3]}\.?) {year})\b", text, re.I) is not None
    )


def _statements(bundle: Mapping[str, Any]) -> Iterable[tuple[str, str, list[Mapping[str, Any]]]]:
    for section in bundle["tailored_cv_sections"]:
        for bullet in section.get("bullets") or []:
            yield str(bullet["claim_id"]), str(bullet["text"]), list(bullet.get("evidence_spans") or [])
    for paragraph in (bundle.get("cover_letter") or {}).get("paragraphs") or []:
        yield str(paragraph["claim_id"]), str(paragraph["text"]), list(paragraph.get("evidence_spans") or [])


def verify_career_bundle(
    kb: KbRecord, bundle: Mapping[str, Any], *, signing_key: ed25519.Ed25519PrivateKey
) -> dict[str, Any]:
    """The signed answer to whether the dossier carries everything ``bundle`` says. Rejections are signed as well."""
    if bundle.get("schema") != BUNDLE_SCHEMA or bundle.get("custody_class") != "owner_private":
        raise NoesisError("invalid_career_bundle", f"an owner_private {BUNDLE_SCHEMA} is expected")
    violations: list[dict[str, Any]] = []
    documents: dict[str, str | None] = {}

    def refuse(code: str, claim: str, message: str) -> None:
        violations.append({"code": code, "claim_id": claim, "message": message})

    def document(digest: Any) -> str | None:
        name = str(digest)
        if name not in documents:
            path = kb.capture_root / f"{name}.txt"
            known = re.fullmatch("[0-9a-f]{64}", name) and path.is_file()
            documents[name] = path.read_text(encoding="utf-8") if known else None
        return documents[name]

    claims, quotes, seen = [], dict[str, str](), set[str]()
    try:
        statements = list(_statements(bundle))
        sections = [dict(section) for section in bundle["tailored_cv_sections"]]
        answers = [dict(answer) for answer in bundle.get("screening_answers") or []]
    except (KeyError, TypeError, AttributeError) as error:
        raise NoesisError("invalid_career_bundle", f"the bundle is not complete: {error}") from error
    for claim_id, _, spans in statements:
        if claim_id in seen:
            refuse(BROKEN_PROVENANCE_SPAN, claim_id, "this claim_id is used twice")
        seen.add(claim_id)
        citations, texts = [], []
        for span in spans:
            body = document(span.get("doc_sha256"))
            start, end = span.get("byte_start"), span.get("byte_end")
            if span.get("kb_id") != kb.manifest.kb_id or body is None:
                refuse(BROKEN_PROVENANCE_SPAN, claim_id, "the document that is cited is not in the dossier")
                continue
            raw = body.encode("utf-8")
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(raw):
                refuse(BROKEN_PROVENANCE_SPAN, claim_id, "the bytes that are cited are not in the document")
                continue
            try:
                before, quote = raw[:start].decode("utf-8"), raw[start:end].decode("utf-8")
            except UnicodeDecodeError:
                refuse(BROKEN_PROVENANCE_SPAN, claim_id, "the span begins or ends inside a character")
                continue
            citations.append(
                {
                    "doc_sha256": span["doc_sha256"],
                    "start_char": len(before),
                    "end_char": len(before) + len(quote),
                    "quote_sha256": sha256(quote),
                }
            )
            texts.append(quote)
        claims.append({"claim_id": claim_id, "citations": citations})
        quotes[claim_id] = "\n".join(texts)
    gate = verify_epistemic_publish_gate(
        kb,
        claims,
        target_tlp="TLP:AMBER",
        source_documents={k: v for k, v in documents.items() if v is not None},
        signing_key=signing_key,
        key_id=KEY_ID,
    )
    violations += [
        {"code": v["code"], "claim_id": v.get("claim_id"), "message": v["message"]} for v in gate["violations"]
    ]
    vacancy = bundle.get("vacancy") or {}
    addressed = f"{vacancy.get('employer') or ''} {vacancy.get('role_title') or ''}"
    letter = {str(p["claim_id"]) for p in (bundle.get("cover_letter") or {}).get("paragraphs") or []}
    for claim_id, text, _ in statements:
        if quotes[claim_id] and (extra := unsupported(text, quotes[claim_id], addressed if claim_id in letter else "")):
            refuse(UNSUPPORTED_CLAIM_SPAN, claim_id, f"the cited text does not say: {', '.join(extra)}")

    # Title, organisation and dates stand above the bullets, so the documents of the bullets have to name them.
    for index, section in enumerate(sections):
        cited = {str(s.get("doc_sha256")) for b in section.get("bullets") or [] for s in b.get("evidence_spans") or []}
        whole = "\n".join(found for name in sorted(cited) if (found := document(name)))
        place = f"section[{index}]"
        for key in ("organization", "title"):
            value = " ".join(words(str(section.get(key) or "")))
            if value and value not in " ".join(words(whole)):
                refuse(UNSUPPORTED_CLAIM_SPAN, place, f"the cited documents do not name this {key}")
        dates = section.get("date_range") or {}
        for key in ("start", "end"):
            value = str(dates.get(key) or "")
            if not value:
                continue
            open_end = value.lower() == "present" and re.search(
                r"\b(?:present|current|today|heute|laufend)\b", whole, re.I
            )
            if not (open_end or _month(value, whole)):
                refuse(UNSUPPORTED_CLAIM_SPAN, place, f"the cited documents do not give this {key} date")

    # "Yes" has no words to compare. Such answers are listed, and the person who signs decides about them.
    for_review = []
    for answer in answers:
        key, value = str(answer.get("field_key")), str(answer.get("answer_value"))
        source = document(answer.get("evidence_doc_sha256"))
        if answer.get("source") != DOSSIER_KB or source is None:
            refuse(BROKEN_PROVENANCE_SPAN, key, "the answer has no document in the dossier")
        elif value.strip().lower() in _YES_NO:
            for_review.append(key)
        elif extra := unsupported(value, source):
            refuse(UNSUPPORTED_CLAIM_SPAN, key, f"the cited text does not say: {', '.join(extra)}")

    codes = {str(v["code"]) for v in violations}
    refusal = next(
        (c for c in (BROKEN_PROVENANCE_SPAN, UNSUPPORTED_CLAIM_SPAN) if c in codes), min(codes, default=None)
    )
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "gate_id": "inbox.epistemic_publish_gate",
        "bundle_sha256": bundle_sha256(bundle),
        "approved": not violations,
        "error_code": refusal,
        "claim_ids": [claim_id for claim_id, _, _ in statements],
        "answers_for_review": for_review,
        "gate_receipt_sha256": gate["receipt_sha256"],
        "violations": violations,
        "verified_at": gate["verified_at"],
    }
    return _sign_publish_receipt(receipt, signing_key=signing_key, key_id=KEY_ID)


def _vectors(texts: list[str]) -> list[tuple[float, ...]]:
    found: list[tuple[float, ...]] = []
    for start in range(0, len(texts), embeddings.MOST_TEXTS):
        part = [t[: embeddings.MOST_CHARACTERS] for t in texts[start : start + embeddings.MOST_TEXTS]]
        for vector in embeddings.embed_texts(part)["vectors"]:
            raw = base64.b64decode(vector)
            found.append(struct.unpack(f"<{len(raw) // 4}f", raw))
    return found


def _paragraphs(text: str) -> list[str]:
    parts = [p.strip() for p in re.split(r"\n\s*\n|\n(?=\s*[-*•#])", text) if len(p.split()) >= 3]
    return parts or [text.strip()]


def rank_vacancies(kb: KbRecord, vacancies: Sequence[Mapping[str, Any]], *, most: int = 20) -> dict[str, Any]:
    """``fit_score`` is half meaning and half words. Both lie between 0 and 1 and are comparable within one call only."""
    documents = [text for *_, text in _present(kb)]
    if not documents:
        raise NoesisError("career_dossier_empty", "import the career notes first")
    if not vacancies:
        return {"schema": RANKING_SCHEMA, "vacancies": []}
    evidence = [part for text in documents for part in _paragraphs(text)]
    bags = [Counter(stems(part)) for part in evidence]
    average = sum(map(len, bags)) / len(bags)
    seen_in = Counter(word for bag in bags for word in bag)

    def weight(word: str) -> float:
        return math.log(1 + (len(bags) - seen_in[word] + 0.5) / (seen_in[word] + 0.5))

    texts = [f"{v.get('title') or ''}\n{v.get('description') or ''}".strip() for v in vacancies]
    known = _vectors(evidence)
    wanted = [_paragraphs(text)[:40] for text in texts]
    asked = iter(_vectors([part for parts in wanted for part in parts]))
    rows: list[dict[str, Any]] = []
    for vacancy, text, parts in zip(vacancies, texts, wanted, strict=True):
        near = [max(sum(a * b for a, b in zip(next_one, k, strict=True)) for k in known) for next_one in
                (next(asked) for _ in parts)]  # fmt: skip
        dense = max(0.0, min(1.0, sum(near) / len(near)))
        query = set(stems(text))
        lexical = max(
            sum(
                weight(w) * bag[w] * 2.2 / (bag[w] + 1.2 * (0.25 + 0.75 * len(bag) / average))
                for w in query & bag.keys()
            )
            for bag in bags
        )
        skills = {stem(name.lower()) for name in _names(str(vacancy.get("description") or ""))}
        rows.append(
            {
                "vacancy_id": vacancy.get("vacancy_id"),
                "dense": round(dense, 4),
                "lexical": lexical,
                "skill_coverage_ratio": round(len(skills & seen_in.keys()) / len(skills), 4) if skills else 0.0,
                "evidence_density": round(sum(1 for value in near if value >= 0.5) / len(near), 4),
            }
        )
    top = max(row["lexical"] for row in rows) or 1.0
    for row in rows:
        row["lexical"] = round(row["lexical"] / top, 4)
        row["fit_score"] = round((row["dense"] + row["lexical"]) / 2, 4)
    rows.sort(key=lambda row: (-row["fit_score"], str(row["vacancy_id"])))
    return {"schema": RANKING_SCHEMA, "vacancies": rows[:most]}
