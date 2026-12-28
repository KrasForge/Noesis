"""The ``noesis`` command. Results are JSON on stdout; an error is JSON on stderr with exit code 1, or 2 for wrong usage.

Exit code 3: the command worked, and what it checked is not in order.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from . import __version__
from .errors import NoesisError
from .settings import Settings

NOT_IN_ORDER = 3


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="noesis", description="Evidence engine: documents, claims, tables of others")
    top.add_argument("--version", action="version", version=__version__)
    top.add_argument("--home", type=Path, help="directory of the databases (NOESIS_HOME)")
    commands = top.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create the databases")
    commands.add_parser("doctor", help="check databases, packs and tables")
    one = commands.add_parser("validate-packs", help="check every pack.toml; exit code 3 if one is quarantined")
    one.add_argument("root", type=Path, nargs="?", help="directory with areas/ and cold/ (NOESIS_PACKS_ROOT)")
    one = commands.add_parser("lock-packs", help="write pack-lock.toml for the packs as they are now")
    one.add_argument("root", type=Path)
    one = commands.add_parser("ingest", help="add a UTF-8 text file; queued if a server has the warehouse")
    one.add_argument("file", type=Path)
    for name, text in (
        ("source-key", "stable name of the source; default: the URL, or the path"),
        ("title", ""),
        ("url", ""),
        ("publisher", "who printed it; decides which origins are independent"),
        ("area", ""),
        ("valid-at", "since when it is public"),
        ("recorded-at", "for old archives: when you got it"),
    ):
        one.add_argument(f"--{name}", help=text or None)
    one.add_argument("--upstream", action="append", default=[], help="address it was taken from; can be repeated")
    one = commands.add_parser("withdraw", help="mark a source as taken back")
    one.add_argument("source_key")
    for name, text in (
        ("query", "search for sentences"),
        ("verify", "check a claim"),
        ("export", "check a claim, write a bundle"),
    ):
        one = commands.add_parser(name, help=text)
        one.add_argument("text")
        one.add_argument("--area")
        one.add_argument("--valid-at")
        one.add_argument("--recorded-at")
        if name == "query":
            one.add_argument("--limit", type=int, default=10)
        else:
            one.add_argument("--quantity", type=json.loads, help='{"dataset": ..., "where": {...}, "value": "10.6"}')
        if name == "export":
            one.add_argument("--output", type=Path, required=True)
            one.add_argument(
                "--redacted-attested",
                action="store_true",
                help="emit a Steganos redacted_attested bundle (commits restricted bodies + TEE/ZK quote)",
            )
            one.add_argument(
                "--target-tlp",
                choices=("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"),
                default="TLP:GREEN",
                help="target TLP level for --redacted-attested export",
            )
            one.add_argument(
                "--source-tlp",
                choices=("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"),
                default="TLP:RED",
                help="default source TLP classification for --redacted-attested export",
            )
            one.add_argument("--attestation-quote", type=Path, help="JSON file with signed TEE/ZK attestation quote")
            one.add_argument(
                "--commitment-salts",
                type=Path,
                help="optional JSON mapping of doc_sha256 -> commitment salt for deterministic attestation",
            )
            one.add_argument(
                "--pinned-measurements",
                type=Path,
                help="JSON list of pinned Oikos publish-image.yml measurement digests",
            )
            one.add_argument(
                "--pinned-attester-keys",
                type=Path,
                help="JSON mapping of attester_key_id -> PEM or TrustedKey dict",
            )
    one = commands.add_parser("verify-bundle", help="check a bundle offline")
    one.add_argument("file", type=Path)
    one.add_argument("--expect", help="the bundle_sha256 you were given by someone you trust")
    one.add_argument(
        "--pinned-measurements",
        type=Path,
        help="JSON list of pinned Oikos publish-image.yml measurement digests (for redacted_attested bundles)",
    )
    one.add_argument(
        "--pinned-attester-keys",
        type=Path,
        help="JSON mapping of attester_key_id -> PEM or TrustedKey dict (for redacted_attested bundles)",
    )
    one = commands.add_parser("export-cold", help="freeze tables of a DuckDB file to Parquet, once")
    one.add_argument("--database", type=Path, required=True)
    one.add_argument("--area", required=True)
    one.add_argument("--table", action="append", required=True)
    kb_cmd = commands.add_parser("kb", help="manage ADR-009 isolated knowledge bases and compiled Modulo wikis")
    kb_sub = kb_cmd.add_subparsers(dest="kb_command", required=True)
    kb_sub.add_parser("list", help="list registered knowledge bases")
    kb_create_p = kb_sub.add_parser("create", help="create a knowledge base from a kb.toml file or flags")
    kb_create_p.add_argument("target", help="path to kb.toml or a new kb_id")
    kb_create_p.add_argument("--title", help="human title when creating by kb_id")
    kb_create_p.add_argument(
        "--custody-class",
        choices=("public_reference", "topical_corpus", "engagement_airgap", "owner_private"),
        default="topical_corpus",
    )
    kb_create_p.add_argument("--overwrite", action="store_true")
    kb_status_p = kb_sub.add_parser("status", help="show counts, custody class, and federation status of a KB")
    kb_status_p.add_argument("kb_id")
    kb_export_p = kb_sub.add_parser("export", help="export a verifiable snapshot archive (.tar.gz or .tar.zst)")
    kb_export_p.add_argument("kb_id")
    kb_export_p.add_argument("--output", type=Path, required=True)
    kb_export_p.add_argument("--include-private", action="store_true")
    kb_verify_p = kb_sub.add_parser("verify", help="verify a live KB or snapshot archive; exit code 3 on failure")
    kb_verify_p.add_argument("target", help="kb_id or path to snapshot archive")
    kb_wiki_p = kb_sub.add_parser("compile-wiki", help="compile a KB into a deterministic Modulo Markdown wiki")
    kb_wiki_p.add_argument("kb_id")
    kb_wiki_p.add_argument("--output", type=Path, help="directory or .zip archive path")
    kb_wiki_p.add_argument("--format", dest="export_format", choices=("dir", "zip", "pack-v2"), default="dir")
    kb_wiki_p.add_argument("--decimal-division", help="filter entities to one 3-digit ADR-008 division")
    kb_wiki_p.add_argument("--cluster-id", help="filter entities to one Louvain cluster")
    kb_wiki_p.add_argument("--query", help="seed PPR subgraph filter query")
    kb_wiki_p.add_argument("--valid-at")
    kb_wiki_p.add_argument("--recorded-at")
    kb_wiki_p.add_argument("--sync", action="store_true", help="non-destructive sync against existing --output dir")
    one = commands.add_parser("career-import", help="make a folder of Markdown notes the career dossier (ADR-0023)")
    one.add_argument("notes", type=Path)
    one.add_argument(
        "--clients",
        type=Path,
        help="file with one client under NDA a line, empty for none; none of them gets an application",
    )
    one = commands.add_parser("serve", help="the MCP server")
    one.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    one.add_argument("--tls-cert", type=Path, help="server TLS certificate PEM (NOESIS_TLS_CERT)")
    one.add_argument("--tls-key", type=Path, help="server TLS private key PEM (NOESIS_TLS_KEY)")
    one.add_argument(
        "--tls-client-ca",
        type=Path,
        help="CA bundle PEM to verify client certificates for mTLS (NOESIS_TLS_CLIENT_CA)",
    )
    one.add_argument(
        "--health-port",
        type=int,
        help="separate plain-HTTP port serving only GET /health (NOESIS_HEALTH_PORT)",
    )
    return top


def _doctor(settings: Settings) -> dict[str, Any]:
    from .service import Service

    service, checks = Service(settings), dict[str, Any]()
    try:
        try:
            checks["warehouse"] = {"ok": True, **service.warehouse.counts()}
        except NoesisError as error:  # a running server has it open: that is how it should be
            checks["warehouse"] = {"ok": error.code == "warehouse_in_use", "note": str(error)}
        checks["control"] = {"ok": service.control.healthy()}
        packs, tables = service.packs.all().values(), []
        for pack in packs:
            for name in pack.datasets if pack.status in ("active", "frozen") else ():
                try:
                    service.federation.table(pack, name)
                except NoesisError as error:
                    # A table that was never published is no fault of this installation.
                    tables.append({"table": f"{pack.area}.{name}", "code": error.code, "message": error.message})
        bad = [{"area": pack.area, "problem": pack.problem} for pack in packs if pack.status == "quarantined"]
        checks["packs"] = {"ok": not bad, "count": len(packs), "quarantined": bad}
        checks["tables"] = {"ok": all(one["code"] == "not_published" for one in tables), "problems": tables}
    finally:
        service.close()
    return {"ok": all(one["ok"] for one in checks.values()), "version": __version__, "checks": checks}


def _ingest(settings: Settings, args: argparse.Namespace) -> dict[str, Any]:
    from .kb.store import MAX_CHARS, Document
    from .kb.text import normalise
    from .service import Service

    if args.file.stat().st_size > 4 * MAX_CHARS:
        raise NoesisError("document_too_large", f"a document has at most {MAX_CHARS} characters")
    document = Document(
        normalise(args.file.read_bytes()),
        args.source_key or args.url or str(args.file.resolve()),
        args.title,
        args.url,
        args.publisher,
        args.area,
        args.valid_at,
        tuple(args.upstream),
    )
    service = Service(settings)
    try:
        return {
            "status": "ingested",
            "publication": service.warehouse.ingest(document, recorded_at=args.recorded_at).as_dict(),
        }
    except NoesisError as error:
        if error.code != "warehouse_in_use":
            raise
        extra = {"recorded_at": args.recorded_at} if args.recorded_at else {}
        return {"status": "queued", "sequence": service.control.enqueue(asdict(document) | extra)}
    finally:
        service.close()


def _kb_cli(settings: Settings, args: argparse.Namespace) -> tuple[Any, int]:
    from .service import Service

    service = Service(settings)
    try:
        cmd = args.kb_command
        if cmd == "list":
            return service.kb_manage_corpora("list"), 0
        if cmd == "create":
            target = Path(args.target)
            manifest: Any = (
                target
                if target.is_file()
                else {
                    "kb_id": args.target,
                    "title": args.title or args.target,
                    "custody_class": args.custody_class,
                }
            )
            return service.kb_manage_corpora("create", manifest=manifest, overwrite=args.overwrite), 0
        if cmd == "status":
            return service.kb_manage_corpora("status", args.kb_id), 0
        if cmd == "export":
            return (
                service.kb_manage_corpora(
                    "snapshot_export",
                    args.kb_id,
                    output_path=args.output,
                    include_private=args.include_private,
                ),
                0,
            )
        if cmd == "verify":
            report = service.kb_registry.kb_verify(args.target)
            return report, 0 if report["ok"] else NOT_IN_ORDER
        if cmd == "compile-wiki":
            if args.sync and args.output is None:
                raise NoesisError("invalid_query", "--sync requires --output <dir>")
            if args.sync and args.export_format != "dir":
                raise NoesisError("invalid_query", "--sync only applies to --format dir")
            out = service.kg_compile_wiki(
                kb_id=args.kb_id,
                decimal_division=args.decimal_division,
                cluster_id=args.cluster_id,
                query=args.query,
                valid_at=args.valid_at,
                recorded_at=args.recorded_at,
                existing_dir=args.output if args.sync else None,
                apply_sync=bool(args.sync),
                output_path=None if args.sync else args.output,
                export_format=args.export_format,
            )
            return out, NOT_IN_ORDER if out.get("sync", {}).get("has_conflicts") else 0
        raise NoesisError("invalid_action", f"unknown kb command: {cmd!r}")
    finally:
        service.close()


def _load_optional_json(path: Path | None, label: str) -> Any:
    if path is None:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise NoesisError("invalid_setting", f"{label} ({path}) is not valid JSON") from error


def run(args: argparse.Namespace) -> tuple[Any, int]:
    if args.command == "verify-bundle":
        from .verifier import bundle

        pinned_measurements = _load_optional_json(args.pinned_measurements, "--pinned-measurements")
        pinned_attester_keys = _load_optional_json(args.pinned_attester_keys, "--pinned-attester-keys")
        try:
            found = bundle.verify(
                json.loads(args.file.read_text(encoding="utf-8")),
                pinned_measurements=pinned_measurements,
                pinned_attester_keys=pinned_attester_keys,
            )
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise NoesisError("invalid_bundle", "the file is not JSON") from error
        if args.expect and args.expect != found["bundle_sha256"]:
            raise NoesisError("bundle_digest_mismatch", "the bundle is consistent, but it is not the one you expect")
        return found, 0
    settings = Settings.load()
    if args.home:
        settings = replace(settings, home=args.home)
    if args.command == "validate-packs":
        from .packs import Packs

        root = args.root or settings.packs
        if not root.is_dir():
            raise NoesisError("no_packs", f"{root} is no directory")
        areas = [pack.as_dict() for pack in Packs(root, "all").all().values()]
        bad = [one for one in areas if one["status"] == "quarantined"]
        return {
            "valid": not bad and bool(areas),
            "areas": len(areas),
            "quarantined": bad,
        }, NOT_IN_ORDER if bad or not areas else 0
    if args.command == "lock-packs":
        from .packs import LOCK, lock

        text = lock(args.root)
        (args.root / LOCK).write_text(text, encoding="utf-8")
        return {"file": str(args.root / LOCK), "packs": text.count("[packs.")}, 0
    if args.command == "career-import":
        from .kg import career
        from .kg.airgap_registry import AirgapAuditScopeRegistry, export_engagement_airgap_bloom
        from .kg.registry import KbRegistry

        made = career.import_dossier(KbRegistry(settings.kbs), career.notes_of(args.notes), replace=True)
        if args.clients is not None:
            clients = [line.strip() for line in args.clients.read_text(encoding="utf-8").splitlines() if line.strip()]
            registry = AirgapAuditScopeRegistry(settings.airgap_registry)
            if clients:
                registry.register_audit_scope("kb_audit_career_clients", employers=clients)
            export_engagement_airgap_bloom(registry, settings.airgap_bloom)
        return {"notes": len(made["documents"]), "clients": "kept" if args.clients is None else len(clients)}, 0
    if args.command == "export-cold":
        from .federation.cold import export

        return export(args.database, args.area, args.table, settings.cold), 0
    if args.command == "kb":
        return _kb_cli(settings, args)
    if args.command == "doctor":
        report = _doctor(settings)
        return report, 0 if report["ok"] else NOT_IN_ORDER
    if args.command == "ingest":
        return _ingest(settings, args), 0
    if args.command == "serve":
        overrides: dict[str, Any] = {}
        if args.tls_cert is not None:
            overrides["tls_cert"] = args.tls_cert
        if args.tls_key is not None:
            overrides["tls_key"] = args.tls_key
        if args.tls_client_ca is not None:
            overrides["tls_client_ca"] = args.tls_client_ca
        if args.health_port is not None:
            if not 1 <= args.health_port <= 65535:
                raise NoesisError("invalid_setting", "--health-port is a TCP port between 1 and 65535")
            overrides["health_port"] = args.health_port
        if overrides:
            settings = replace(settings, **overrides)
    from .service import Service

    service = Service(settings)
    if args.command == "serve":
        from .mcp.server import serve

        serve(service, args.transport)
        return None, 0
    try:
        if args.command == "init":
            return {
                "warehouse": str(settings.warehouse),
                "control": str(settings.control),
                **service.warehouse.counts(),
                "control_ok": service.control.healthy(),
            }, 0
        if args.command == "withdraw":
            return service.warehouse.withdraw(args.source_key).as_dict(), 0
        if args.command == "query":
            return service.search_evidence(args.text, args.area, args.limit, args.valid_at, args.recorded_at), 0
        given = {
            "area": args.area,
            "valid_at": args.valid_at,
            "recorded_at": args.recorded_at,
            "quantity": args.quantity,
        }
        if args.command == "verify":
            return service.verify_claim(args.text, **given), 0
        if args.redacted_attested:
            quote_payload = _load_optional_json(args.attestation_quote, "--attestation-quote")
            salts_payload = _load_optional_json(args.commitment_salts, "--commitment-salts")
            measurements_payload = _load_optional_json(args.pinned_measurements, "--pinned-measurements") or ()
            attester_keys_payload = _load_optional_json(args.pinned_attester_keys, "--pinned-attester-keys")
            made = service.export_redacted_attested_bundle(
                args.text,
                **given,
                target_tlp=args.target_tlp,
                default_source_tlp=args.source_tlp,
                commitment_salts=salts_payload,
                attestation_quote=quote_payload,
                pinned_measurements=measurements_payload,
                pinned_attester_keys=attester_keys_payload,
            )
        else:
            made = service.export_evidence_bundle(args.text, **given)
        args.output.write_text(json.dumps(made, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
        return {
            "file": str(args.output),
            "bundle_sha256": made["bundle_sha256"],
            "verdict": made["answer"]["verdict"],
            **({"bundle_mode": made["bundle_mode"]} if "bundle_mode" in made else {}),
        }, 0
    finally:
        service.close()


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        value, code = run(args)
    except (NoesisError, OSError) as error:
        known = error if isinstance(error, NoesisError) else NoesisError("file_error", str(error))
        print(json.dumps({"error": known.code, "message": known.message}, ensure_ascii=False), file=sys.stderr)
        return 1
    if value is not None:
        print(json.dumps(value, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
