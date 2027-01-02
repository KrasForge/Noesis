"""Clean-wheel build gate and 68-tool FastMCP registration tests (NOESIS-3205).

Verifies:
- mount-stages-wheel-gate/REQ-028: freshly built dist/noesis_evidence-*.whl installed
  into a clean virtualenv with no repo checkout on PYTHONPATH registers all 68
  allowlisted tools from WBS 1.1 on noesis.mcp.server and executes with 0 imports
  from src/kb/.
"""

from __future__ import annotations

import ast
import asyncio
import json
import os
import subprocess
import sys
import venv
import zipfile
from pathlib import Path
from typing import Any

from fastmcp import Client
from fastmcp.server.auth import AccessToken

from noesis.mcp import server as mcp_server

REPO_ROOT = Path(__file__).resolve().parents[2]

ALLOWLIST_TOOLS_68: tuple[str, ...] = (
    "accept_intake_playbook_revision",
    "annotate_exploration_source",
    "annotate_intake_feed_item",
    "assess_maintenance_health",
    "calculate_decision_sensitivity",
    "capture_exploration_page",
    "command_guided_playbook_run",
    "command_intake_creation",
    "command_intake_mode",
    "command_practice_review",
    "create_practice_pack",
    "create_research_decision",
    "decide_exploration_suggestion",
    "decide_intake_feed_item",
    "discover_intake_modes",
    "export_intake_creation",
    "export_intake_mode",
    "export_modulo_intake_handoff",
    "export_practice_pack",
    "inspect_exploration_source",
    "inspect_guided_playbook_run",
    "inspect_intake_creation",
    "inspect_intake_feed_item",
    "inspect_intake_mode",
    "inspect_intake_playbook",
    "inspect_practice_pack",
    "inspect_practice_review",
    "inspect_research_decision",
    "inspect_research_project",
    "list_due_practice",
    "list_intake_feed_inbox",
    "list_intake_feed_signal_rules",
    "list_intake_feed_subscriptions",
    "list_intake_modes",
    "mark_intake_feed_read",
    "preflight_intake_mode",
    "preview_intake_feed_signal_rule",
    "preview_intake_feed_signals",
    "promote_awareness_item",
    "promote_problem_playbook",
    "propose_intake_playbook_revision",
    "record_intake_iteration_outcome",
    "record_maintenance_finding",
    "record_problem_step",
    "refresh_intake_feed_inbox",
    "review_intake_iteration_stability",
    "revise_intake_playbook",
    "revise_practice_pack",
    "revise_research_decision",
    "route_intake_mode",
    "save_intake_feed_signal_rule",
    "scan_intake_maintenance",
    "start_awareness_from_inbox",
    "start_guided_playbook_run",
    "start_intake_creation",
    "start_intake_iteration",
    "start_intake_maintenance",
    "start_intake_mode",
    "start_intake_research_topic",
    "start_practice_review",
    "start_problem_session",
    "subscribe_intake_feed",
    "suggest_exploration_sources",
    "triage_awareness_batch",
    "triage_awareness_item",
    "verify_intake_mode_export",
    "verify_practice_export",
    "visit_exploration_feed_item"
)


def _find_src_kb_ast_imports(pkg_root: Path) -> list[str]:
    """Return any top-level AST imports targeting kb, src.kb, or src."""
    violations: list[str] = []
    for py_file in sorted(pkg_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "kb" or alias.name.startswith(("kb.", "src.kb", "src.")):
                        violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                if node.module == "kb" or node.module.startswith(("kb.", "src.kb", "src.")):
                    violations.append(
                        f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}: from {node.module} import ..."
                    )
                if node.module.startswith("tools.knowledge_engine_mcp.intake"):
                    violations.append(
                        f"{py_file.relative_to(REPO_ROOT)}:{node.lineno}: dangling import {node.module}"
                    )
    return violations


# mount-stages-wheel-gate/REQ-028
def test_static_ast_zero_src_kb_imports() -> None:
    """Every module under src/noesis/ must have 0 top-level imports from src/kb/."""
    assert len(ALLOWLIST_TOOLS_68) == 68
    violations = _find_src_kb_ast_imports(REPO_ROOT / "src" / "noesis")
    assert violations == [], f"Forbidden src/kb or dangling imports detected: {violations}"


# mount-stages-wheel-gate/REQ-028
def test_all_68_allowlisted_tools_registered_on_fastmcp_server(service: Any) -> None:
    """noesis.mcp.server.build registers every WBS 1.1 allowlisted tool plus distill_session_artifacts."""
    server = mcp_server.build(service, background=False)
    registered = {t.name for t in asyncio.run(server.list_tools())}
    missing = sorted(set(ALLOWLIST_TOOLS_68) - registered)
    assert missing == [], f"Allowlisted tools missing from FastMCP server: {missing}"
    assert "distill_session_artifacts" in registered


# mount-stages-wheel-gate/REQ-028
def test_d4_no_dangling_intake_register_imports() -> None:
    """D4: test_intake_cross_mode_mcp_journey.py parses cleanly with no tools.knowledge_engine_mcp.intake import."""
    journey = REPO_ROOT / "tests" / "unit" / "kb" / "test_intake_cross_mode_mcp_journey.py"
    assert journey.exists()
    tree = ast.parse(journey.read_text(encoding="utf-8"), filename=str(journey))
    dangling = [
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("tools.knowledge_engine_mcp.intake")
    ]
    assert dangling == [], f"Dangling D4 imports remain: {dangling}"


# mount-stages-wheel-gate/REQ-028
def test_representative_stage_tools_execute_via_server(service: Any, monkeypatch: Any) -> None:
    """Representative ledger + Group A/B/C tools execute end-to-end with 0 src/kb/ runtime imports."""
    token = AccessToken(
        token="test-token",
        client_id="tester",
        scopes=[
            "knowledge:read",
            "knowledge:intake:write",
            "knowledge:reviews:write",
            "namespace:internal_eng:read",
            "namespace:internal_eng:write",
        ],
    )
    monkeypatch.setattr(mcp_server, "get_access_token", lambda: token)
    def _loaded_kb() -> set[str]:
        return {
            name
            for name, mod in sys.modules.items()
            if (name == "kb" or name.startswith(("kb.", "src.kb")))
            or (
                getattr(mod, "__file__", None)
                and f"{os.sep}src{os.sep}kb{os.sep}" in str(getattr(mod, "__file__", ""))
            )
        }

    kb_before = _loaded_kb()
    server = mcp_server.build(service, background=False)

    async def _exercise() -> dict[str, Any]:
        async with Client(server) as client:
            async def _unwrap(data: Any) -> dict[str, Any]:
                if isinstance(data, dict) and str(data.get("uri", "")).startswith("artifact://"):
                    res = await client.read_resource(data["uri"])
                    loaded: dict[str, Any] = json.loads(res[0].text)
                    return loaded
                assert isinstance(data, dict)
                return data

            catalog = await _unwrap((await client.call_tool("discover_intake_modes", {})).data)
            problem = await _unwrap(
                (await client.call_tool(
                    "start_problem_session",
                    {
                        "request_key": "ps-1",
                        "symptom": "Latency spike",
                        "environment": "staging",
                        "urgency": "high",
                        "success_check": "p95 < 50ms",
                        "namespace": "internal_eng",
                    },
                )).data
            )
            pack = await _unwrap(
                (await client.call_tool(
                    "create_practice_pack",
                    {
                        "request_key": "pk-1",
                        "title": "Wheel gate pack",
                        "cards": [{"id": "c1", "prompt": "Q?", "answer": "A."}],
                        "namespace": "internal_eng",
                    },
                )).data
            )
            maint = await _unwrap(
                (await client.call_tool(
                    "start_intake_maintenance",
                    {
                        "session_id": "m-1",
                        "namespace": "internal_eng",
                    },
                )).data
            )
            sub = await _unwrap(
                (await client.call_tool(
                    "subscribe_intake_feed",
                    {
                        "source_kind": "rss",
                        "url": "https://example.invalid/feed.xml",
                        "name": "Test Feed",
                        "namespace": "internal_eng",
                    },
                )).data
            )
            return {"catalog": catalog, "problem": problem, "pack": pack, "maint": maint, "sub": sub}

    out = asyncio.run(_exercise())
    reg = out["catalog"]["registry_order"]
    sig = out["catalog"]["signal_priority"]
    assert reg.index("decision_support") < reg.index("problem_solving")
    assert sig.index("problem_solving") < sig.index("decision_support")
    assert out["problem"].get("session_id")
    assert out["pack"]["pack_id"]
    assert out["maint"]["session_id"] == "m-1"
    assert out["sub"].get("subscription_id") or out["sub"].get("id")

    newly_loaded_kb = sorted(_loaded_kb() - kb_before)
    assert newly_loaded_kb == [], f"Runtime src/kb imports detected: {newly_loaded_kb}"


# mount-stages-wheel-gate/REQ-028
def test_clean_wheel_build_and_isolated_venv_import_gate(tmp_path: Path) -> None:
    """Build dist/noesis_evidence-*.whl, install into a clean venv with no repo on PYTHONPATH, and verify."""
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    build_res = subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(dist_dir), str(REPO_ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_res.returncode == 0, f"Wheel build failed:\nSTDOUT: {build_res.stdout}\nSTDERR: {build_res.stderr}"
    wheels = sorted(dist_dir.glob("noesis_evidence-*.whl"))
    assert len(wheels) == 1, f"Expected 1 wheel in {dist_dir}, got {wheels}"
    wheel_path = wheels[0]

    with zipfile.ZipFile(wheel_path) as zf:
        names = zf.namelist()
    assert any(n == "noesis/mcp/server.py" for n in names), "wheel missing noesis/mcp/server.py"
    assert any(n == "noesis/mcp/intake_stages.py" for n in names), "wheel missing noesis/mcp/intake_stages.py"
    assert any(n.startswith("noesis/stages/") and n.endswith(".py") for n in names), "wheel missing noesis/stages/"
    bad_wheel_entries = [n for n in names if n.startswith(("kb/", "src/kb/"))]
    assert bad_wheel_entries == [], f"Wheel must exclude src/kb/: {bad_wheel_entries}"

    venv_dir = tmp_path / "clean_venv"
    venv.create(venv_dir, with_pip=False, system_site_packages=True)
    site_packages = next(venv_dir.glob("lib/python*/site-packages"))
    with zipfile.ZipFile(wheel_path) as zf:
        zf.extractall(site_packages)
    venv_python = venv_dir / "bin" / "python"

    probe = (
        "import asyncio, json, os, sys, tempfile\n"
        "from pathlib import Path\n"
        f"repo = Path({str(REPO_ROOT)!r}).resolve()\n"
        f"sp = Path({str(site_packages.resolve())!r}).resolve()\n"
        "sys.path = [str(sp)] + [p for p in sys.path if p not in ('', str(repo), str(repo / 'src'), str(sp))]\n"
        "import noesis\n"
        "assert Path(noesis.__file__).resolve().is_relative_to(sp), noesis.__file__\n"
        "assert not Path(noesis.__file__).resolve().is_relative_to(repo), noesis.__file__\n"
        "from noesis.mcp import server as mcp_server\n"
        "from noesis.service import Service\n"
        "from noesis.settings import Settings\n"
        "with tempfile.TemporaryDirectory() as td:\n"
        "    root = Path(td)\n"
        "    for sub in ('home', 'packs', 'metron', 'cold'):\n"
        "        (root / sub).mkdir(parents=True, exist_ok=True)\n"
        "    settings = Settings(root / 'home', root / 'packs', root / 'metron', root / 'cold', memory='512MB', threads=1, areas='all')\n"
        "    svc = Service(settings)\n"
        "    try:\n"
        "        srv = mcp_server.build(svc, background=False)\n"
        "        tools = sorted(t.name for t in asyncio.run(srv.list_tools()))\n"
        "    finally:\n"
        "        svc.close()\n"
        "kb_mods = [\n"
        "    n for n, m in sys.modules.items()\n"
        "    if n == 'kb' or n.startswith(('kb.', 'src.kb'))\n"
        "    or (getattr(m, '__file__', None) and (os.sep + 'src' + os.sep + 'kb' + os.sep) in str(m.__file__))\n"
        "]\n"
        "print(json.dumps({'noesis_file': noesis.__file__, 'tools': tools, 'kb_mods': kb_mods}))\n"
    )
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    run_res = subprocess.run(
        [str(venv_python), "-I", "-c", probe],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_res.returncode == 0, f"Clean-venv probe failed:\nSTDOUT: {run_res.stdout}\nSTDERR: {run_res.stderr}"
    payload = json.loads(run_res.stdout.strip().splitlines()[-1])
    assert payload["kb_mods"] == [], f"src/kb modules imported in clean venv: {payload['kb_mods']}"
    missing = sorted(set(ALLOWLIST_TOOLS_68) - set(payload["tools"]))
    assert missing == [], f"Clean-venv server missing allowlisted tools: {missing}"
    assert "distill_session_artifacts" in payload["tools"]
