"""API and MCP in one process: reads while something writes, and no lock or mode conflict."""

import threading

import duckdb
import pytest

from src.database.shared_warehouse import share_warehouse, unshare_warehouse

SCOPES = "knowledge:source-identity:read,knowledge:source-identity:write,namespace:research:read,namespace:research:write,operator"


@pytest.fixture
def shared(tmp_path):
    path = str(tmp_path / "warehouse.duckdb")
    owner = share_warehouse(path)
    yield path, owner
    unshare_warehouse(owner)


def test_why_it_exists_duckdb_refuses_mixed_modes_in_one_process(tmp_path):
    path = str(tmp_path / "plain.duckdb")
    writer = duckdb.connect(path)
    with pytest.raises(duckdb.ConnectionException, match="different configuration"):
        duckdb.connect(path, read_only=True)
    writer.close()


def test_read_only_cursors_cannot_write_and_keep_their_snapshot(shared):
    path, owner = shared
    owner.execute("CREATE TABLE t(a INTEGER)")
    reader = duckdb.connect(path, read_only=True)
    assert reader.execute("SELECT count(*) FROM t").fetchone() == (0,)
    duckdb.connect(path).execute("INSERT INTO t VALUES (1)")
    assert reader.execute("SELECT count(*) FROM t").fetchone() == (0,)      # one consistent state
    with pytest.raises(duckdb.Error, match="read-only"):
        reader.execute("INSERT INTO t VALUES (2)")
    reader.close()
    assert duckdb.connect(path, read_only=True).execute("SELECT count(*) FROM t").fetchone() == (1,)


def test_other_databases_and_the_original_function_are_left_alone(tmp_path):
    before = duckdb.connect
    owner = share_warehouse(str(tmp_path / "one.duckdb"))
    try:
        with pytest.raises(RuntimeError):
            share_warehouse(str(tmp_path / "two.duckdb"))
        other = duckdb.connect(str(tmp_path / "other.duckdb"))
        other.execute("CREATE TABLE only_here(a INTEGER)")
        assert owner.execute("SELECT count(*) FROM duckdb_tables()").fetchone() == (0,)
        assert duckdb.connect().execute("SELECT 1").fetchone() == (1,)
        other.close()
    finally:
        unshare_warehouse(owner)
    assert duckdb.connect is before


def test_three_mcp_readers_during_api_and_mcp_writes(shared, monkeypatch):
    pytest.importorskip("fastmcp")
    from src.database.local_analytics_connector import close_shared_connection, locked_connection
    from tools.knowledge_engine_mcp import server

    path, _ = shared
    for name, value in {"NOESIS_DB_PATH": path, "NOESIS_MCP_SCOPES": SCOPES, "NOESIS_MCP_PRINCIPAL": "tester"}.items():
        monkeypatch.setenv(name, value)
    close_shared_connection()
    with locked_connection() as conn:
        conn.execute("CREATE TABLE api_writes(a INTEGER)")
    first = server.register_source_identity("research", "publication", "Paper 0", idempotency_key="0")
    assert first.get("ok") is not False, first
    source_id = first.get("source_id") or first["source"]["source_id"]

    done, problems, reads = threading.Event(), [], [0, 0, 0]

    def read(index):
        while not done.is_set():
            answer = server.lookup_source_identity("research", source_id)
            if answer.get("ok") is False:
                problems.append(answer)
                return
            reads[index] += 1

    readers = [threading.Thread(target=read, args=(i,)) for i in range(3)]
    for reader in readers:
        reader.start()
    try:
        for number in range(1, 40):
            with locked_connection() as conn:
                conn.execute("INSERT INTO api_writes SELECT range FROM range(1000)")
            answer = server.register_source_identity("research", "publication", f"Paper {number}", idempotency_key=str(number))
            assert answer.get("ok") is not False, answer
    finally:
        done.set()
        for reader in readers:
            reader.join(30)
        close_shared_connection()
    assert not problems and min(reads) > 0
