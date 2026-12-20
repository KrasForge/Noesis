"""Work staged in SQLite must leave DuckDB as the same statements would have."""

from __future__ import annotations

import duckdb
import pytest

from src.kb.staging import staged

DDL = """
CREATE TABLE IF NOT EXISTS things (space TEXT NOT NULL, id TEXT NOT NULL, n BIGINT, good BOOLEAN, note TEXT,
  PRIMARY KEY(space, id));
"""


@pytest.fixture
def conn():
    conn = duckdb.connect()
    conn.execute(DDL)
    conn.execute("INSERT INTO things VALUES ('a','1',1,true,'old'), ('b','1',7,false,NULL)")
    return conn


def rows(conn):
    return conn.execute("SELECT * FROM things ORDER BY space, id").fetchall()


def test_added_rows_arrive_with_their_types_and_known_rows_are_not_repeated(conn) -> None:
    with staged(conn, DDL, {"things": ("space=?", ["a"])}, index={"things": "space, n"}) as fast:
        assert fast.execute("SELECT count(*) FROM things").fetchone() == (1,)  # only the rows asked for
        for i in range(2500):
            fast.execute("INSERT OR IGNORE INTO things VALUES (?,?,?,?,?)", ["a", str(i), i, i % 2 == 0, None])
    found = rows(conn)
    assert len(found) == 2501
    assert found[1] == ("a", "1", 1, True, "old")
    assert found[0] == ("a", "0", 0, True, None)


def test_nothing_is_written_when_the_work_fails(conn) -> None:
    before = rows(conn)
    with pytest.raises(RuntimeError), staged(conn, DDL, {"things": None}) as fast:
        fast.execute("INSERT INTO things VALUES ('a','9',1,true,NULL)")
        raise RuntimeError
    assert rows(conn) == before


def test_a_conflict_with_rows_that_were_not_loaded_is_an_error_and_writes_nothing(conn) -> None:
    before = rows(conn)
    with pytest.raises(duckdb.ConstraintException), staged(conn, DDL, {"things": None}) as fast:
        fast.execute("INSERT INTO things VALUES ('c','1',1,true,NULL)")
        fast.execute("INSERT INTO things VALUES ('b','1',1,true,NULL)")
    assert rows(conn) == before


def test_changing_rows_is_refused(conn) -> None:
    with pytest.raises(ValueError, match="only be read and added to"), staged(conn, DDL, {"things": None}) as fast:
        fast.execute("UPDATE things SET n=2")
