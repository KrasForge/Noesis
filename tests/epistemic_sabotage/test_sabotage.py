"""Attempts to get an answer that the evidence does not carry. Each one has to be refused (NOESIS-204 to 206)."""

from __future__ import annotations


import pytest

from noesis.errors import NoesisError


def refused(code, call, *args, **more):
    with pytest.raises(NoesisError) as error:
        call(*args, **more)
    assert error.value.code == code, error.value


def test_a_changed_table_is_refused(service, tmp_path):
    file = next((tmp_path / "metron" / "survey").rglob("data.parquet"))
    data = bytearray(file.read_bytes())
    data[len(data) // 2] ^= 1
    file.write_bytes(data)
    refused("table_digest_mismatch", service.query_area_tables, "demo", "survey")
