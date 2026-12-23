from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "engine"))


@pytest.fixture
def service(tmp_path):
    from support import world

    made = world(tmp_path)
    yield made
    made.close()
