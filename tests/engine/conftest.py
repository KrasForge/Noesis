from __future__ import annotations

import pytest
from support import world


@pytest.fixture
def service(tmp_path):
    made = world(tmp_path)
    yield made
    made.close()
