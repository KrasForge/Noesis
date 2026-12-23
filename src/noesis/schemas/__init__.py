"""The JSON Schemas of what Noesis reads and writes. ``schemas/`` at the top of the repository is a link to here."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import Any

import jsonschema


@cache
def validator(name: str) -> jsonschema.Draft202012Validator:
    schema = json.loads((files(__package__) / f"{name}.json").read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema)


def problems(name: str, value: Any) -> list[str]:
    """What is wrong with ``value``, each with the place where it is wrong."""
    found = sorted(validator(name).iter_errors(value), key=lambda error: [str(part) for part in error.absolute_path])
    return [f"{'.'.join(map(str, error.absolute_path)) or 'the document'}: {error.message[:300]}" for error in found]
