"""The one exception that callers see: a stable code, and a sentence that says what to do."""

from __future__ import annotations


class NoesisError(RuntimeError):
    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}")
