"""What the matching of every area does the same way: offer a pair, list the area's pairs, and take a decision.

How candidates are found stays with each area; no two do it alike.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, ClassVar


class SharedMatches:
    """For an area that keeps its pairs in :class:`src.kb.ownership_identity.OwnershipIdentityService`."""

    PREFIX: ClassVar[str]  # of the area's record keys: "elections:"
    service: Any

    def view(self, candidate: Mapping[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def _offer(self, namespace, subject, right_key, right_entity, basis, evidence, principal_id, scopes):
        return self.service.offer(
            namespace,
            left_key=subject["record_key"],
            right_key=right_key,
            left_entity=subject["entity_id"],
            right_entity=right_entity,
            basis=basis,
            evidence=[evidence],
            principal_id=principal_id,
            scopes=scopes,
        )

    def candidates(
        self, namespace: str, *, scopes: Iterable[str], record_key: str | None = None
    ) -> list[dict[str, Any]]:
        return [
            self.view(one)
            for one in self.service.candidates(namespace, scopes=scopes, record_key=record_key)
            if one["left_key"].startswith(self.PREFIX) or one["right_key"].startswith(self.PREFIX)
        ]


def decided(error: type[Exception], decision: str, reason: str | None) -> tuple[str, str]:
    """The state that a decision leads to, and the reason. A decision without a reason is refused."""
    if decision not in {"accept", "reject"} or not str(reason or "").strip():
        raise error("invalid_decision", "accept or reject with a reason")
    return "accepted" if decision == "accept" else "rejected", str(reason).strip()


def reason_to_undo(error: type[Exception], reason: str | None) -> str:
    if not str(reason or "").strip():
        raise error("invalid_decision", "a revert needs a reason")
    return str(reason).strip()


def must_be_decided(error: type[Exception], state: str, what: str) -> None:
    if state not in {"accepted", "rejected"}:
        raise error("invalid_state", f"only an accepted or rejected {what} can be reverted")


__all__ = ["SharedMatches", "decided", "must_be_decided", "reason_to_undo"]
