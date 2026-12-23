"""32 readers, a writer, review decisions and frozen tables at the same time (NOESIS-202).

Five seconds in the ordinary run; ``NOESIS_LOAD_SECONDS=60`` is the acceptance run of the specification.
"""

from __future__ import annotations

import os
import threading
import time

from support import CLAIM, article, two_reports

SECONDS = float(os.environ.get("NOESIS_LOAD_SECONDS", "5"))


def test_nobody_waits_for_a_lock(service):
    two_reports(service)
    service.run_entity_match("demo")
    errors: list[str] = []
    done = {"reads": 0, "writes": 0, "decisions": 0, "tables": 0}
    slowest = dict.fromkeys(done, 0.0)
    guard, end = threading.Lock(), time.monotonic() + SECONDS

    def loop(what, work):
        number = 0
        while time.monotonic() < end:
            number += 1
            start = time.monotonic()
            try:
                work(number)
            except Exception as error:  # noqa: BLE001 - counted, and shown at the end
                errors.append(f"{what}: {error!r}")
                return
            with guard:
                done[what] += 1
                slowest[what] = max(slowest[what], time.monotonic() - start)

    def read(number):
        if number % 4:
            assert service.search_evidence("Acme pumps contract", limit=5)["hits"]
        else:
            assert service.verify_claim(CLAIM)["verdict"] == "SUPPORTED"

    def write(number):
        service.warehouse.ingest(article(100 + number, f"Report {number}. The pump number {number} was sold to customer {number * 7}. " * 5))

    def decide(number):
        service.control.propose("entity_match", "demo", {f"pair{number}": (0.7, {"n": number})})
        item = service.list_review_queue(limit=1)["items"]
        if item:
            service.resolve_review_item(item[0]["id"], "accepted" if number % 2 else "rejected")

    def table(_):
        assert service.query_area_tables("fisheries", "vessels")["total"] == 7

    threads = [threading.Thread(target=loop, args=("reads", read)) for _ in range(32)]
    threads += [threading.Thread(target=loop, args=job) for job in (("writes", write), ("decisions", decide), ("tables", table))]
    for one in threads:
        one.start()
    for one in threads:
        one.join()
    print(f"\n{SECONDS:g} s: {done}, slowest in seconds: { {k: round(v, 2) for k, v in slowest.items()} }")
    assert not errors, errors[:5]
    assert all(done.values())
    assert max(slowest.values()) < 15, "somebody is never served"  # the whole run of 60 seconds, with an unfair semaphore
    assert service.warehouse.counts()["publications"] == done["writes"] + 2
