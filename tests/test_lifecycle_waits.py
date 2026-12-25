# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A box restoring its /workspace from a snapshot (technical-issue #27) and the calls that answer
with an id while their work goes on (#28): create, snapshot and create_many wait on the id, sync
and async."""

from __future__ import annotations

import asyncio
from typing import Any, Iterator

import pytest

from sandscale import SANDBOX_RESTORING, AsyncSandscale, Sandscale, SandscaleError

from .mock_server import MockServer, error_body

RESTORING = {"id": "sb-1", "status": "restoring", "restore": {"snapshot_id": "snap-1", "started_at": "2026-12-23T10:17:00Z"}}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    c = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1")
    c.transport.sleep = lambda _s: None
    return c


def counter(answers: list[Any]) -> Any:
    n = {"i": 0}

    def handle(_r: Any, reply: Any) -> None:
        i = min(n["i"], len(answers) - 1)
        n["i"] += 1
        status, body = answers[i]
        reply.json(status, body)

    return handle


def test_create_from_a_snapshot_waits_until_restored(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 202, RESTORING)
    api.on("GET", "/api/v1/sandbox/instances/{}", counter([(200, RESTORING), (200, RESTORING), (200, {"id": "sb-1", "status": "running"})]))
    box = client(api).sandboxes.create(snapshot_id="snap-1")
    assert (box.id, box.status) == ("sb-1", "running")
    assert len([r for r in api.requests if r.method == "GET"]) == 3


def test_create_wait_false_returns_the_restoring_box(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 202, RESTORING)
    box = client(api).sandboxes.create(snapshot_id="snap-1", wait=False)
    assert box.status == "restoring" and box.restore is not None and box.restore.snapshot_id == "snap-1"


def test_a_failed_restore_raises_its_reason(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 202, RESTORING)
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1", "status": "terminated", "end_reason": "restore_failed"})
    with pytest.raises(SandscaleError) as e:
        client(api).sandboxes.create(snapshot_id="snap-1")
    assert e.value.code == "snapshot_restore_failed"


def test_run_asks_a_restoring_box_again(api: MockServer) -> None:
    busy = error_body(SANDBOX_RESTORING, "still restoring", detail={"retry_after_seconds": 5})
    api.on("POST", "/api/v1/sandbox/instances/{}/exec", counter([(409, busy), (409, busy), (200, {"exit_code": 0, "stdout": "ok", "stderr": ""})]))
    r = client(api).sandboxes.run("sb-1", ["true"])
    assert r.exit_code == 0 and len(api.requests) == 3


def test_snapshot_waits_on_the_id_with_a_key_of_its_own(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 202, {"id": "sn-1", "status": "creating"})
    api.on("GET", "/api/v1/sandbox/snapshots/{}", counter([(200, {"id": "sn-1", "status": "creating"}), (200, {"id": "sn-1", "status": "ready", "size_bytes": 9})]))
    snap = client(api).sandboxes.snapshot("sb-1")
    assert (snap.status, snap.size_bytes) == ("ready", 9)
    assert api.requests[0].headers.get("idempotency-key", "").startswith("snapshot-")


def test_a_failed_snapshot_raises_its_failure(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 202, {"id": "sn-1", "status": "creating"})
    api.json("GET", "/api/v1/sandbox/snapshots/{}", 200, {"id": "sn-1", "status": "failed", "failure": "too_large"})
    with pytest.raises(SandscaleError) as e:
        client(api).sandboxes.snapshot("sb-1")
    assert e.value.code == "snapshot_failed" and "too_large" in str(e.value)


BATCH = {"batch_id": "bt-1", "count": 2, "snapshot_id": "snap-1", "started": 0, "failed": 0, "starting": 2, "complete": False,
         "starts": [{"start_id": "q1", "state": "dispatching"}, {"start_id": "q2", "state": "dispatching"}]}
READS = [
    (200, {"batch_id": "bt-1", "count": 2, "starts": [{"id": "q1", "state": "started", "instance_id": "sb-1"}, {"id": "q2", "state": "dispatching"}]}),
    (200, {"batch_id": "bt-1", "count": 2, "starts": [{"id": "q1", "state": "started", "instance_id": "sb-1"}, {"id": "q2", "state": "started", "instance_id": "sb-2"}]}),
]


def test_create_many_reads_an_incomplete_batch_until_complete(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/batches", 202, BATCH)
    api.on("GET", "/api/v1/sandbox/batches/{}", counter(READS))
    b = client(api).sandboxes.create_many(snapshot_id="snap-1", count=2)
    assert b.complete and b.started == 2 and b.starting == 0 and b.snapshot_id == "snap-1" and b.sandbox_ids == ["sb-1", "sb-2"]
    assert api.requests[0].headers.get("idempotency-key", "").startswith("batch-")


def test_create_many_wait_false_returns_the_incomplete_batch(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/batches", 202, BATCH)
    b = client(api).sandboxes.create_many(snapshot_id="snap-1", count=2, wait=False)
    assert not b.complete and b.starting == 2


def test_async_waits_the_same(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 202, RESTORING)
    api.on("GET", "/api/v1/sandbox/instances/{}", counter([(200, RESTORING), (200, {"id": "sb-1", "status": "running"})]))
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 202, {"id": "sn-1", "status": "creating"})
    api.json("GET", "/api/v1/sandbox/snapshots/{}", 200, {"id": "sn-1", "status": "ready"})
    api.json("POST", "/api/v1/sandbox/batches", 202, BATCH)
    api.on("GET", "/api/v1/sandbox/batches/{}", counter(READS))

    async def no_sleep(_s: float) -> None:
        return None

    async def main() -> Any:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, org_id="org-1") as s:
            s.transport.asleep = no_sleep
            return (await s.sandboxes.create(snapshot_id="snap-1"), await s.sandboxes.snapshot("sb-1"),
                    await s.sandboxes.create_many(snapshot_id="snap-1", count=2))

    box, snap, batch = asyncio.run(main())
    assert box.status == "running" and snap.status == "ready" and batch.complete and batch.sandbox_ids == ["sb-1", "sb-2"]
