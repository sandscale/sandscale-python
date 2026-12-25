# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Many sandboxes from one snapshot: sandboxes.create_many, sync and async."""

from __future__ import annotations

import asyncio
from typing import Iterator

import pytest

from sandscale import AsyncSandscale, ConflictError, RateLimitError, Sandscale, SandscaleError, SnapshotBatch

from .mock_server import MockServer, error_body

ANSWER = {
    "batch_id": "bt-1",
    "count": 3,
    "depth": 0,
    "snapshot_id": "snap-1",
    "started": 2,
    "failed": 1,
    "starts": [
        {"start_id": "q1", "id": "q1", "state": "started", "sandbox_id": "sb-1", "instance_id": "sb-1", "start": "warm"},
        {"start_id": "q2", "id": "q2", "state": "started", "sandbox_id": "sb-2", "instance_id": "sb-2", "start": "cold"},
        {"start_id": "q3", "id": "q3", "state": "failed", "error_code": "plan_limit", "error_message": "the plan's boxes are in use"},
    ],
}
SENT = {"count": 3, "snapshot_id": "snap-1", "name": "shard", "ttl_seconds": 600}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    return Sandscale(api_key="ssk_test", base_url=api.url)


def check(b: SnapshotBatch) -> None:
    assert (b.batch_id, b.count, b.depth, b.snapshot_id, b.started, b.failed) == ("bt-1", 3, 0, "snap-1", 2, 1)
    assert b.sandbox_ids == ["sb-1", "sb-2"]
    assert [s.start for s in b.starts] == ["warm", "cold", None]
    failed = b.starts[2]
    assert failed.start_id == "q3" and failed.state == "failed" and failed.error_code == "plan_limit" and failed.sandbox_id is None


def test_create_many_sends_the_snapshot_and_reads_every_box(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/batches", 202, ANSWER)
    check(client(api).sandboxes.create_many(snapshot_id="snap-1", count=3, name="shard", timeout_seconds=600))
    assert api.requests[0].json() == SENT


def test_async_create_many_is_the_sync_one_awaited(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/batches", 202, ANSWER)

    async def main() -> SnapshotBatch:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url) as sandscale:
            return await sandscale.sandboxes.create_many(snapshot_id="snap-1", count=3, name="shard", timeout_seconds=600)

    check(asyncio.run(main()))
    assert api.requests[0].json() == SENT


def test_create_many_needs_a_snapshot_and_sends_nothing_without_one(api: MockServer) -> None:
    with pytest.raises(SandscaleError):
        client(api).sandboxes.create_many(count=2)
    assert api.requests == []


def test_a_refused_batch_keeps_its_code_and_is_retried_only_with_its_own_key(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/batches", 429, error_body("snapshot_batches_busy", "try again in a minute", detail={"retry_after_seconds": 60}))
    c = client(api)
    c.transport.sleep = lambda _s: None
    with pytest.raises(RateLimitError) as busy:
        c.sandboxes.create_many(snapshot_id="snap-1", count=8)
    assert busy.value.code == "snapshot_batches_busy" and busy.value.retry_after == 60
    keys = {r.headers.get("idempotency-key") for r in api.requests}
    assert len(keys) == 1 and (next(iter(keys)) or "").startswith("batch-")
    api.json("POST", "/api/v1/sandbox/batches", 409, error_body("snapshot_not_ready", "the snapshot is not ready (creating)"))
    with pytest.raises(ConflictError) as not_ready:
        client(api).sandboxes.create_many(snapshot_id="snap-1", count=2)
    assert not_ready.value.code == "snapshot_not_ready"
