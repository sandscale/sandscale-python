# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Parallel work against a mock server: queued creates, batches, fan out, waits and test shards.
A box or run of someone else is that row's refusal."""

from __future__ import annotations

from typing import Any, Iterator

import pytest

from sandscale import Sandscale

from .mock_server import MockServer, error_body


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


@pytest.fixture()
def c(api: MockServer) -> Iterator[Sandscale]:
    client = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1", region="us", region_urls={"us": api.url})
    client.transport.sleep = lambda _s: None
    yield client
    client.close()


def fan_routes(api: MockServer, execs: list[str]) -> None:
    """Exec without waiting, run reads and output: box "theirs" answers like another person's box
    and run r-theirs like a run the caller may not read."""

    def exec_(req: Any, reply: Any) -> None:
        box = req.path.split("/")[5]
        if box == "theirs":
            reply.json(404, error_body("sandbox_not_found", "sandbox instance not found"))
            return
        body = req.json()
        assert body["wait"] is False
        execs.append(f"{box}:{body['command'][-1]}")
        reply.json(200, {"run_id": f"r-{box}"})

    def run(req: Any, reply: Any) -> None:
        rid = req.path.split("/")[5]
        if rid == "r-theirs":
            reply.json(404, error_body("not_found", "run not found"))
            return
        if rid == "r-slow":
            reply.json(200, {"id": rid, "instance_id": "slow", "status": "running"})
            return
        reply.json(200, {"id": rid, "instance_id": rid[2:], "finished_at": "2026-12-20T10:00:00Z"})

    def output(req: Any, reply: Any) -> None:
        rid = req.path.split("/")[5]
        reply.json(200, {"status": "completed", "exit_code": 1 if rid == "r-b" else 0, "stdout": f"out {rid}"})

    api.on("POST", "/api/v1/sandbox/instances/{}/exec", exec_)
    api.on("GET", "/api/v1/sandbox/runs/{}", run)
    api.on("GET", "/api/v1/sandbox/runs/{}/output", output)


def test_create_queues_when_asked(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 202, {"queued": {"id": "q1", "state": "queued", "wait_reason": "plan_limit", "position": 0}, "depth": 1})
    api.json("GET", "/api/v1/sandbox/queue/q1", 200, {"id": "q1", "state": "started", "instance_id": "sb9"})
    box = c.sandboxes.create(template="builtin:go", queue=True, priority=5)
    assert box.status == "queued" and box.id == "" and box.raw["queued"]["id"] == "q1"
    assert api.requests[0].json() == {"template_id": "builtin:go", "queue": True, "priority": 5}
    q = c.parallel.queued_start("q1")
    assert q.ended and q.sandbox_id == "sb9"


def test_create_many_waits_for_the_batch(api: MockServer, c: Sandscale) -> None:
    reads = []
    api.json("POST", "/api/v1/sandbox/batches", 202, {"batch_id": "b1", "count": 2, "starts": [{"id": "s1", "state": "queued"}, {"id": "s2", "state": "queued"}]})

    def batch(_req: Any, reply: Any) -> None:
        reads.append(1)
        second = {"id": "s2", "state": "queued", "wait_reason": "plan_limit", "position": 0} if len(reads) == 1 else {"id": "s2", "state": "started", "instance_id": "sb2"}
        reply.json(200, {"starts": [{"id": "s1", "state": "started", "instance_id": "sb1"}, second]})

    api.on("GET", "/api/v1/sandbox/batches/b1", batch)
    res = c.parallel.create_many(2, template_id="builtin:go", queue=True, wait_seconds=10)
    assert res.batch_id == "b1" and not res.waiting and res.sandbox_ids == ["sb1", "sb2"] and res.states == {"started": 2}
    assert api.requests[0].json() == {"template_id": "builtin:go", "count": 2}
    with pytest.raises(Exception) as e:
        c.parallel.create_many(0)
    assert getattr(e.value, "code", "") == "invalid_arguments"


def test_fan_out_refuses_another_callers_box_in_its_row(api: MockServer, c: Sandscale) -> None:
    execs: list[str] = []
    fan_routes(api, execs)
    res = c.parallel.fan_out_command(["a", "b", "theirs"], "make test", wait_seconds=5)
    assert execs == ["a:make test", "b:make test"]
    assert (res.passed, res.failed, res.refused, res.running) == (1, 1, 1, [])
    theirs = res.runs[2]
    assert theirs.status == "refused" and theirs.run_id is None and theirs.error is not None and theirs.error.code == "sandbox_not_found"
    assert res.runs[0].stdout == "out r-a"


def test_wait_runs_any_never_reads_a_run_of_someone_else(api: MockServer, c: Sandscale) -> None:
    fan_routes(api, [])
    res = c.parallel.wait_runs(["r-slow", "r-a", "r-theirs"], any=True, wait_seconds=5)
    assert res.running == ["r-slow"]
    assert res.runs[2].status == "unreadable" and res.runs[2].stdout is None
    assert res.runs[1].sandbox_id == "a" and res.runs[1].exit_code == 0
    assert not any(r.path == "/api/v1/sandbox/runs/r-theirs/output" for r in api.requests)


def test_shard_tests_forks_splits_and_stops_only_the_forks(api: MockServer, c: Sandscale) -> None:
    execs: list[str] = []
    fan_routes(api, execs)
    stopped: list[str] = []
    api.json("POST", "/api/v1/sandbox/instances/parent/fork", 200, {"id": "f1", "parent_id": "parent", "children": [{"id": "c1", "status": "running"}, {"id": "c2", "status": "running"}]})

    def stop(req: Any, reply: Any) -> None:
        stopped.append(req.path.split("/")[5])
        reply.json(204)

    api.on("DELETE", "/api/v1/sandbox/instances/{}", stop)
    api.json("GET", "/api/v1/sandbox/runs/{}/test-results", 200, {"format": "go_test_json", "total": 1, "passed": 1, "failed": 0, "failures": []})
    res = c.parallel.shard_tests("parent", shards=3, tests=["./c", "./a", "./b", "./d"], command="go test -json {tests} # {shard}", wait_seconds=5)
    assert res.passed and res.shards[0].tests == ["./a", "./d"]
    assert "parent:go test -json './a' './d' # 0" in execs
    assert sorted(stopped) == ["c1", "c2"]


def test_shard_tests_fall_back_to_separate_boxes(api: MockServer, c: Sandscale) -> None:
    """When the box's host has no room for forks, the shards run on separate boxes started from a
    snapshot of it, with its size and network; the snapshot is deleted and the boxes stopped
    (sandscale/technical-issue #26)."""
    execs: list[str] = []
    fan_routes(api, execs)
    stopped: list[str] = []
    batches: list[Any] = []
    deleted: list[str] = []
    api.json("POST", "/api/v1/sandbox/instances/parent/fork", 503,
             {"error": {"code": "provisioner_unavailable", "message": "the sandbox's host has no room for a child of its size", "detail": {"fork": {"fit_now": 0}}}})
    api.json("POST", "/api/v1/sandbox/instances/parent/snapshot", 200, {"id": "snap1", "status": "ready"})
    api.json("GET", "/api/v1/sandbox/instances/parent", 200, {"id": "parent", "status": "running", "cpu_count": 2, "mem_mb": 2048, "network": "allowlist"})

    def batch(req: Any, reply: Any) -> None:
        batches.append(req.json())
        reply.json(202, {"batch_id": "b1", "starts": [{"id": "e1", "state": "started", "instance_id": "c1"}, {"id": "e2", "state": "started", "instance_id": "c2"}]})

    def delete_snapshot(req: Any, reply: Any) -> None:
        deleted.append(req.path.split("/")[5])
        reply.json(204)

    def stop(req: Any, reply: Any) -> None:
        stopped.append(req.path.split("/")[5])
        reply.json(204)

    api.on("POST", "/api/v1/sandbox/batches", batch)
    api.on("DELETE", "/api/v1/sandbox/snapshots/{}", delete_snapshot)
    api.on("DELETE", "/api/v1/sandbox/instances/{}", stop)
    api.json("GET", "/api/v1/sandbox/runs/{}/test-results", 200, {"format": "go_test_json", "total": 1, "passed": 1, "failed": 0, "failures": []})
    res = c.parallel.shard_tests("parent", shards=3, tests=["./c", "./a", "./b", "./d"], command="go test -json {tests} # {shard}", wait_seconds=5)
    assert res.passed and res.fork_id == ""
    assert batches == [{"snapshot_id": "snap1", "count": 2, "cpu_count": 2, "mem_mb": 2048, "network": "allowlist"}]
    assert deleted == ["snap1"]
    assert sorted(stopped) == ["c1", "c2"]


def test_notify_after_seconds_is_sent(api: MockServer, c: Sandscale) -> None:
    """notify_after_seconds reaches the exec route as notify_after_sec (0 included); left out,
    nothing is sent and the server's default applies."""
    bodies: list[Any] = []

    def exec_(req: Any, reply: Any) -> None:
        bodies.append(req.json())
        reply.json(200, {"run_id": "r1", "exit_code": 0, "stdout": "", "stderr": ""})

    api.on("POST", "/api/v1/sandbox/instances/{}/exec", exec_)
    c.sandboxes.run("a", "make", notify_after_seconds=0)
    c.sandboxes.run("a", "make")
    c.parallel.fan_out([("a", "make")], notify_after_seconds=300)
    assert bodies[0]["notify_after_sec"] == 0
    assert "notify_after_sec" not in bodies[1]
    assert bodies[2]["notify_after_sec"] == 300
