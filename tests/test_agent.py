# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Agent experience: capabilities, idempotent create, text files and background processes."""

from __future__ import annotations

import base64
import json
import socket
import subprocess
import time
from typing import Any, Iterator

import pytest

from sandscale import Sandscale, ServerError

from .mock_server import MockServer, Reply, Recorded

ORG = "org-1"


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def make(api: MockServer, **kw: Any) -> Sandscale:
    c = Sandscale(**{"api_key": "ssk_test", "base_url": api.url, "org_id": ORG, **kw})
    c.transport.sleep = lambda _s: None
    return c


def test_capabilities_merge_the_server_answers_and_take_the_reset_from_the_server(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/launch-options", 200, {
        "can_start": True,
        "templates": [
            {"id": "builtin:base", "startable": True, "description": "Python 3, Node.js"},
            {"id": "builtin:python", "startable": False, "reason": "not available here"},
        ],
        "size": {"max_cpu": 4, "max_mem_mb": 8192, "default_cpu": 1, "default_mem_mb": 512},
        "ttl": {"default_seconds": 3600, "max_seconds": 86400},
        "network": {"options": [{"value": "none", "available": True}, {"value": "allowlist", "available": False, "reason": "turn on a preset first"}]},
        "features": {"snapshots": {"available": True}, "ssh": {"available": False}},
    })
    api.json("GET", "/api/v1/sandbox/quota", 200, {"active_instances": 1, "max_instances": 5, "plan": "pro", "plan_name": "Pro", "plan_upgradable": True})
    api.json("GET", "/api/v1/sandscale/usage", 200, {
        "limits": {"vcpu_seconds": 720000}, "vcpu_seconds_used": 36000, "vcpu_seconds_left": 684000, "month": "2026-11",
        "period": {"starts_at": "2026-11-07T00:00:00Z", "resets_at": "2026-12-07T00:00:00Z"},
    })
    api.json("GET", "/api/v1/regions", 200, {"regions": [{"id": "us1", "status": "live"}, {"id": "eu1", "status": "live"}]})
    api.json("GET", "/api/v1/workstations/launch-options", 200, {
        "can_create": True, "limits": {"max_workstations": 10, "used": 3, "max_vcpu": 16, "disk_gb": 50, "max_awake_hours": 24, "max_idle_minutes": 480},
    })
    c = make(api).capabilities()
    assert (c.plan.code, c.plan.name, c.plan.upgradable) == ("pro", "Pro", True)
    assert (c.limits.max_vcpu_per_box, c.limits.max_mem_mb, c.limits.max_concurrent_boxes, c.limits.running_boxes) == (4, 8192, 5, 1)
    assert c.limits.network == ["none"] and c.limits.network_unavailable == {"allowlist": "turn on a preset first"}
    assert [(t.id, t.startable) for t in c.templates] == [("builtin:base", True), ("builtin:python", False)]
    assert c.features == {"snapshots": True, "ssh": False}
    u = c.usage
    assert (u.available, u.vcpu_hours_used, u.vcpu_hours_included, u.vcpu_hours_remaining) == (True, 10, 200, 190)
    assert (u.resets_at, u.window_start) == ("2026-12-07T00:00:00Z", "2026-11-07T00:00:00Z")
    assert [r.id for r in c.regions] == ["us1", "eu1"]
    w = c.workstations
    assert w is not None and (w.available, w.used, w.max, w.max_vcpu, w.disk_gb, w.max_awake_hours, w.max_idle_minutes, w.can_create) == (
        True, 3, 10, 16, 50, 24, 480, True)


def test_capabilities_report_the_workstation_refusal(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/launch-options", 200, {"templates": []})
    api.json("GET", "/api/v1/sandbox/quota", 200, {"plan": "max"})
    api.json("GET", "/api/v1/sandscale/usage", 200, {})
    api.json("GET", "/api/v1/workstations/launch-options", 200, {
        "can_create": False, "refusal": {"code": "workstation_limit", "message": "The organization has 10 of 10 workstations."},
        "limits": {"max_workstations": -1, "used": 10, "max_vcpu": 16, "disk_gb": 50, "max_awake_hours": 24, "max_idle_minutes": 480},
    })
    w = make(api).capabilities().workstations
    assert w is not None and (w.max, w.can_create) == ("unlimited", False)
    assert w.cannot_create == {"code": "workstation_limit", "reason": "The organization has 10 of 10 workstations."}


def test_capabilities_report_usage_unavailable_without_billing_read(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/launch-options", 200, {"can_start": False, "refusal": {"code": "quota_exceeded", "message": "full"}, "templates": []})
    api.json("GET", "/api/v1/sandbox/quota", 200, {"plan": "free"})
    api.json("GET", "/api/v1/sandscale/usage", 403, {"error": {"code": "forbidden", "message": "billing:read is required"}})
    c = make(api).capabilities()
    assert (c.usage.available, c.usage.code, c.usage.reason) == (False, "forbidden", "billing:read is required")
    assert c.cannot_start == {"code": "quota_exceeded", "reason": "full"}
    assert c.regions == []
    assert c.workstations is not None and c.workstations.available is False


def test_create_with_a_key_sends_it_and_retries(api: MockServer) -> None:
    calls = {"n": 0}

    def handler(_req: Recorded, reply: Reply) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            reply.json(503, {"error": {"code": "service_unavailable", "message": "retry"}})
        else:
            reply.json(201, {"id": "sb-1", "status": "running", "created_at": "2026-11-19T00:00:00Z"})

    api.on("POST", "/api/v1/sandbox/instances", handler)
    box = make(api).sandboxes.create(idempotency_key="agent-retry-0001", network="none")
    assert box.id == "sb-1" and calls["n"] == 2
    assert [r.headers.get("idempotency-key") for r in api.requests] == ["agent-retry-0001", "agent-retry-0001"]
    assert api.requests[0].json() == {"network": "none"}


def test_create_without_a_key_gets_its_own_the_same_on_every_retry(api: MockServer) -> None:
    # sandscale/technical-issue #28: a retried start never starts a second box.
    api.json("POST", "/api/v1/sandbox/instances", 503, {"error": {"code": "service_unavailable", "message": "retry"}})
    c = make(api)
    with pytest.raises(ServerError):
        c.sandboxes.create()
    keys = [r.headers.get("idempotency-key") for r in api.requests]
    assert len(keys) > 1 and len(set(keys)) == 1 and (keys[0] or "").startswith("create-")
    with pytest.raises(ServerError):
        c.sandboxes.create()
    assert api.requests[len(keys)].headers.get("idempotency-key") != keys[0]


def test_refusal_detail_is_on_the_error(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 400, {"error": {"code": "template_unavailable", "message": "x", "detail": {"retryable": False, "available_templates": ["builtin:base"]}}})
    with pytest.raises(Exception) as e:
        make(api).sandboxes.create(template="builtin:python")
    assert e.value.code == "template_unavailable"  # type: ignore[attr-defined]
    assert e.value.details == {"retryable": False, "available_templates": ["builtin:base"]}  # type: ignore[attr-defined]


def test_read_text(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/instances/{}/files", 200, {"type": "file", "content": base64.b64encode("héllo\n".encode()).decode()})
    assert make(api).sandboxes.read_text("sb-1", "/workspace/a.txt") == "héllo\n"


def test_background_processes_run_the_scripts(api: MockServer) -> None:
    def exec_locally(req: Recorded, reply: Reply) -> None:
        argv = json.loads(req.body)["command"]
        r = subprocess.run(argv, capture_output=True, text=True)
        reply.json(200, {"run_id": "r", "exit_code": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "duration_ms": 1})

    api.on("POST", "/api/v1/sandbox/instances/{}/exec", exec_locally)
    box = make(api).sandboxes
    started = box.start_process("sb-1", "echo first; sleep 1; echo second; exit 3")
    pid = started.process_id
    logs = box.process_logs("sb-1", pid)
    for _ in range(50):
        if logs.state == "exited":
            break
        time.sleep(0.2)
        logs = box.process_logs("sb-1", pid)
    assert (logs.state, logs.exit_code, logs.text) == ("exited", 3, "first\nsecond\n")
    rest = box.process_logs("sb-1", pid, offset=6)
    assert (rest.text, rest.next_offset) == ("second\n", 13)
    mine = [p for p in box.list_processes("sb-1") if p.process_id == pid]
    assert len(mine) == 1 and (mine[0].state, mine[0].exit_code) == ("exited", 3)
    assert mine[0].last_line == "second" and mine[0].pid and mine[0].duration_seconds is not None

    sleeper = box.start_process("sb-1", "sleep 300").process_id
    assert box.process_logs("sb-1", sleeper).state == "running"
    assert box.kill_process("sb-1", sleeper) is True
    for _ in range(50):
        if box.process_logs("sb-1", sleeper).state == "exited":
            break
        time.sleep(0.1)
    assert box.process_logs("sb-1", sleeper).state == "exited"

    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        assert box.wait_for_port("sb-1", port, timeout=3) is True
    assert box.wait_for_port("sb-1", port, timeout=2) is False
