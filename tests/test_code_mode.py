# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The typed API client and code mode: execute, tasks, search and the ask-first policy."""

from __future__ import annotations

import json
from typing import Any, Iterator

import pytest

from sandscale import (
    ApiArgumentError,
    ConfigurationError,
    InvalidRequestError,
    NotFoundError,
    Sandscale,
    SandscaleError,
    TaskFailedError,
    TaskTimeoutError,
)
from sandscale._api import Api, build_request, snake_case
from sandscale._api_gen import OPERATIONS

from .mock_server import MockServer, Recorded, Reply, error_body

ORG = "org-1"

#: The code mode routes (docs/architecture/sandscale-code-mode-contract.md). Not in test_routes.py's
#: ROUTES until the server mounts them.
CODE_ROUTES = [
    "POST /api/v1/sandbox/code/tasks",
    "GET /api/v1/sandbox/code/tasks/{}",
    "POST /api/v1/sandbox/code/search",
    "GET /api/v1/sandbox/code/policy",
    "PUT /api/v1/sandbox/code/policy",
]


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def make(api: MockServer, **kw: Any) -> Sandscale:
    c = Sandscale(**{"api_key": "ssk_test", "base_url": api.url, "org_id": ORG, **kw})
    c.transport.sleep = lambda _s: None
    return c


def op(ns: str, fn: str) -> dict[str, Any]:
    return next(o for o in OPERATIONS if o["ns"] == ns and o["fn"] == fn)


# The typed API ---------------------------------------------------------------------------------


def test_every_operation_is_reachable_by_camel_and_snake_names() -> None:
    a = Api(Sandscale(api_key="k", base_url="http://127.0.0.1:1").transport)
    for o in OPERATIONS:
        camel = getattr(getattr(a, o["ns"]), o["fn"])
        snake = getattr(getattr(a, snake_case(o["ns"])), snake_case(o["fn"]))
        assert camel is snake and camel.operation is o
    assert a.auditLogs is a.audit_logs
    assert a.sandbox.snapshotCreate is a.sandbox.snapshot_create
    # No two functions of a namespace share a name, in either spelling, and no name hides a method.
    for ns in {o["ns"] for o in OPERATIONS}:
        fns = [o["fn"] for o in OPERATIONS if o["ns"] == ns]
        names = fns + [snake_case(f) for f in fns if snake_case(f) != f]
        assert len(names) == len(set(names)), ns
    assert not {snake_case(o["ns"]) for o in OPERATIONS} & {"call", "namespaces", "operations"}


def test_unknown_namespace_or_function_names_what_exists(api: MockServer) -> None:
    c = make(api)
    with pytest.raises(AttributeError, match="no namespace"):
        c.api.nope
    with pytest.raises(AttributeError, match="no function sandbox.nope"):
        c.api.sandbox.nope


def test_typed_call_maps_path_query_body_and_region(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 201, {"snapshot_id": "s1"})
    api.json("GET", "/api/v1/audit-logs", 200, {"events": []})
    api.json("GET", "/api/v1/orgs/{}/billing/usage", 200, {"usage": 1})
    c = make(api, region_urls={"eu": api.url})

    assert c.api.sandbox.snapshot_create(id="sb/1", label="before", region="eu") == {"snapshot_id": "s1"}
    rec = api.requests[-1]
    assert rec.path == "/api/v1/sandbox/instances/sb%2F1/snapshot"
    assert rec.json() == {"label": "before"}
    assert "idempotency-key" not in rec.headers

    c.api.auditLogs.auditEventsList(from_="2026-11-01", limit=5, include_read_only=True)
    rec = api.requests[-1]
    assert rec.query == {"from": "2026-11-01", "limit": "5", "include_read_only": "true"}
    assert rec.body == ""

    # The organization fills from the client; a given one wins.
    c.api.billing.usage_get(month="2026-11")
    assert api.requests[-1].path == f"/api/v1/orgs/{ORG}/billing/usage"
    assert api.requests[-1].query == {"month": "2026-11"}
    c.api.billing.usage_get({"orgID": "org-2"})
    assert api.requests[-1].path == "/api/v1/orgs/org-2/billing/usage"


def test_build_request_whole_body_fixed_query_and_many_segment_path() -> None:
    req = build_request(op("vault", "secretNamesList"), {"mount": "kv", "path": "team/a b"}, None)
    assert req["path"] == "/api/v1/vault/kv/metadata/team/a%20b"
    assert req["query"] == {"list": "true"}
    with pytest.raises(ApiArgumentError, match="segment"):
        build_request(op("vault", "secretNamesList"), {"mount": "kv", "path": "a/../b"}, None)
    with pytest.raises(ApiArgumentError):
        build_request(op("vault", "secretNamesList"), {"mount": "..", "path": "a"}, None)

    req = build_request(op("objects", "putBucketPolicy"), {"body": {"Name": "b", "Policy": "{}"}}, None)
    assert req["json_body"] == {"Name": "b", "Policy": "{}"} and req["method"] == "POST"
    # A write with no arguments still sends a JSON object.
    req = build_request(op("objects", "describeObjectsLimits"), {}, None)
    assert req["json_body"] == {}

    synthetic = {
        "ns": "x", "fn": "y", "op": "x_y", "method": "GET", "path": "/api/v1/x",
        "params": [{"name": "filter", "in": "query_all"}, {"name": "max", "in": "query", "wire": "limit"}],
    }
    req = build_request(synthetic, {"filter": {"a": "1", "b": False}, "max": 3}, None)
    assert req["query"] == {"a": "1", "b": "false", "limit": 3} and req["json_body"] is None


def test_unknown_or_missing_arguments_are_refused_before_any_request(api: MockServer) -> None:
    c = make(api)
    with pytest.raises(ApiArgumentError, match="takes no argument 'nope'"):
        c.api.sandbox.snapshot_create(id="x", nope=1)
    with pytest.raises(ApiArgumentError, match="needs argument 'id'"):
        c.api.sandbox.snapshot_create(label="x")
    with pytest.raises(TypeError):  # ApiArgumentError is a TypeError too
        c.api.sandbox.snapshot_create(id="x", nope=1)
    with pytest.raises(ApiArgumentError, match="writes only"):
        c.api.auditLogs.auditEventsList(idempotency_key="k")
    no_org = make(api, org_id=None)
    no_org.transport.org_id = None
    with pytest.raises(ConfigurationError, match="needs an organization"):
        no_org.api.billing.usageGet()
    assert api.requests == []


def test_confirm_is_required_and_never_sent(api: MockServer) -> None:
    api.json("DELETE", "/api/v1/sandbox/instances/{}/ports/{}", 204)
    c = make(api)
    assert op("sandbox", "instancesPortsDelete").get("confirm")
    with pytest.raises(SandscaleError) as e:
        c.api.sandbox.instances_ports_delete(id="sb", port=8080)
    assert e.value.code == "confirmation_required" and e.value.status == 0
    assert e.value.details["operation"] == "sandbox_instances_ports_delete"
    assert api.requests == []

    c.api.sandbox.instances_ports_delete(id="sb", port=8080, confirm=True)
    rec = api.requests[-1]
    assert rec.path == "/api/v1/sandbox/instances/sb/ports/8080"
    assert rec.query == {} and rec.body == ""

    # A confirm in the arguments mapping (the way a script passes it) is stripped too.
    api.json("POST", "/api/v1/svc/objects/DeleteBucket", 200, {})
    c.api.objects.storage_bucket_delete({"Name": "b", "confirm": True})
    assert api.requests[-1].json() == {"Name": "b"}


def test_idempotency_key_on_a_write_is_the_header_and_retries(api: MockServer) -> None:
    calls = {"n": 0}

    def flaky(_req: Recorded, reply: Reply) -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            reply.json(503, error_body("unavailable", "try again"))
        else:
            reply.json(201, {"id": "sb"})

    api.on("POST", "/api/v1/sandbox/instances/{}/snapshot", flaky)
    c = make(api)
    assert c.api.sandbox.snapshotCreate(id="sb", idempotency_key="job-42") == {"id": "sb"}
    assert [r.headers.get("idempotency-key") for r in api.requests] == ["job-42", "job-42"]


def test_typed_call_errors_are_the_sdk_errors(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 402, error_body("plan_limit", "upgrade", detail={"next": {"plan": "pro"}}))
    c = make(api)
    with pytest.raises(SandscaleError) as e:
        c.api.sandbox.snapshot_create(id="sb")
    assert e.value.status == 402 and e.value.code == "plan_limit"
    assert e.value.details == {"next": {"plan": "pro"}}


def test_call_by_operation_name(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/snapshot", 201, {"ok": True})
    c = make(api)
    assert c.api.call("sandbox_snapshot_create", {"id": "sb"}) == {"ok": True}
    with pytest.raises(ApiArgumentError):
        c.api.call("no_such_operation")


# Code mode -------------------------------------------------------------------------------------


def task(state: str, **extra: Any) -> dict[str, Any]:
    return {
        "task_id": "t-1", "state": state, "run_id": "r-1", "segments": 1, "script_sha256": "ab",
        "console": [], "truncated": False, "created_at": "2026-11-18T10:00:00Z", "updated_at": "2026-11-18T10:00:01Z",
        **extra,
    }


def test_execute_answered_at_once(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/code/tasks", 200, task(
        "succeeded", result={"n": 2}, console=[{"level": "log", "text": "hi"}], finished_at="2026-11-18T10:00:02Z"))
    c = make(api)
    t = c.execute("return 1 + 1")
    assert t.succeeded and t.result == {"n": 2} and t.console[0].text == "hi"
    assert t.finished_at is not None and t.finished_at.year == 2026
    assert [r.route for r in api.requests] == ["POST /api/v1/sandbox/code/tasks"]
    assert api.requests[0].json() == {"code": "return 1 + 1", "wait_seconds": 30}


def test_execute_202_then_polls_until_succeeded(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/code/tasks", 202, task("running"))
    states = iter([task("running"), task("succeeded", result=[1, 2])])
    api.on("GET", "/api/v1/sandbox/code/tasks/{}", lambda _r, reply: reply.json(200, next(states)))
    c = make(api)
    t = c.execute("return [1, 2]", wait_seconds=5, idempotency_key="run-1")
    assert t.state == "succeeded" and t.result == [1, 2]
    assert [r.route for r in api.requests] == [
        "POST /api/v1/sandbox/code/tasks", "GET /api/v1/sandbox/code/tasks/{}", "GET /api/v1/sandbox/code/tasks/{}",
    ]
    assert api.requests[0].headers["idempotency-key"] == "run-1"
    assert api.requests[0].json()["wait_seconds"] == 5
    assert api.requests[1].path == "/api/v1/sandbox/code/tasks/t-1"
    assert api.requests[1].query == {"wait_seconds": "5"}


def test_failed_task_raises_with_the_api_error(api: MockServer) -> None:
    err = {
        "code": "script_error", "message": "plan limit", "line": 3, "column": 7,
        "api_error": {"code": "plan_limit", "message": "upgrade", "status": 402, "next": {"plan": "pro"}, "retry_after_seconds": 0},
    }
    api.json("POST", "/api/v1/sandbox/code/tasks", 200, task("failed", error=err, console=[{"level": "error", "text": "x"}]))
    c = make(api)
    with pytest.raises(TaskFailedError) as e:
        c.execute("await sandscale.sandbox.create({})")
    assert e.value.code == "script_error" and e.value.details == err
    t = e.value.task
    assert t.error is not None and (t.error.line, t.error.column) == (3, 7)
    assert t.error.api_error is not None and t.error.api_error.status == 402 and t.error.api_error.next == {"plan": "pro"}
    assert t.console[0].level == "error"

    t = c.execute("x", raise_on_failure=False)
    assert t.state == "failed" and t.error is not None and t.error.code == "script_error"


def test_awaiting_approval_is_returned_unless_waited_for(api: MockServer) -> None:
    pending = task("awaiting_approval", pending_approval={"request_id": "ap-1", "operation": "sandbox_terminate", "seq": 4})
    api.json("POST", "/api/v1/sandbox/code/tasks", 202, pending)
    c = make(api)
    t = c.execute("await sandscale.sandbox.terminate({id: 'x'})")
    assert t.state == "awaiting_approval" and not t.done
    assert t.pending_approval is not None
    assert (t.pending_approval.request_id, t.pending_approval.operation, t.pending_approval.seq) == ("ap-1", "sandbox_terminate", 4)
    assert len(api.requests) == 1

    states = iter([pending, task("succeeded", result="done")])
    api.on("GET", "/api/v1/sandbox/code/tasks/{}", lambda _r, reply: reply.json(200, next(states)))
    t = c.execute("...", wait_for_approval=True)
    assert t.state == "succeeded" and t.result == "done"


def test_timeout_raises_with_the_running_task(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/code/tasks", 202, task("running"))
    api.json("GET", "/api/v1/sandbox/code/tasks/{}", 200, task("running"))
    c = make(api)
    with pytest.raises(TaskTimeoutError) as e:
        c.execute("while (true) {}", timeout=0)
    assert e.value.task.state == "running" and e.value.code == "task_timeout"


def test_tasks_get_wait_and_404(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/code/tasks/{}", 200, task("succeeded", result=1))
    c = make(api)
    t = c.tasks.get("t-1")
    assert t.task_id == "t-1" and t.result == 1 and api.requests[-1].query == {}
    c.tasks.get("t-1", wait_seconds=99)
    assert api.requests[-1].query == {"wait_seconds": "30"}
    assert c.tasks.wait("t-1").result == 1

    api.json("GET", "/api/v1/sandbox/code/tasks/{}", 404, error_body("not_found", "no such task"))
    with pytest.raises(NotFoundError) as e:
        c.tasks.get("someone-elses")
    assert e.value.code == "not_found"


def test_search(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/code/search", 200, {"result": [{"operation": "sandbox_create"}], "console": [], "truncated": False})
    c = make(api)
    r = c.search("return api.find('start a sandbox', 3)")
    assert r.result == [{"operation": "sandbox_create"}] and r.console == [] and not r.truncated
    assert api.requests[-1].json() == {"code": "return api.find('start a sandbox', 3)"}

    api.json("POST", "/api/v1/sandbox/code/search", 422, error_body("syntax_error", "unexpected token", detail={"line": 1, "column": 4}))
    with pytest.raises(InvalidRequestError) as e:
        c.search("return (")
    assert e.value.code == "syntax_error" and e.value.details == {"line": 1, "column": 4}


def test_code_policy(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/code/policy", 200, {"ask_first": ["destructive"]})
    api.on("PUT", "/api/v1/sandbox/code/policy", lambda req, reply: reply.json(200, json.loads(req.body)))
    c = make(api)
    assert c.code_policy.get().ask_first == ["destructive"]
    assert c.code_policy.set(["sandbox_terminate", "writes"]).ask_first == ["sandbox_terminate", "writes"]
    assert api.requests[-1].json() == {"ask_first": ["sandbox_terminate", "writes"]}
    with pytest.raises(TypeError):
        c.code_policy.set("writes")


def test_code_mode_calls_exactly_the_contract_routes(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/code/tasks", 202, task("running"))
    api.json("GET", "/api/v1/sandbox/code/tasks/{}", 200, task("succeeded"))
    api.json("POST", "/api/v1/sandbox/code/search", 200, {"result": None})
    api.json("GET", "/api/v1/sandbox/code/policy", 200, {"ask_first": []})
    api.json("PUT", "/api/v1/sandbox/code/policy", 200, {"ask_first": []})
    c = make(api)
    c.execute("1")
    c.tasks.get("t-1")
    c.search("1")
    c.code_policy.get()
    c.code_policy.set([])
    assert sorted({r.route for r in api.requests}) == sorted(CODE_ROUTES)
