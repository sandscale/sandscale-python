# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Sandscale.call: any operation by its catalogue name, from the generated operation table."""

from __future__ import annotations

from typing import Any, Iterator

import pytest

import sandscale
from sandscale import Sandscale, SandscaleError

from .mock_server import MockServer


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def make(api: MockServer, **kw: Any) -> Sandscale:
    return Sandscale(**{"api_key": "ssk_test", "base_url": api.url, "org_id": "org-1", **kw})


def test_operations_are_the_sandscale_scope() -> None:
    ops = {o["name"]: o for o in sandscale.operations()}
    assert "sandbox_create" in ops and "workspace_create" in ops and "models_catalog_get" not in ops
    assert ops["sandbox_terminate"]["confirm"] is True


def test_builds_path_query_body_and_organization(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb-1"})
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1"})
    api.json("GET", "/api/v1/sandbox/instances", 200, {"data": []})
    api.json("GET", "/api/v1/orgs/{}/workspaces/{}", 200, {"id": "ws-1"})
    c = make(api)
    assert c.call("sandbox_create", {"template_id": "builtin:base", "ttl_seconds": 600}, idempotency_key="ax-call-0001") == {"id": "sb-1"}
    assert api.requests[0].json() == {"template_id": "builtin:base", "ttl_seconds": 600}
    assert api.requests[0].headers["idempotency-key"] == "ax-call-0001"
    c.call("sandbox_get", {"id": "a/b c"})
    assert api.requests[1].path == "/api/v1/sandbox/instances/a%2Fb%20c"
    c.call("sandbox_list", {"status": "running", "limit": 5})
    assert api.requests[2].query == {"status": "running", "limit": "5"}
    c.call("workspace_get", {"wsID": "ws-1"})
    assert api.requests[3].path == "/api/v1/orgs/org-1/workspaces/ws-1"


def test_refuses_unknown_before_any_request(api: MockServer) -> None:
    c = make(api)
    for op, args, code in [("models_catalog_get", {}, "unknown_operation"), ("sandbox_get", {"id": "x", "nope": 1}, "invalid_arguments"),
                           ("sandbox_get", {}, "invalid_arguments")]:
        with pytest.raises(SandscaleError) as e:
            c.call(op, args)
        assert e.value.code == code
    assert api.requests == []


def test_server_refusal_is_carried(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 402, {"error": {"code": "vcpu_per_box_limit", "message": "too big", "detail": {"plan_limit": {"upgrade_to": "pro"}}}})
    with pytest.raises(SandscaleError) as e:
        make(api).call("sandbox_create", {"cpu_count": 99})
    assert e.value.code == "vcpu_per_box_limit" and e.value.details == {"plan_limit": {"upgrade_to": "pro"}}
