# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Agent permission sets: agent requests, connections, and a call held for the person."""

from __future__ import annotations

from typing import Any, Iterator

import pytest

from sandscale import ApprovalPendingError, Sandscale

from .mock_server import MockServer

ORG = "org-1"

HELD = {
    "code": "approval_pending",
    "decided_by": "agent_permissions",
    "error": {
        "code": "approval_pending",
        "message": "Waiting for the person",
        "approval_id": "a-9",
        "console_url": "https://cloud.sandscale.dev/approvals/agents/a-9",
        "poll": "/api/v1/me/agent-approvals/a-9",
        "reason": "a delete waits for the person",
    },
}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


@pytest.fixture()
def c(api: MockServer) -> Iterator[Sandscale]:
    client = Sandscale(api_key="ssk_test", base_url=api.url, org_id=ORG, region="us", region_urls={"us": api.url})
    client.transport.sleep = lambda _s: None
    yield client
    client.close()


def test_routes(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/me/agent-approvals", 200, {"approvals": [{"id": "a-1", "state": "pending"}]})
    api.json("GET", "/api/v1/me/agent-approvals/{}", 200, {"id": "a-1", "state": "pending"})
    api.json("POST", "/api/v1/me/agent-approvals/{}/approve", 200, {"id": "a-1", "state": "approved"})
    api.json("POST", "/api/v1/me/agent-approvals/{}/deny", 200, {"id": "a-1", "state": "denied"})
    api.json("GET", "/api/v1/me/mcp-connectors", 200, {"connectors": [{"id": "c-1", "permission_set": "run_code"}]})
    api.json("PATCH", "/api/v1/me/mcp-connectors/{}", 200, {"id": "c-1", "permission_set": "read_only"})
    api.json("DELETE", "/api/v1/me/mcp-connectors/{}", 200, {"revoked": True, "sessions_ended": 2})
    ap = c.agent_permissions
    assert ap.approvals(pending=True)[0]["id"] == "a-1"
    assert ap.approval("a-1")["state"] == "pending"
    assert ap.approve("a-1")["state"] == "approved"
    assert ap.deny("a-1")["state"] == "denied"
    assert ap.connectors()[0]["permission_set"] == "run_code"
    ap.update_connector("c-1", permission_set="read_only", expiry="30d", max_vcpu=None)
    assert ap.revoke_connector("c-1") == 2
    got = [f"{r.method} {r.path}" for r in api.requests]
    assert got == [
        "GET /api/v1/me/agent-approvals",
        "GET /api/v1/me/agent-approvals/a-1",
        "POST /api/v1/me/agent-approvals/a-1/approve",
        "POST /api/v1/me/agent-approvals/a-1/deny",
        "GET /api/v1/me/mcp-connectors",
        "PATCH /api/v1/me/mcp-connectors/c-1",
        "DELETE /api/v1/me/mcp-connectors/c-1",
    ]
    assert api.requests[0].query.get("state") in ("pending", ["pending"])
    assert api.requests[5].json() == {"permission_set": "read_only", "expiry": "30d", "max_vcpu": None}


def test_held_call_and_repeat(api: MockServer, c: Sandscale) -> None:
    def answer(req: Any, reply: Any) -> None:
        if req.headers.get("x-keystone-approval") == "a-9":
            reply.json(200, {"revoked": True, "sessions_ended": 0})
        else:
            reply.json(202, HELD)

    api.on("DELETE", "/api/v1/me/mcp-connectors/{}", answer)
    with pytest.raises(ApprovalPendingError) as info:
        c.agent_permissions.revoke_connector("c-1")
    assert info.value.approval_id == "a-9" and info.value.status == 202 and (info.value.console_url or "").endswith("/a-9")
    assert c.transport.request("DELETE", "/api/v1/me/mcp-connectors/c-1", approval_id="a-9")["revoked"] is True
    assert "x-keystone-approval" not in api.requests[0].headers
    assert api.requests[1].headers["x-keystone-approval"] == "a-9"


def test_ordinary_202_is_a_success(api: MockServer, c: Sandscale) -> None:
    api.json("DELETE", "/api/v1/me/mcp-connectors/{}", 202, {"revoked": True, "sessions_ended": 1})
    assert c.agent_permissions.revoke_connector("c-1") == 1


def test_connector_spend_cap(api: MockServer, c: Sandscale) -> None:
    api.json(
        "GET",
        "/api/v1/me/mcp-connectors/{}/spend-cap",
        200,
        {"cap": {"id": "cap-1", "limit": 50, "owner_set": False}, "ceiling": 100, "ceiling_source": "org", "can_raise": False, "can_remove": False},
    )
    api.json("PUT", "/api/v1/me/mcp-connectors/{}/spend-cap", 200, {"id": "cap-1", "limit": 25, "owner_set": False})
    api.json("DELETE", "/api/v1/me/mcp-connectors/{}/spend-cap", 200, {})
    ap = c.agent_permissions
    view = ap.connector_spend_cap("c-1")
    assert view["cap"]["owner_set"] is False and view["ceiling"] == 100 and view["can_remove"] is False
    assert ap.set_connector_spend_cap("c-1", 25)["limit"] == 25
    ap.remove_connector_spend_cap("c-1")
    assert [f"{r.method} {r.path}" for r in api.requests] == [
        "GET /api/v1/me/mcp-connectors/c-1/spend-cap",
        "PUT /api/v1/me/mcp-connectors/c-1/spend-cap",
        "DELETE /api/v1/me/mcp-connectors/c-1/spend-cap",
    ]
    assert api.requests[1].json() == {"limit": 25}
