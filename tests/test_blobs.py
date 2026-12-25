# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Downloads, event streams and uploads of bytes (sandscale._blobs) against a mock of the routes."""

from __future__ import annotations

from typing import Any, Iterator

import pytest

from sandscale import PermissionDeniedError, Sandscale
from sandscale._blobs import parse_events

from .mock_server import MockServer, Recorded, Reply, error_body

ORG = "org-1"


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def make(api: MockServer) -> Sandscale:
    return Sandscale(api_key="ssk_test", base_url=api.url, org_id=ORG)


DATA = bytes([0, 1, 2, 250, 255])


def test_downloads(api: MockServer) -> None:
    for pattern in (
        "/api/v1/audit-logs/cold-segments/{}/bundle",
        "/api/v1/audit-logs/exports/{}/download",
        "/api/v1/orgs/{}/templates/{}/versions/{}/archive",
        "/api/v1/support/cases/{}/attachments/{}",
    ):
        api.on("GET", pattern, lambda req, reply: reply.raw(200, DATA))
    c = make(api)
    assert c.blobs.audit_segment_bundle(7) == DATA
    assert c.blobs.audit_export_download("exp_1") == DATA
    assert c.blobs.template_version_archive("t1", "v1") == DATA
    assert c.blobs.support_attachment("c1", "a1") == DATA
    assert [r.path for r in api.requests] == [
        "/api/v1/audit-logs/cold-segments/7/bundle",
        "/api/v1/audit-logs/exports/exp_1/download",
        "/api/v1/orgs/org-1/templates/t1/versions/v1/archive",
        "/api/v1/support/cases/c1/attachments/a1",
    ]
    assert api.requests[0].headers["authorization"] == "Bearer ssk_test"


def test_invoice_is_a_link_or_the_pdf(api: MockServer) -> None:
    api.json("GET", "/api/v1/orgs/{}/billing/invoices/{}/download", 200, {"url": "https://invoice.example/i.pdf"})
    got = make(api).blobs.invoice_download("in_1")
    assert got.url == "https://invoice.example/i.pdf" and got.content is None
    assert api.requests[0].path == "/api/v1/orgs/org-1/billing/invoices/in_1/download"
    api.on("GET", "/api/v1/orgs/{}/billing/invoices/{}/download", lambda req, reply: reply.raw(200, b"%PDF-1.7 x"))
    pdf = make(api).blobs.invoice_download("in_2")
    assert pdf.content == b"%PDF-1.7 x" and pdf.url is None


def test_a_refusal_is_raised(api: MockServer) -> None:
    api.json("GET", "/api/v1/audit-logs/exports/{}/download", 403, error_body("permission_denied", "audit:read is required"))
    with pytest.raises(PermissionDeniedError):
        make(api).blobs.audit_export_download("exp_1")


def test_streams(api: MockServer) -> None:
    api.on("GET", "/api/v1/sandbox/instances/{}/logs", lambda req, reply: reply.sse([("chunk", {"data": "hi"}), ("done", {"exit_code": 0})]))
    api.on("GET", "/api/v1/audit-logs/stream", lambda req, reply: reply.sse([("entry", {"action": "sandbox.create"})]))
    api.on("GET", "/api/v1/orgs/{}/workspaces/{}/agent/logs/stream", lambda req, reply: reply.sse([("line", "agent up")]))
    api.on("GET", "/api/v1/orgs/{}/workspaces/{}/builds/{}/logs/stream", lambda req, reply: reply.sse([("end", {"state": "succeeded"})]))
    c = make(api)
    events = list(c.blobs.sandbox_logs("sbx_1", "run-1", from_chunk=3))
    assert [(e.event, e.data) for e in events] == [("chunk", {"data": "hi"}), ("done", {"exit_code": 0})]
    assert api.requests[0].query == {"run_id": "run-1", "from_chunk": "3"}
    assert len(list(c.blobs.audit_stream(action_prefix="sandbox.", actor_type="agent"))) == 1
    assert api.requests[1].query == {"action_prefix": "sandbox.", "actor_type": "agent"}
    assert list(c.blobs.workspace_agent_logs("ws1"))[0].data == "agent up"
    assert list(c.blobs.workspace_build_logs("ws1", "b1"))[0].data == {"state": "succeeded"}
    assert api.requests[2].path == "/api/v1/orgs/org-1/workspaces/ws1/agent/logs/stream"
    assert api.requests[3].path == "/api/v1/orgs/org-1/workspaces/ws1/builds/b1/logs/stream"


def test_parse_events_joins_data_lines_and_skips_comments() -> None:
    lines = [": keepalive", "event: a", "data: one", "data: two", "id: 9", "", "data: {\"n\": 1}", "", "data: tail"]
    got = list(parse_events(lines))
    assert [(e.event, e.data, e.id) for e in got] == [("a", "one\ntwo", "9"), ("message", {"n": 1}, "9"), ("message", "tail", "9")]


def test_uploads_send_the_bytes(api: MockServer) -> None:
    seen: list[Recorded] = []

    def answer(status: int, body: Any) -> Any:
        def handler(req: Recorded, reply: Reply) -> None:
            seen.append(req)
            reply.json(status, body)

        return handler

    api.on("POST", "/api/v1/orgs/{}/build/leases/{}/artifacts", answer(201, {"id": "art_1"}))
    api.on("PUT", "/api/v1/orgs/{}/build/leases/{}/caches/{}/entries", answer(200, {"stored": True}))
    api.on("PUT", "/api/v1/orgs/{}/build/leases/{}/runs/{}/log", answer(200, {"stored": True}))
    api.on("POST", "/api/v1/orgs/{}/templates/{}/versions", answer(201, {"version_id": "v2"}))
    c = make(api)
    assert c.blobs.store_artifact("l1", b"abc", name="app.bin", run_id="r1") == {"id": "art_1"}
    assert seen[0].path == "/api/v1/orgs/org-1/build/leases/l1/artifacts"
    assert seen[0].query == {"name": "app.bin", "run_id": "r1"} and seen[0].body == "abc"
    assert seen[0].headers["content-type"] == "application/octet-stream"
    c.blobs.store_cache_entry("l1", "npm", "key1", b"z")
    assert seen[1].path == "/api/v1/orgs/org-1/build/leases/l1/caches/npm/entries" and seen[1].query == {"key": "key1"}
    c.blobs.store_run_log("l1", "r1", "log text\n")
    assert seen[2].body == "log text\n" and seen[2].headers["content-type"].startswith("text/plain")
    assert c.blobs.import_template_version("t1", b"PK") == {"version_id": "v2"}
    assert seen[3].headers["content-type"] == "application/zip"
