# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Issue links (Linear, Jira) against the mock API."""

from __future__ import annotations

import asyncio
from typing import Iterator

import pytest

from sandscale import AsyncSandscale, Sandscale

from .mock_server import MockServer

LINK = {"id": "l1", "provider": "linear", "connection_id": "ws1", "issue_key": "ENG-1", "issue_url": "https://linear.app/acme/issue/ENG-1",
        "target_kind": "run", "target_id": "r1", "via": "api", "comment_state": "posted", "created_at": "2026-12-21T00:00:00Z"}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def test_issue_links(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/issue-trackers", 200, {"connections": [{"provider": "linear", "connection_id": "ws1", "name": "Acme", "url": "https://linear.app/acme"}]})
    api.json("POST", "/api/v1/sandbox/issue-links", 201, LINK)
    api.json("GET", "/api/v1/sandbox/issue-links", 200, {"links": [LINK]})
    api.json("DELETE", "/api/v1/sandbox/issue-links/{}", 204)
    s = Sandscale(api_key="ssk_test", base_url=api.url, max_retries=0)
    assert s.sandboxes.issue_trackers()[0]["connection_id"] == "ws1"
    assert s.sandboxes.link_issue("ENG-1", "run", "r1")["comment_state"] == "posted"
    assert s.sandboxes.issue_links(target_kind="run", target_id="r1")[0]["issue_key"] == "ENG-1"
    s.sandboxes.unlink_issue("l1")

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as a:
            assert (await a.sandboxes.link_issue("ENG-1", "run", "r1", provider="linear"))["id"] == "l1"
            assert len(await a.sandboxes.issue_links()) == 1
            assert len(await a.sandboxes.issue_trackers()) == 1
            await a.sandboxes.unlink_issue("l1")

    asyncio.run(main())
    bodies = [r.json() for r in api.requests if r.method == "POST" and r.path == "/api/v1/sandbox/issue-links"]
    assert bodies == [{"issue": "ENG-1", "target_kind": "run", "target_id": "r1"},
                      {"issue": "ENG-1", "target_kind": "run", "target_id": "r1", "provider": "linear"}]
