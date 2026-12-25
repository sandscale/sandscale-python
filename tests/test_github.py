# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The GitHub integration: what a source connection reaches and publishing from a sandbox."""

from __future__ import annotations

import asyncio
from typing import Iterator

import pytest

from sandscale import AsyncSandscale, Sandbox, Sandscale

from .mock_server import MockServer

AVAILABLE = {"source_id": "s1", "truncated": False, "repositories": [{"repository": "acme/app", "private": True, "listed": True}]}
PUBLISHED = {"grant_id": "g1", "branch": "sandscale/fix-login", "commit": "0" * 40, "committed": True, "run_id": "r1",
             "pull_request": {"number": 7, "url": "https://github.com/acme/app/pull/7"}}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def test_github_integration(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/sources/{}/available-repositories", 200, AVAILABLE)
    api.json("POST", "/api/v1/sandbox/instances/{}/git/publish", 201, PUBLISHED)
    c = Sandscale(api_key="ssk_test", base_url=api.url, max_retries=0)
    assert c.sandboxes.source_available_repositories("s1")["repositories"][0]["listed"] is True
    box = c.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
    assert box.git.publish("fix-login", "Fix login", repository="acme/app")["pull_request"]["number"] == 7

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            assert (await sandscale.sandboxes.source_available_repositories("s1"))["source_id"] == "s1"
            abox = sandscale.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
            assert (await abox.git.publish("fix-login", "Fix login", grant_id="g1", base="main"))["branch"] == "sandscale/fix-login"

    asyncio.run(main())
    bodies = [r.json() for r in api.requests if r.path.endswith("/git/publish")]
    assert bodies == [{"branch": "fix-login", "title": "Fix login", "repository": "acme/app"},
                      {"branch": "fix-login", "title": "Fix login", "grant_id": "g1", "base": "main"}]
    assert [r.path for r in api.requests if r.path.endswith("/git/publish")][0] == "/api/v1/sandbox/instances/sb-1/git/publish"
