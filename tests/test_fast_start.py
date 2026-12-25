# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Starting a sandbox from a repository, the warm or cold answer and the async git clone."""

from __future__ import annotations

import asyncio
from typing import Any, Iterator

import pytest

from sandscale import AsyncSandscale, NotFoundError, RepoCacheResult, Sandscale, SandscaleError

from .mock_server import MockServer, Recorded, Reply, error_body

ANSWER = {
    "id": "sb-1",
    "status": "running",
    "start": "warm",
    "repo": {
        "repository": "acme/app",
        "ref": "main",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "dir": "/workspace/app",
        "grant_id": "gr-1",
        "mode": "read",
        "clone_ms": 812,
        "caches": [
            {"ecosystem": "npm", "lockfile": "package-lock.json", "status": "restored", "saved_by": "usr-mate"},
            {"ecosystem": "pip", "lockfile": "requirements.txt", "status": "skipped", "reason": "no network"},
        ],
    },
}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    return Sandscale(api_key="ssk_test", base_url=api.url, max_retries=0)


def check(box: object) -> None:
    assert box.start == "warm"  # type: ignore[attr-defined]
    repo = box.repo  # type: ignore[attr-defined]
    assert repo.repository == "acme/app" and repo.ref == "main" and repo.dir == "/workspace/app"
    assert repo.commit == "0123456789abcdef0123456789abcdef01234567"
    assert repo.grant_id == "gr-1" and repo.mode == "read" and repo.clone_ms == 812
    assert repo.caches == [
        RepoCacheResult("npm", "package-lock.json", "restored", saved_by="usr-mate"),
        RepoCacheResult("pip", "requirements.txt", "skipped", "no network"),
    ]


def test_create_sends_repo_and_ref_and_reads_the_checkout(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, ANSWER)
    box = client(api).sandboxes.create(template="builtin:node", repo="acme/app", ref="main", caches=True)
    assert api.requests[0].json() == {"template_id": "builtin:node", "repo": "acme/app", "ref": "main", "caches": True}
    check(box)


def test_async_create_sends_repo_and_ref_and_reads_the_checkout(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, ANSWER)

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            check(await sandscale.sandboxes.create(template="builtin:node", repo="acme/app", ref="main", caches=True))

    asyncio.run(main())
    assert api.requests[0].json() == {"template_id": "builtin:node", "repo": "acme/app", "ref": "main", "caches": True}


def test_caches_is_sent_only_when_true(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb-4", "status": "running", "start": "cold"})
    client(api).sandboxes.create(repo="acme/app")
    assert api.requests[0].json() == {"repo": "acme/app"}


def test_a_start_without_a_repository_sends_neither_field(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb-2", "status": "running", "start": "cold"})
    box = client(api).sandboxes.create()
    assert api.requests[0].json() == {}
    assert box.start == "cold" and box.repo is None
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb-3", "status": "running", "start": "lukewarm"})
    assert client(api).sandboxes.create().start is None


def test_the_refusals_of_a_repository_keep_their_codes(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 404, error_body("repository_not_covered", "no source connection covers the repository"))
    with pytest.raises(NotFoundError) as not_covered:
        client(api).sandboxes.create(repo="other/secret")
    assert not_covered.value.code == "repository_not_covered"
    api.json("POST", "/api/v1/sandbox/instances", 501, error_body("source_git_region_unavailable", "not in this region"))
    with pytest.raises(SandscaleError) as region:
        client(api).sandboxes.create(repo="acme/app")
    assert region.value.code == "source_git_region_unavailable"


def test_async_git_clone_grants_configures_and_clones_like_the_sync_one(api: MockServer) -> None:
    grant = {
        "id": "gr-1",
        "clone_url": "http://127.0.0.1:4875/scm/git/gr-1/acme/app.git",
        "git_config": ["url.http://127.0.0.1:4875/scm/git/gr-1/.insteadOf=https://github.com/", "not a config line"],
    }
    api.json("POST", "/api/v1/sandbox/instances/{}/git/repositories", 201, grant)
    commands: list[list[str]] = []

    def exec_(req: Recorded, reply: Reply) -> None:
        commands.append(req.json()["command"])
        reply.json(200, {"run_id": "r", "exit_code": 0, "stdout": "", "stderr": "Cloning into 'app'..."})

    api.on("POST", "/api/v1/sandbox/instances/{}/exec", exec_)
    sync = client(api).sandboxes.git_clone("sb-1", "acme/app", connection_id="conn-1")
    want = [
        ["git", "config", "--global", "--add", "url.http://127.0.0.1:4875/scm/git/gr-1/.insteadOf", "https://github.com/"],
        ["git", "clone", grant["clone_url"], "app"],
    ]
    assert commands == want
    commands.clear()

    async def main() -> dict[str, Any]:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            return await sandscale.sandboxes.git_clone("sb-1", "acme/app", connection_id="conn-1")

    out = asyncio.run(main())
    assert commands == want
    assert out == sync and out["exit_code"] == 0 and out["id"] == "gr-1"
    grants = [r for r in api.requests if r.path.endswith("/git/repositories")]
    assert [g.json() for g in grants] == [{"repository": "acme/app", "connection_id": "conn-1"}] * 2


def test_lists_dependency_caches_and_volumes_from_the_keys_the_server_answers(api: MockServer) -> None:
    api.json("GET", "/api/v1/regions", 200, {"current": "us1", "regions": [{"id": "us1", "status": "live", "api_url": api.url}]})
    api.json("GET", "/api/v1/sandbox/caches", 200, {
        "caches": [{"id": "ca-1", "ecosystem": "npm", "key": "k1", "lockfile_name": "package-lock.json", "path": "/root/.npm",
                    "status": "ready", "size_bytes": 2048}],
        "usage": {},
    })
    api.json("GET", "/api/v1/sandbox/volumes", 200, {"volumes": [{"id": "vol-1", "name": "data", "status": "ready"}], "usage": {}})
    caches = client(api).caches.list(region="us1")
    assert [(c.id, c.ecosystem, c.size_bytes) for c in caches.data] == [("ca-1", "npm", 2048)]
    assert [v.id for v in client(api).volumes.list(region="us1").data] == ["vol-1"]
