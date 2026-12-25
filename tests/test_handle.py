# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The sandbox handle, the file operations and the async client, against the mock API."""

from __future__ import annotations

import asyncio
import gzip
import io
import tarfile
from datetime import datetime, timezone
from typing import Iterator

import pytest

from sandscale import AsyncSandscale, LimitExceededError, Sandbox, Sandscale, SandscaleError, WriteEntry
from sandscale._ops import tar_gz

from .mock_server import MockServer, Recorded, Reply, error_body

BOX = {"id": "sb-1", "status": "running"}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    return Sandscale(api_key="ssk_test", base_url=api.url, max_retries=0)


def test_writes_many_files_as_one_gzip_tar(api: MockServer) -> None:
    seen: list[Recorded] = []

    def project(req: Recorded, reply: Reply) -> None:
        seen.append(req)
        reply.json(200, {"files": 2, "bytes": 6})

    api.on("POST", "/api/v1/sandbox/instances/{}/project", project)
    box = client(api).sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
    out = box.files.write_files([WriteEntry("/workspace/a/b.txt", "abc", mode="0755"), ("c.bin", b"\x01\x02\x03")])
    assert out == {"files": 2, "bytes": 6}
    assert seen[0].query["dir"] == "/workspace"
    archive = gzip.decompress(seen[0].body.encode("latin-1"))
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        names = {m.name: m for m in tar.getmembers()}
        assert set(names) == {"a/b.txt", "c.bin"}
        assert names["a/b.txt"].mode == 0o755
        assert tar.extractfile("c.bin").read() == b"\x01\x02\x03"  # type: ignore[union-attr]
    with pytest.raises(SandscaleError):
        tar_gz([WriteEntry("/etc/passwd", "x")], "/workspace")
    with pytest.raises(SandscaleError):
        tar_gz([WriteEntry("a/../b", "x")], "/workspace")


def test_streams_a_download_and_answers_idempotently(api: MockServer) -> None:
    api.on("GET", "/api/v1/sandbox/instances/{}/files", lambda req, reply: reply.raw(200, b"streamed " * 1000))
    api.json("DELETE", "/api/v1/sandbox/runs/{}", 409, error_body("already_finished", "run has already completed"))
    api.json("GET", "/api/v1/sandbox/instances/{}/files/stat", 404, error_body("file_not_found", "nothing is at /x"))
    api.json("DELETE", "/api/v1/sandbox/instances/{}/files", 200, {"path": "/x", "removed": False})
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1", "status": "terminated"})
    api.json("POST", "/api/v1/sandbox/instances/{}/timeout", 422, error_body("timeout_exceeds_limit", "at most 4 hours", detail={"max_timeout_seconds": 299}))
    api.json("DELETE", "/api/v1/sandbox/instances/{}", 409, error_body("instance_not_running", "the sandbox has ended"))
    c = client(api)
    box = c.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
    assert b"".join(box.files.read_stream("/w/big.bin")) == b"streamed " * 1000
    assert box.commands.kill("r") is False
    assert box.files.exists("/x") is False
    assert box.files.remove("/x") is False
    box.kill()
    with pytest.raises(SandscaleError) as ended:
        c.sandboxes.connect("sb-1")
    assert ended.value.code == "instance_not_active"
    with pytest.raises(LimitExceededError) as over:
        box.set_timeout(9999)
    assert over.value.code == "timeout_exceeds_limit"
    assert "idempotency-key" in api.requests[-1].headers


def test_list_filters_are_sent_as_the_server_reads_them(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/instances", 200, {"data": [{**BOX, "labels": {"team": "red"}, "metadata": {"run": "1"}}]})
    c = client(api)
    out = c.sandboxes.list(labels={"team": "red"}, metadata={"run": "1"}, template="builtin:python",
                           started_after=datetime(2026, 12, 1, tzinfo=timezone.utc))
    q = api.requests[-1].query
    assert q["label.team"] == "red" and q["metadata.run"] == "1" and q["template"] == "builtin:python"
    assert q["started_after"] == "2026-12-01T00:00:00Z"
    assert out.data[0].labels == {"team": "red"} and out.data[0].metadata == {"run": "1"}


def test_async_client_has_the_same_names(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, BOX)
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, BOX)
    api.json("POST", "/api/v1/sandbox/instances/{}/exec", 202, {"run_id": "r1", "status": "queued"})
    api.on("GET", "/api/v1/sandbox/instances/{}/logs", lambda req, reply: reply.sse([
        ("chunk", {"stream": "stdout", "data": "hi\n", "chunk_index": 0}),
        ("done", {"run_id": "r1", "status": "succeeded", "exit_code": 0}),
    ]))
    api.json("GET", "/api/v1/sandbox/instances/{}/files/stat", 200, {"name": "a", "path": "/w/a", "type": "file", "size_bytes": 2, "mode": "0644"})
    api.json("POST", "/api/v1/sandbox/instances/{}/files/mkdir", 201, {"path": "/w/d", "created": True})
    api.json("GET", "/api/v1/sandbox/instances/{}/forks", 200, {"data": [], "has_more": False})
    api.json("DELETE", "/api/v1/sandbox/instances/{}", 204)

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            box = await sandscale.sandboxes.start(template="builtin:base")
            assert await box.is_running()
            cmd = await box.commands.start("echo hi")
            chunks: list[str] = []
            result = await cmd.wait(on_stdout=chunks.append)
            assert result.exit_code == 0 and result.stdout == "hi\n" and chunks == ["hi\n"]
            assert await cmd.wait() is result
            info = await box.files.stat("/w/a")
            assert info.size == 2 and info.mode == "0644"
            assert await box.files.make_dir("/w/d") is True
            assert (await box.list_forks()).data == []
            await box.kill()

    asyncio.run(main())


def test_notices_carry_the_kind_and_its_own_fields(api: MockServer) -> None:
    notice = {"id": "egress_denied:registry.npmjs.org:443", "kind": "egress_denied", "severity": "warning", "message": "refused",
              "host": "registry.npmjs.org", "action": "Add the host."}

    def exec_(req: Recorded, reply: Reply) -> None:
        if req.json().get("wait") is False:
            reply.json(202, {"run_id": "r1", "status": "queued"})
        else:
            reply.json(200, {"run_id": "r0", "exit_code": 1, "stdout": "", "stderr": "", "notices": [notice, {"message": "no kind"}]})

    api.on("POST", "/api/v1/sandbox/instances/{}/exec", exec_)
    api.on("GET", "/api/v1/sandbox/instances/{}/logs", lambda req, reply: reply.sse([
        ("done", {"run_id": "r1", "exit_code": 0, "notices": [{"kind": "session_ending", "message": "soon", "seconds_left": 60}]}),
    ]))
    box = client(api).sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
    run = box.commands.run("npm ci")
    assert [n.kind for n in run.notices] == ["egress_denied"]
    assert run.notices[0].fields["host"] == "registry.npmjs.org" and run.notices[0].action == "Add the host."
    done = box.commands.start("sleep 1").wait()
    assert done.notices[0].id == "session_ending" and done.notices[0].severity == "info" and done.notices[0].fields["seconds_left"] == 60

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            r = await sandscale.sandboxes.run("sb-1", "npm ci")
            assert r.notices[0].kind == "egress_denied"

    asyncio.run(main())


def test_async_usage(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/instances/{}/metrics", 200, {"available": True, "processes": [{"pid": 7, "command": "node"}], "process_count": 1})

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            box = sandscale.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
            assert (await box.usage(processes=3))["process_count"] == 1

    asyncio.run(main())
    assert [r.query for r in api.requests if r.path.endswith("/metrics")][0] == {"processes": "3"}


def test_async_test_results(api: MockServer) -> None:
    report = {"format": "junit_xml", "total": 2, "passed": 1, "failed": 1, "failures": [{"name": "t", "line": 3, "message": "m"}]}
    api.json("GET", "/api/v1/sandbox/runs/{}/test-results", 200, report)
    api.json("GET", "/api/v1/sandbox/instances/{}/test-results", 200, report)

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            box = sandscale.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
            assert (await box.commands.connect("r1").test_results(format="junit_xml"))["failed"] == 1
            assert (await box.files.test_results("/workspace/junit.xml"))["total"] == 2

    asyncio.run(main())
    assert [r.query for r in api.requests if r.path.endswith("/instances/sb-1/test-results")][0] == {"path": "/workspace/junit.xml"}


def test_async_git_grants(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/git/repositories", 201, {"grant_id": "g1", "clone_url": "https://git.example/acme/app"})
    api.json("GET", "/api/v1/sandbox/instances/{}/git/repositories", 200, {"repositories": [{"grant_id": "g1"}, "junk"]})
    api.json("POST", "/api/v1/sandbox/instances/{}/git/pull-requests", 201, {"number": 7})
    api.json("DELETE", "/api/v1/sandbox/instances/{}/git/repositories/{}", 204)

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            s = sandscale.sandboxes
            assert (await s.git_grant("sb-1", "github.com/acme/app", connection_id="c1"))["grant_id"] == "g1"
            assert [g["grant_id"] for g in await s.git_grants("sb-1")] == ["g1"]
            assert (await s.git_pull_request("sb-1", "g1", "sandscale/fix", "Fix", base="main"))["number"] == 7
            await s.git_end_grant("sb-1", "g1")

    asyncio.run(main())
    pr = [r for r in api.requests if r.path.endswith("/pull-requests")][0]
    assert pr.json() == {"grant_id": "g1", "branch": "sandscale/fix", "title": "Fix", "base": "main"}


def test_git_on_the_handle(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/git/repositories", 201, {"grant_id": "g1", "clone_url": "https://git.example/acme/app"})
    api.json("GET", "/api/v1/sandbox/instances/{}/git/repositories", 200, {"repositories": [{"grant_id": "g1"}]})
    api.json("POST", "/api/v1/sandbox/instances/{}/git/pull-requests", 201, {"url": "https://github.com/acme/app/pull/7"})
    api.json("DELETE", "/api/v1/sandbox/instances/{}/git/repositories/{}", 204)
    api.json("GET", "/api/v1/sandbox/runs/{}/test-results", 200, {"format": "go_test_json", "total": 1, "failed": 0})
    box = client(api).sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
    assert box.git.grant("github.com/acme/app", connection_id="c1")["grant_id"] == "g1"
    assert [g["grant_id"] for g in box.git.grants()] == ["g1"]
    assert box.git.pull_request("g1", "sandscale/fix", "Fix", base="main")["url"].endswith("/7")
    box.git.end("g1")
    assert box.commands.connect("r1").test_results(format="go_test_json")["total"] == 1
    pr = [r for r in api.requests if r.path.endswith("/pull-requests")][0]
    assert pr.json() == {"grant_id": "g1", "branch": "sandscale/fix", "title": "Fix", "base": "main"}

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            abox = sandscale.sandboxes.handle(Sandbox(id="sb-1", status="running", raw={}))
            assert (await abox.git.grant("github.com/acme/app"))["grant_id"] == "g1"
            assert len(await abox.git.grants()) == 1

    asyncio.run(main())


def test_open_in_sandscale(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/open", 201, {"sandbox": {"id": "sb-1"}, "dir": "/workspace/app", "clone_run_id": "r1"})
    assert client(api).sandboxes.open("acme/app", pull_request=42)["clone_run_id"] == "r1"

    async def main() -> None:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, max_retries=0) as sandscale:
            assert (await sandscale.sandboxes.open("acme/app", ref="main"))["dir"] == "/workspace/app"

    asyncio.run(main())
    bodies = [r.json() for r in api.requests if r.path == "/api/v1/sandbox/open"]
    assert bodies == [{"repository": "acme/app", "pull_request": 42}, {"repository": "acme/app", "ref": "main"}]
