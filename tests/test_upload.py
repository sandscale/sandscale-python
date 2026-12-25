# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Upload links: a local folder sent in parts, each PUT with no credential (sync and async)."""

from __future__ import annotations

import asyncio
import gzip
import io
import os
import tarfile
from pathlib import Path
from typing import Any, Iterator

import pytest

from sandscale import AsyncSandscale, NotFoundError, Sandscale
from sandscale._transport import redact_link_token

from .mock_server import MockServer, Recorded, Reply, error_body


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    c = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1")
    c.transport.sleep = lambda _s: None
    return c


def link_routes(api: MockServer) -> list[int]:
    count = [0]

    def issue(req: Recorded, reply: Reply) -> None:
        count[0] += 1
        body = req.json()
        reply.json(201, {
            "id": f"l{count[0]}",
            "path": f"/api/v1/sandbox/upload-links/tok{count[0]}.sec.sig",
            "method": "PUT",
            "content_type": "application/gzip",
            "expires_at": "2026-12-21T00:05:00Z",
            "ttl_seconds": 300,
            "single_use": True,
            "sandbox_id": "sb-1",
            "kind": "archive",
            "dir": body.get("dir", "/workspace/project"),
            "max_bytes": body.get("max_bytes", 67108864),
        })

    api.on("POST", "/api/v1/sandbox/instances/{}/files/upload-links", issue)
    return count


def names(req: Recorded) -> list[str]:
    data = gzip.decompress(req.body.encode("latin-1"))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        return [m.name for m in tar.getmembers()]


def puts(api: MockServer) -> list[Recorded]:
    return [r for r in api.requests if r.method == "PUT"]


def make_folder(root: Path) -> None:
    (root / ".git").mkdir()
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / ".gitignore").write_text("dist/\n")
    (root / "src").mkdir()
    (root / "src" / "main.py").write_text("print(1)\n")
    deep = root / ("a" * 120) / ("b" * 120)
    deep.mkdir(parents=True)
    (deep / ("c" * 80 + ".txt")).write_text("long")


def test_upload_link(api: MockServer) -> None:
    link_routes(api)
    link = client(api).sandboxes.upload_link("sb-1", kind="archive", dir="/workspace/app", max_bytes=1000)
    assert api.requests[0].json() == {"kind": "archive", "dir": "/workspace/app", "max_bytes": 1000}
    assert link.path == "/api/v1/sandbox/upload-links/tok1.sec.sig" and link.content_type == "application/gzip"
    assert link.max_bytes == 1000 and link.single_use and link.ttl_seconds == 300
    assert "tok1" not in repr(link)


def test_upload_link_refuses_another_path(api: MockServer) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/files/upload-links", 201, {"id": "l", "path": "https://elsewhere.example/x"})
    with pytest.raises(Exception) as e:
        client(api).sandboxes.upload_link("sb-1")
    assert getattr(e.value, "code", "") == "invalid_upload_link"


def test_redact() -> None:
    assert redact_link_token("/api/v1/sandbox/upload-links/aa.bb.cc") == "/api/v1/sandbox/upload-links/<token>"


def test_upload_folder_sends_no_credential(api: MockServer, tmp_path: Path) -> None:
    link_routes(api)
    api.json("PUT", "/api/v1/sandbox/upload-links/{}", 200, {"kind": "archive", "project": {"dir": "/workspace/project", "files": 3}})
    make_folder(tmp_path)
    out = client(api).sandboxes.upload_folder("sb-1", str(tmp_path))
    assert out.files == 3 and len(out.parts) == 1 and out.parts[0].project == {"dir": "/workspace/project", "files": 3}
    [put] = puts(api)
    assert put.path == "/api/v1/sandbox/upload-links/tok1.sec.sig"
    assert "authorization" not in put.headers and "x-org-id" not in put.headers
    assert put.headers["content-type"] == "application/gzip"
    post = next(r for r in api.requests if r.method == "POST")
    assert post.headers["authorization"] == "Bearer ssk_test"
    assert post.json() == {"kind": "archive", "max_bytes": len(put.body.encode("latin-1"))}
    long = f"{'a' * 120}/{'b' * 120}/{'c' * 80}.txt"
    assert sorted(names(put)) == [".gitignore", long, "src/main.py"]


def test_upload_folder_splits_into_parts(api: MockServer, tmp_path: Path) -> None:
    link_routes(api)
    api.json("PUT", "/api/v1/sandbox/upload-links/{}", 200, {"kind": "archive", "project": {}})
    (tmp_path / ".gitignore").write_text("tmp/\n")
    for i in range(6):
        (tmp_path / f"f{i}.bin").write_bytes(os.urandom(1100 << 10))
    out = client(api).sandboxes.upload_folder("sb-1", str(tmp_path), dir="/workspace/app", max_part_bytes=3 << 20)
    sent = puts(api)
    assert len(sent) > 1 and len(out.parts) == len(sent)
    seen: list[str] = []
    for p in sent:
        assert len(p.body.encode("latin-1")) <= 3 << 20
        n = names(p)
        assert n[0] == ".gitignore"
        seen += n[1:]
    assert sorted(seen) == [f"f{i}.bin" for i in range(6)]
    assert all(r.json()["dir"] == "/workspace/app" for r in api.requests if r.method == "POST")


def test_retry_after_503_never_after_404(api: MockServer, tmp_path: Path) -> None:
    link_routes(api)
    calls = [0]

    def put(_req: Recorded, reply: Reply) -> None:
        calls[0] += 1
        if calls[0] == 1:
            reply.json(503, error_body("service_unavailable", "try again"))
        else:
            reply.json(200, {"kind": "archive", "project": {}})

    api.on("PUT", "/api/v1/sandbox/upload-links/{}", put)
    (tmp_path / "a.txt").write_text("a")
    c = client(api)
    c.sandboxes.upload_folder("sb-1", str(tmp_path))
    assert [p.path for p in puts(api)] == ["/api/v1/sandbox/upload-links/tok1.sec.sig", "/api/v1/sandbox/upload-links/tok2.sec.sig"]

    api.json("PUT", "/api/v1/sandbox/upload-links/{}", 404, error_body("not_found", "not found"))
    before = len(puts(api))
    with pytest.raises(NotFoundError):
        c.sandboxes.upload_folder("sb-1", str(tmp_path))
    assert len(puts(api)) == before + 1


def test_too_large_files_are_listed(api: MockServer, tmp_path: Path) -> None:
    link_routes(api)
    api.json("PUT", "/api/v1/sandbox/upload-links/{}", 200, {"kind": "archive", "project": {}})
    (tmp_path / "small.txt").write_text("x")
    with open(tmp_path / "huge.bin", "wb") as f:
        f.truncate((32 << 20) + 1)
    out = client(api).sandboxes.upload_folder("sb-1", str(tmp_path))
    assert out.too_large == ["huge.bin"]
    assert names(puts(api)[0]) == ["small.txt"]


def test_async_upload_folder(api: MockServer, tmp_path: Path) -> None:
    link_routes(api)
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1", "status": "running"})
    api.json("PUT", "/api/v1/sandbox/upload-links/{}", 200, {"kind": "archive", "project": {"files": 3}})
    make_folder(tmp_path)

    async def main() -> Any:
        async with AsyncSandscale(api_key="ssk_test", base_url=api.url, org_id="org-1", max_retries=0) as sandscale:
            box = await sandscale.sandboxes.connect("sb-1")
            link = await box.files.upload_link(kind="file", path="/workspace/x.bin")
            assert link.path.startswith("/api/v1/sandbox/upload-links/")
            return await box.upload_folder(str(tmp_path), dir="/workspace/app")

    out = asyncio.run(main())
    assert out.files == 3 and out.parts[0].project == {"files": 3}
    [put] = puts(api)
    assert "authorization" not in put.headers and "x-org-id" not in put.headers
    assert sorted(names(put))[0] == ".gitignore"
