# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The framework adapters (sandscale.integrations) against the mock API: each maps its framework's
calls onto the Sandscale routes and its errors onto the framework's."""

from __future__ import annotations

import asyncio
import base64
import io
import json
from pathlib import Path
from typing import Any, Iterator

import pytest

from sandscale import Sandscale

from .mock_server import MockServer, Recorded, Reply, error_body
from sandscale._services import shell_command

ORG = "00000000-0000-4000-8000-000000000001"
BOX = {"id": "sb-1", "status": "running", "cpu_count": 2, "mem_mb": 2048}


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    server.json("POST", "/api/v1/sandbox/instances", 201, BOX)
    server.json("GET", "/api/v1/sandbox/instances/{}", 200, BOX)
    server.json("DELETE", "/api/v1/sandbox/instances/{}", 204)
    yield server
    server.stop()


def client(api: MockServer) -> Sandscale:
    c = Sandscale(api_key="ssk_test", base_url=api.url, org_id=ORG)
    c.transport.sleep = lambda _s: None
    return c


def files(store: dict[str, bytes]) -> Any:
    """The streamed file routes: raw bytes in (PUT, octet-stream) and out (GET with raw=1)."""

    def handler(req: Recorded, reply: Reply) -> None:
        path = req.query["path"]
        if req.method == "PUT":
            assert req.headers["content-type"] == "application/octet-stream"
            store[path] = req.body.encode("latin-1")
            reply.json(200, {})
            return
        assert req.query.get("raw") == "1"
        if path not in store:
            reply.json(404, error_body("not_found", "no such file"))
            return
        reply.raw(200, store[path])

    return handler


# --- LangChain ----------------------------------------------------------------------------------


def test_langchain_backend_execute_and_files(api: MockServer) -> None:
    pytest.importorskip("deepagents")
    from sandscale.integrations.langchain import SandscaleSandbox

    store: dict[str, bytes] = {}
    api.on("PUT", "/api/v1/sandbox/instances/{}/files", files(store))
    api.on("GET", "/api/v1/sandbox/instances/{}/files", files(store))
    api.json("POST", "/api/v1/sandbox/instances/{}/exec", 200, {"run_id": "r1", "exit_code": 2, "stdout": "out", "stderr": "err"})

    with SandscaleSandbox.create(client=client(api), template="builtin:python", timeout_seconds=600) as sb:
        assert sb.id == "sb-1"
        res = sb.execute("make test", timeout=30)
        assert (res.output, res.exit_code, res.truncated) == ("out\nerr", 2, False)
        exec_req = next(r for r in api.requests if r.route.endswith("/exec"))
        assert exec_req.json() == {"command": shell_command("make test"), "timeout_sec": 30, "workdir": "/workspace"}

        up = sb.upload_files([("/workspace/notes.txt", b"hi"), ("/workspace/a/b.bin", b"\x00\x01"), ("rel.txt", b"x")])
        assert [(u.path, u.error) for u in up] == [("/workspace/notes.txt", None), ("/workspace/a/b.bin", None), ("rel.txt", "invalid_path")]
        assert store == {"/workspace/notes.txt": b"hi", "/workspace/a/b.bin": b"\x00\x01"}

        down = sb.download_files(["/workspace/notes.txt", "/workspace/missing.txt"])
        assert (down[0].content, down[0].error) == (b"hi", None)
        assert (down[1].content, down[1].error) == (None, "file_not_found")
    create = next(r for r in api.requests if r.route == "POST /api/v1/sandbox/instances")
    assert create.json() == {"template_id": "builtin:python", "ttl_seconds": 600}
    assert api.requests[-1].route == "DELETE /api/v1/sandbox/instances/{}"


def test_langchain_backend_on_an_existing_sandbox_leaves_it_running(api: MockServer) -> None:
    pytest.importorskip("deepagents")
    from sandscale.integrations.langchain import SandscaleSandbox

    SandscaleSandbox(client(api), "sb-9").close()
    assert not any(r.method == "DELETE" for r in api.requests)


def test_langchain_backend_raises_server_errors(api: MockServer) -> None:
    pytest.importorskip("deepagents")
    from sandscale.errors import SandscaleError
    from sandscale.integrations.langchain import SandscaleSandbox

    api.json("PUT", "/api/v1/sandbox/instances/{}/files", 503, error_body("dlp_unavailable", "down"))
    with pytest.raises(SandscaleError):
        SandscaleSandbox(client(api), "sb-1").upload_files([("/workspace/x", b"y")])


def test_langchain_toolkit(api: MockServer) -> None:
    pytest.importorskip("langchain_core")
    from sandscale.integrations.langchain import SandscaleToolkit

    store: dict[str, bytes] = {}
    api.on("PUT", "/api/v1/sandbox/instances/{}/files", files(store))
    api.on("GET", "/api/v1/sandbox/instances/{}/files", files(store))
    api.json("POST", "/api/v1/sandbox/instances/{}/exec", 200, {"run_id": "r1", "exit_code": 0, "stdout": "ok", "stderr": ""})

    toolkit = SandscaleToolkit.on(client(api), "sb-1")
    tools = {t.name: t for t in toolkit.get_tools()}
    assert set(tools) == {"sandscale_run", "sandscale_write_file", "sandscale_read_file"}
    assert tools["sandscale_run"].invoke({"command": "echo ok"}) == "exit code 0\nok"
    assert tools["sandscale_write_file"].invoke({"path": "app.py", "content": "print(1)"}) == "wrote 8 bytes to /workspace/app.py"
    assert tools["sandscale_read_file"].invoke({"path": "app.py"}) == "print(1)"
    toolkit.close()
    assert not any(r.method == "DELETE" for r in api.requests)


# --- OpenAI Agents SDK --------------------------------------------------------------------------


def test_openai_agents_session(api: MockServer) -> None:
    pytest.importorskip("agents.sandbox")
    from agents.sandbox.errors import WorkspaceReadNotFoundError
    from sandscale.integrations.openai_agents import (
        SandscaleSandboxClient,
        SandscaleSandboxClientOptions,
        SandscaleSandboxSession,
        SandscaleSandboxSessionState,
    )

    store: dict[str, bytes] = {}
    api.on("PUT", "/api/v1/sandbox/instances/{}/files", files(store))
    api.on("GET", "/api/v1/sandbox/instances/{}/files", files(store))
    api.json("POST", "/api/v1/sandbox/instances/{}/exec", 200, {"run_id": "r1", "exit_code": 0, "stdout": "hello\n", "stderr": ""})

    async def scenario() -> None:
        sc = SandscaleSandboxClient(client(api))
        session = await sc.create(options=SandscaleSandboxClientOptions(template="builtin:node", timeout_seconds=900))
        inner = session._inner
        assert isinstance(inner, SandscaleSandboxSession)
        assert inner.state.sandbox_id == "sb-1" and inner.state.manifest.root == "/workspace"
        create = next(r for r in api.requests if r.route == "POST /api/v1/sandbox/instances")
        body = create.json()
        assert body["template_id"] == "builtin:node" and body["ttl_seconds"] == 900
        assert create.headers.get("idempotency-key", "").startswith("openai-agents-")

        res = await inner._exec_internal("echo", "hello", timeout=10)
        assert (res.stdout, res.exit_code) == (b"hello\n", 0)
        exec_req = [r for r in api.requests if r.route.endswith("/exec")][-1]
        assert exec_req.json() == {"command": ["echo", "hello"], "timeout_sec": 10, "workdir": "/workspace"}

        assert await inner.running()
        state = sc.deserialize_session_state(json.loads(inner.state.model_dump_json()))
        assert isinstance(state, SandscaleSandboxSessionState) and state.sandbox_id == "sb-1"

        store["/workspace/missing-check"] = b"x"
        await sc.delete(session)
        assert api.requests[-1].route == "DELETE /api/v1/sandbox/instances/{}"

    asyncio.run(scenario())


def test_openai_agents_read_maps_not_found(api: MockServer) -> None:
    pytest.importorskip("agents.sandbox")
    from agents.sandbox.errors import WorkspaceReadNotFoundError
    from agents.sandbox.manifest import Manifest
    from agents.sandbox.snapshot import resolve_snapshot
    from sandscale.integrations.openai_agents import SandscaleSandboxSession, SandscaleSandboxSessionState

    api.json("GET", "/api/v1/sandbox/instances/{}/files", 404, error_body("not_found", "no such file"))
    state = SandscaleSandboxSessionState(
        manifest=Manifest(root="/workspace"), snapshot=resolve_snapshot(None, "s"), sandbox_id="sb-1"
    )
    session = SandscaleSandboxSession(state=state, client=client(api))

    async def read_missing() -> None:
        # Skip the in-sandbox path check (it runs a helper through exec, which the mock does not).
        async def no_check(path: Path | str, *, for_write: bool = False) -> Path:
            return Path(path)

        session._validate_path_access = no_check  # type: ignore[method-assign]
        with pytest.raises(WorkspaceReadNotFoundError):
            await session.read(Path("/workspace/nope.txt"))

    asyncio.run(read_missing())


def test_openai_agents_shutdown_tolerates_an_ended_sandbox(api: MockServer) -> None:
    pytest.importorskip("agents.sandbox")
    from agents.sandbox.manifest import Manifest
    from agents.sandbox.snapshot import resolve_snapshot
    from sandscale.integrations.openai_agents import SandscaleSandboxSession, SandscaleSandboxSessionState

    api.json("DELETE", "/api/v1/sandbox/instances/{}", 404, error_body("not_found", "gone"))
    state = SandscaleSandboxSessionState(manifest=Manifest(root="/workspace"), snapshot=resolve_snapshot(None, "s"), sandbox_id="sb-1")
    asyncio.run(SandscaleSandboxSession(state=state, client=client(api)).shutdown())
