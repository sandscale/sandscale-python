# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Against a real sandbox API only when SANDSCALE_REAL_SERVER is set: the server of
sdk/scripts/test-real-server.sh (Keystone's sandbox API on PostgreSQL, a worker that runs
commands with the host's sh). Paths are below a fresh temporary directory of that host."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

import pytest

from sandscale import AsyncSandscale, NotFoundError, Sandscale, SandscaleError

pytestmark = pytest.mark.skipif(not os.environ.get("SANDSCALE_REAL_SERVER"), reason="set SANDSCALE_REAL_SERVER (sdk/scripts/test-real-server.sh)")


def test_sync_handle_against_the_server() -> None:
    sandscale = Sandscale(max_retries=0)
    root = f"/tmp/sdk-py-{secrets.token_hex(4)}"
    tag = secrets.token_hex(3)
    box = sandscale.sandboxes.start(labels={"sdk": "py", "run": tag}, metadata={"suite": "real"}, timeout_seconds=600)
    try:
        assert box.is_running()
        assert sandscale.sandboxes.connect(box.id).id == box.id

        assert box.files.make_dir(f"{root}/a/b") is True
        assert box.files.make_dir(f"{root}/a/b") is False
        box.files.write(f"{root}/a/b/x.txt", "hello", mode="0640")
        info = box.files.stat(f"{root}/a/b/x.txt")
        assert (info.type, info.size, info.mode, info.name) == ("file", 5, "0640", "x.txt")
        assert box.files.exists(f"{root}/a/b/x.txt") and not box.files.exists(f"{root}/nothing")
        with pytest.raises(NotFoundError):
            box.files.stat(f"{root}/nothing")
        tree = {e.path: e for e in box.files.list(root, depth=3)}
        assert f"{root}/a/b/x.txt" in tree and tree[f"{root}/a/b"].depth == 2 and tree[f"{root}/a/b"].is_dir
        moved = box.files.rename(f"{root}/a/b/x.txt", f"{root}/c/y.txt")
        assert (moved.path, moved.size) == (f"{root}/c/y.txt", 5)
        box.files.write(f"{root}/c/z.txt", "z")
        with pytest.raises(SandscaleError) as exists:
            box.files.rename(f"{root}/c/y.txt", f"{root}/c/z.txt")
        assert exists.value.code == "destination_exists"
        with pytest.raises(SandscaleError) as full:
            box.files.remove(f"{root}/c")
        assert full.value.code == "directory_not_empty"
        assert box.files.remove(root, recursive=True) is True
        assert box.files.remove(root, recursive=True) is False

        run = box.commands.run("echo hi && echo oops >&2 && exit 3")
        assert run.exit_code == 3 and "hi" in run.stdout
        cmd = box.commands.start("echo started && echo err >&2")
        seen: list[str] = []
        result = cmd.wait(on_stdout=seen.append)
        assert result.exit_code == 0 and "started" in result.stdout and "err" in result.stderr and "started" in "".join(seen)
        assert cmd.wait() is result and cmd.kill() is False
        assert any(c.run_id == cmd.run_id for c in box.commands.list())
        assert cmd.view("tail", lines=5).run_id == cmd.run_id

        batch = box.commands.run_batch(["echo a", {"command": "echo b >&2; exit 2", "name": "b"}])
        assert batch.finished and (batch.total, batch.succeeded, batch.failed) == (2, 1, 1)
        assert "a" in batch.results[0].stdout and batch.results[1].name == "b" and batch.results[1].exit_code == 2
        assert box.commands.batch(batch.batch_id).total == 2

        events = [{"Action": "run", "Package": "p", "Test": "TestA"},
                  {"Action": "output", "Package": "p", "Test": "TestA", "Output": "a_test.go:12: want 1\n"},
                  {"Action": "fail", "Package": "p", "Test": "TestA", "Elapsed": 0.01},
                  {"Action": "run", "Package": "p", "Test": "TestB"},
                  {"Action": "pass", "Package": "p", "Test": "TestB", "Elapsed": 0.01},
                  {"Action": "fail", "Package": "p", "Elapsed": 0.02}]
        gotest = box.commands.start(["printf", "%s", "".join(json.dumps(e) + "\n" for e in events)])
        gotest.wait()
        from_run = gotest.test_results(format="go_test_json")
        assert (from_run["total"], from_run["passed"], from_run["failed"]) == (2, 1, 1) and from_run["failures"][0]["name"] == "TestA"

        life = box.set_timeout(900)
        assert life.ttl_seconds >= 900 and life.bound_by == "server"
        with pytest.raises(SandscaleError) as over:
            box.set_timeout(86_400)
        assert over.value.code == "timeout_exceeds_limit"

        mine = sandscale.sandboxes.list(region="us1", labels={"sdk": "py", "run": tag})
        assert [s.id for s in mine.data] == [box.id] and mine.data[0].metadata == {"suite": "real"}
        assert sandscale.sandboxes.list(region="us1", labels={"sdk": "nobody"}).data == []
        recent = sandscale.sandboxes.list(region="us1", started_after=datetime.now(timezone.utc) - timedelta(hours=1), metadata={"suite": "real"})
        assert any(s.id == box.id for s in recent.data)

        assert box.list_forks().data == []
        metrics = box.metrics()
        assert metrics.available is False and metrics.code == "metrics_unavailable"
    finally:
        box.kill()
        box.kill()


def test_async_handle_against_the_server() -> None:
    async def main() -> None:
        root = f"/tmp/sdk-pyasync-{secrets.token_hex(4)}"
        async with AsyncSandscale(max_retries=0) as sandscale:
            box = await sandscale.sandboxes.start(timeout_seconds=600)
            try:
                assert await box.is_running()
                await box.files.make_dir(root)
                await box.files.write(f"{root}/a.txt", "async")
                assert (await box.files.stat(f"{root}/a.txt")).size == 5
                assert await box.files.read_text(f"{root}/a.txt") == "async"
                assert [e.name for e in await box.files.list(root)] == ["a.txt"]
                # Several commands at once from one event loop.
                handles = await asyncio.gather(*(box.commands.start(f"echo n{i}") for i in range(3)))
                results = await asyncio.gather(*(h.wait() for h in handles))
                assert sorted(r.stdout.strip() for r in results) == ["n0", "n1", "n2"]
                batch = await box.commands.run_batch(["echo x", "echo y"])
                assert batch.succeeded == 2 and [r.stdout.strip() for r in batch.results] == ["x", "y"]
                assert (await box.set_timeout(600)).ttl_seconds >= 600
                assert await box.files.remove(root, recursive=True) is True
            finally:
                await box.kill()

    asyncio.run(main())
