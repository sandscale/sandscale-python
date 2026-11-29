# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The framework adapters against the real Sandscale API, only when SANDSCALE_API_KEY is set. Each
test starts small sandboxes with a short time to live (they end by themselves if a stop is refused).
SANDSCALE_BASE_URL, SANDSCALE_ORG_ID and SANDSCALE_REGION are honoured. Nothing secret is printed."""

from __future__ import annotations

import asyncio
import io
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from sandscale import Sandscale
from sandscale.errors import SandscaleError

pytestmark = pytest.mark.skipif(not os.environ.get("SANDSCALE_API_KEY"), reason="SANDSCALE_API_KEY is not set")

TTL = 300
REGION = os.environ.get("SANDSCALE_REGION") or None


def _stop_quietly(close: object) -> None:
    """A key without sandboxes:manage cannot stop a box: the box then ends at its time to live."""
    try:
        close()  # type: ignore[operator]
    except SandscaleError as e:
        if e.status != 403:
            raise


try:
    from langchain_tests.integration_tests import SandboxIntegrationTests
except ImportError:  # pragma: no cover
    SandboxIntegrationTests = None  # type: ignore[assignment,misc]


if SandboxIntegrationTests is not None:

    class TestSandscaleSandboxStandard(SandboxIntegrationTests):  # type: ignore[misc,valid-type]
        """LangChain's standard sandbox suite (file tools and execute) on a real sandbox."""

        # langchain-tests 1.2.0 still expects relative glob paths and a refused overwrite; Deep Agents
        # 0.7 returns absolute glob paths and overwrites by design (its own local backend does the same).
        for _name in [n for n in dir(SandboxIntegrationTests) if n.startswith("test_") and ("glob" in n or "write_existing" in n)]:
            locals()[_name] = pytest.mark.xfail(reason="langchain-tests 1.2.0 and Deep Agents 0.7 disagree", strict=False)(
                getattr(SandboxIntegrationTests, _name)
            )

        @pytest.fixture(scope="class")
        def sandbox(self) -> Iterator[object]:
            from sandscale.integrations.langchain import SandscaleSandbox

            backend = SandscaleSandbox.create(template="builtin:python", timeout_seconds=TTL, region=REGION)
            try:
                yield backend
            finally:
                _stop_quietly(backend.close)


def test_langchain_toolkit_live() -> None:
    pytest.importorskip("langchain_core")
    from sandscale.integrations.langchain import SandscaleToolkit

    toolkit = SandscaleToolkit.create(template="builtin:python", timeout_seconds=TTL, region=REGION)
    try:
        tools = {t.name: t for t in toolkit.get_tools()}
        assert "wrote" in tools["sandscale_write_file"].invoke({"path": "hello.py", "content": "print(6 * 7)"})
        assert tools["sandscale_read_file"].invoke({"path": "hello.py"}) == "print(6 * 7)"
        assert tools["sandscale_run"].invoke({"command": "python3 hello.py"}) == "exit code 0\n42\n"
    finally:
        _stop_quietly(toolkit.close)


def test_openai_agents_session_live() -> None:
    pytest.importorskip("agents.sandbox")
    from sandscale.integrations.openai_agents import SandscaleSandboxClient, SandscaleSandboxClientOptions

    async def scenario() -> None:
        sc = SandscaleSandboxClient(Sandscale(region=REGION))
        session = await sc.create(options=SandscaleSandboxClientOptions(template="builtin:python", timeout_seconds=TTL, region=REGION))
        try:
            await session.start()
            res = await session.exec("echo", "hello from sandscale", shell=False)
            assert res.ok() and res.stdout.decode().strip() == "hello from sandscale"
            await session.write(Path("notes/a.txt"), io.BytesIO(b"one"))
            assert (await session.read(Path("notes/a.txt"))).read() == b"one"
            archive = (await session.persist_workspace()).read()
            assert len(archive) > 0
            await session.exec("rm", "-rf", "notes", shell=False)
            await session.hydrate_workspace(io.BytesIO(archive))
            assert (await session.read(Path("notes/a.txt"))).read() == b"one"
        finally:
            try:
                await sc.delete(session)
            except SandscaleError as e:
                if e.status != 403:
                    raise

    asyncio.run(scenario())
