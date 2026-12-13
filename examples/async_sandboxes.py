# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The asyncio client: one sandbox, several commands at once from one event loop.

    SANDSCALE_API_KEY=... python examples/async_sandboxes.py

SANDSCALE_EXAMPLE_DIR is the directory to work in (default /workspace)."""

from __future__ import annotations

import asyncio
import os

from sandscale import AsyncSandscale


async def main() -> None:
    root = os.environ.get("SANDSCALE_EXAMPLE_DIR", "/workspace")
    async with AsyncSandscale() as sandscale:
        box = await sandscale.sandboxes.start(timeout_seconds=600)
        try:
            await box.files.write(f"{root}/task.txt", "async")
            commands = await asyncio.gather(*(box.commands.start(f"echo job {i}: $(cat {root}/task.txt)") for i in range(3)))
            for result in await asyncio.gather(*(c.wait() for c in commands)):
                print(result.stdout.strip())
            await box.files.remove(f"{root}/task.txt")
        finally:
            await box.kill()


asyncio.run(main())
