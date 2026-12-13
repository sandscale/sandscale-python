# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A sandbox through its handle: files, a command started without waiting, its lifetime.

    SANDSCALE_API_KEY=... python examples/sandbox_handle.py

SANDSCALE_EXAMPLE_DIR is the directory to work in (default /workspace)."""

from __future__ import annotations

import os

from sandscale import Sandscale, SandscaleError

root = os.environ.get("SANDSCALE_EXAMPLE_DIR", "/workspace")
sandscale = Sandscale()
box = sandscale.sandboxes.start(timeout_seconds=600, labels={"example": "handle"})
try:
    box.files.make_dir(f"{root}/demo")
    box.files.write(f"{root}/demo/a.txt", "one")
    if root == "/workspace":
        # Many files in one request: one archive the server unpacks below /workspace.
        box.files.write_files([("demo/b.txt", "two"), ("demo/c.txt", "three")])
    print("files:", [e.name for e in box.files.list(f"{root}/demo")])
    print("stat:", box.files.stat(f"{root}/demo/a.txt"))

    cmd = box.commands.start(f"cat {root}/demo/a.txt && echo done")
    result = cmd.wait(on_stdout=lambda text: print("live:", text.strip()))
    print("exit code:", result.exit_code)

    life = box.set_timeout(300)
    print(f"ends at {life.expires_at} (cap {life.limit_seconds} s, set by the {life.bound_by})")
    try:
        box.set_timeout(24 * 3600)
    except SandscaleError as e:
        print("refused:", e.code)
    box.files.remove(f"{root}/demo", recursive=True)
finally:
    box.kill()
