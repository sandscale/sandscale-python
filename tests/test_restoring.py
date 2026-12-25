# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A box started from a snapshot is restoring until its /workspace is restored (technical-issue #27)."""

from __future__ import annotations

from typing import Iterator

import pytest

from sandscale import Sandscale, SandboxRestore

from .mock_server import MockServer


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def test_a_restoring_box_names_its_restore(api: MockServer) -> None:
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1", "status": "restoring", "restore": {"snapshot_id": "snap-1", "started_at": "2026-12-23T10:17:00Z"}})
    box = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1").sandboxes.get("sb-1")
    assert box.status == "restoring" and isinstance(box.restore, SandboxRestore) and box.restore.snapshot_id == "snap-1"
    assert box.restore.started_at is not None
