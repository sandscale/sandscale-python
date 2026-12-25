# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Iterator

import pytest

from sandscale import Sandscale, SandscaleError

from .mock_server import MockServer, Recorded, Reply, error_body


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def test_remote_desktop_posts_the_options_and_answers_the_connection(api: MockServer) -> None:
    seen: list[dict[str, object]] = []

    def open_rdp(req: Recorded, reply: Reply) -> None:
        seen.append(req.json())
        reply.json(200, {"workstation": {"id": "w1"}, "rdp": {
            "ticket": "t", "ticket_protocol_prefix": "sandscale-ticket.", "subprotocol": "sandscale-rdp.v1",
            "connect_path": "/api/v1/workstations/w1/rdp/connect", "username": "desktop", "password": "Ab3dEf7h",
            "tls_sha256": "sha256:00", "drive_redirection": True, "clipboard": True}})

    api.on("POST", "/api/v1/workstations/{}/rdp", open_rdp)
    ws = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1").workstations
    out = ws.remote_desktop("w1", ttl_seconds=600, drive_redirection=True)
    assert seen == [{"ttl_seconds": 600, "drive_redirection": True}]
    assert out["rdp"]["subprotocol"] == "sandscale-rdp.v1" and out["rdp"]["username"] == "desktop"
    ws.remote_desktop("w1")
    assert seen[-1] == {}


def test_remote_desktop_refusal_is_an_error(api: MockServer) -> None:
    api.json("POST", "/api/v1/workstations/{}/rdp", 403, error_body("person_required", "Remote Desktop is for a person in their own sign-in session."))
    with pytest.raises(SandscaleError) as e:
        Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1").workstations.remote_desktop("w1")
    assert e.value.code == "person_required"


def test_wake_waits_while_the_workstation_wakes(api: MockServer) -> None:
    reads: list[int] = []

    def get(req: Recorded, reply: Reply) -> None:
        reads.append(1)
        reply.json(200, {"id": "w1", "state": "waking" if len(reads) < 2 else "running"})

    api.json("POST", "/api/v1/workstations/{}/wake", 202, {"id": "w1", "state": "waking"})
    api.on("GET", "/api/v1/workstations/{}", get)
    c = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1")
    slept: list[float] = []
    c.transport.sleep = slept.append
    out = c.workstations.wake("w1")
    assert out["state"] == "running" and len(reads) == 2 and slept == [5.0, 5.0]


def test_wake_without_wait_answers_the_waking_workstation(api: MockServer) -> None:
    api.json("POST", "/api/v1/workstations/{}/wake", 202, {"id": "w1", "state": "waking"})
    out = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1").workstations.wake("w1", wait=False)
    assert out["state"] == "waking"
