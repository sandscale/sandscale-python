# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import Any, Iterator

import pytest

from sandscale import Sandscale

from .mock_server import MockServer, Recorded, Reply


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


def make(api: MockServer, **kw: Any) -> Sandscale:
    return Sandscale(**{"api_key": "ssk_test", "base_url": api.url, "org_id": "org-1", **kw})


def test_build_sends_multipart(api: MockServer) -> None:
    def create(req: Recorded, reply: Reply) -> None:
        assert req.headers["content-type"].startswith("multipart/form-data; boundary=sandscale-")
        assert 'name="name"\r\n\r\nmytool\r\n' in req.body
        assert 'name="dockerfile"; filename="Dockerfile"' in req.body and "FROM python:3.13\n" in req.body
        assert 'name="build_args"\r\n\r\n{"V": "1"}\r\n' in req.body
        reply.json(202, {"template": {"id": "t1", "name": "mytool", "status": "building"},
                         "build": {"id": "b1", "template_id": "t1", "status": "queued"}})

    api.on("POST", "/api/v1/sandbox/templates", create)
    tpl, build = make(api).templates.build(name="mytool", dockerfile="FROM python:3.13\n", build_args={"V": "1"}, context=b"\x1f\x8b\x01")
    assert tpl.id == "t1" and (build.id, build.template_id, build.status) == ("b1", "t1", "queued")


def test_logs_status_and_wait(api: MockServer) -> None:
    polls = {"n": 0}

    def status(req: Recorded, reply: Reply) -> None:
        polls["n"] += 1
        if polls["n"] < 2:
            reply.json(200, {"status": "building", "progress_percent": 50, "build": {"id": "b1", "template_id": "t1", "status": "building"}})
        else:
            reply.json(200, {"status": "ready", "progress_percent": 100, "build": {"id": "b1", "template_id": "t1", "status": "succeeded", "image_bytes": 9}})

    api.on("GET", "/api/v1/sandbox/templates/{}/build-status", status)
    api.json("GET", "/api/v1/sandbox/templates/{}/build-logs", 200, {"build": {"id": "b1", "template_id": "t1", "status": "succeeded"}, "log": "ok\n"})
    t = make(api).templates
    st = t.wait_for_build("t1", interval=0.01)
    assert st.status == "ready" and st.build is not None and st.build.image_bytes == 9 and polls["n"] == 2
    build, log = t.build_logs("t1")
    assert build.id == "b1" and log == "ok\n"
