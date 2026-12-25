# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A sandbox's region is the one the server answered (the cell it runs in), so passing box.region
to later calls reaches that cell; a server that names none leaves the region the call named."""

from __future__ import annotations

from typing import Any

import httpx

from sandscale import Sandscale


def answering(body: dict[str, Any]) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=body)))


def test_region_is_the_servers() -> None:
    c = Sandscale(api_key="k", http_client=answering({"id": "sb", "status": "running", "region": "us1"}))
    assert c.sandboxes.create(template="builtin:base").region == "us1"
    assert c.sandboxes.get("sb").region == "us1"
    assert c.sandboxes.get("sb", region="us").region == "us1"


def test_region_named_when_the_server_names_none() -> None:
    c = Sandscale(api_key="k", http_client=answering({"id": "sb", "status": "running"}))
    assert c.sandboxes.get("sb", region="eu").region == "eu"
    assert c.sandboxes.get("sb").region is None
