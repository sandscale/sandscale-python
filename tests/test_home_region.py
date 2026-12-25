# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A call that names no region is sent once to the home region a 421 wrong_region answer names, and the client remembers it."""

from __future__ import annotations

from typing import Callable

import httpx
import pytest

from sandscale import RegionError, Sandscale


def wrong(region_url: str) -> httpx.Response:
    body = {"code": "wrong_region", "message": "m", "region": "eu1", "region_url": region_url, "error": {"code": "wrong_region", "message": "m"}}
    return httpx.Response(421, json=body)


def ok() -> httpx.Response:
    return httpx.Response(200, json={"id": "sb", "status": "running"})


def recorder(answer: Callable[[httpx.Request], httpx.Response]) -> tuple[list[httpx.Request], httpx.Client]:
    seen: list[httpx.Request] = []

    def handle(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return answer(r)

    return seen, httpx.Client(transport=httpx.MockTransport(handle))


def origin(r: httpx.Request) -> str:
    return f"{r.url.scheme}://{r.url.host}"


def front_door_to_eu(r: httpx.Request) -> httpx.Response:
    return wrong("https://api.eu.sandscale.dev") if r.url.host == "api.sandscale.dev" else ok()


def test_follows_once_and_remembers() -> None:
    seen, http = recorder(front_door_to_eu)
    c = Sandscale(api_key="k", http_client=http)
    c.sandboxes.get("sb")
    assert [origin(r) for r in seen] == ["https://api.sandscale.dev", "https://api.eu.sandscale.dev"]
    assert seen[1].headers["Authorization"] == "Bearer k"
    c.sandboxes.get("sb")
    assert origin(seen[2]) == "https://api.eu.sandscale.dev"


def test_resends_a_write_with_its_body() -> None:
    seen, http = recorder(front_door_to_eu)
    Sandscale(api_key="k", http_client=http).transport.request("POST", "/api/v1/sandbox/instances", json_body={"template": "builtin:base"})
    assert len(seen) == 2 and seen[1].content == seen[0].content


@pytest.mark.parametrize(
    "target",
    ["https://evil.example.com", "http://api.eu.sandscale.dev", "https://api.eu.sandscale.dev.evil.com", "https://u:p@api.eu.sandscale.dev", "not a url"],
)
def test_never_sends_the_credential_elsewhere(target: str) -> None:
    seen, http = recorder(lambda _r: wrong(target))
    with pytest.raises(RegionError):
        Sandscale(api_key="k", http_client=http).sandboxes.get("sb")
    assert len(seen) == 1


def test_follows_at_most_once() -> None:
    seen, http = recorder(lambda r: wrong("https://api.eu.sandscale.dev") if r.url.host == "api.sandscale.dev" else wrong("https://api.us.sandscale.dev"))
    with pytest.raises(RegionError) as info:
        Sandscale(api_key="k", http_client=http).sandboxes.get("sb")
    assert info.value.region_url == "https://api.us.sandscale.dev"
    assert len(seen) == 2


def test_keeps_the_error_for_a_named_region() -> None:
    seen, http = recorder(lambda _r: wrong("https://api.eu.sandscale.dev"))
    with pytest.raises(RegionError) as info:
        Sandscale(api_key="k", http_client=http).sandboxes.get("sb", region="us")
    assert info.value.region == "eu1"
    assert len(seen) == 1


def test_follows_only_a_listed_api_url_elsewhere() -> None:
    regions = {"regions": [{"id": "eu1", "status": "live", "api_url": "https://api.eu1.example.org"}]}

    def make(target: str) -> tuple[list[httpx.Request], httpx.Client]:
        def answer(r: httpx.Request) -> httpx.Response:
            if r.url.path == "/api/v1/regions":
                return httpx.Response(200, json=regions)
            return wrong(target) if r.url.host == "api.example.org" else ok()

        return recorder(answer)

    seen, http = make("https://api.eu1.example.org")
    Sandscale(api_key="k", base_url="https://api.example.org", http_client=http).sandboxes.get("sb")
    assert "https://api.eu1.example.org" in [origin(r) for r in seen]
    seen, http = make("https://api.other.example.org")
    with pytest.raises(RegionError):
        Sandscale(api_key="k", base_url="https://api.example.org", http_client=http).sandboxes.get("sb")
    assert all(r.url.host != "api.other.example.org" for r in seen)


def test_client_lists_regions() -> None:
    _, http = recorder(lambda _r: httpx.Response(200, json={"regions": [{"id": "eu1", "status": "live", "api_url": "https://api.eu.sandscale.dev"}]}))
    assert [r.id for r in Sandscale(api_key="k", http_client=http).regions()] == ["eu1"]
