# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The Network service: every call against a mock answering the shapes
the server documents, and an attacking test that no id, host, kind, scope or service can make a
call reach another route."""

from __future__ import annotations

from typing import Any, Callable, Iterator

import pytest

from sandscale import ConfigurationError, Sandscale

from .mock_server import MockServer


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


@pytest.fixture()
def c(api: MockServer) -> Iterator[Sandscale]:
    client = Sandscale(api_key="ssk_test", base_url=api.url, org_id="org-1", region="us", region_urls={"us": api.url})
    client.transport.sleep = lambda _s: None
    yield client
    client.close()


BOX = {
    "box": {"kind": "sandbox", "id": "sb-1", "owner_user_id": "u-1"},
    "mode": "allowlist",
    "rules": [{"rule": "allow github.com:443", "host": "github.com", "ports": [443], "from": {"level": "preset", "source": "preset github"}}],
    "agent_hosts": [],
    "live": {"revision": 2, "applied_revision": 2, "state": "applied"},
}


def test_reads(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/network/boxes/{}/{}", 200, BOX)
    api.json("POST", "/api/v1/network/boxes/{}/{}/check", 200, {"decision": "allow", "rule": "allow github.com:443", "level": "preset"})
    for p in ("overview", "effective", "presets", "agent-hosts", "traffic", "people", "settings"):
        api.json("GET", f"/api/v1/network/{p}", 200, {"ok": p})
    api.json("POST", "/api/v1/network/check", 200, {"allowed": True})
    api.json("GET", "/api/v1/me/network-defaults", 200, {"defaults": []})

    assert c.network.box("sandbox", "sb-1")["rules"][0]["from"]["level"] == "preset"
    assert c.network.box_check("workstation", "w-1", "github.com", 443)["decision"] == "allow"
    assert api.requests[1].path == "/api/v1/network/boxes/workstation/w-1/check"
    assert api.requests[1].json() == {"host": "github.com", "port": 443}
    c.network.overview()
    c.network.effective(service="workspaces", project="p-1")
    assert api.requests[3].query == {"service": "workspaces", "project": "p-1"}
    c.network.check("pypi.org", service="sandboxes")
    assert api.requests[4].json() == {"host": "pypi.org"}
    c.network.presets()
    c.network.agent_hosts(box_kind="sandbox", box_id="sb-1", limit=5)
    assert api.requests[6].query == {"box_kind": "sandbox", "box_id": "sb-1", "limit": "5"}
    c.network.traffic(group_by="host", start="2026-12-01", end="2026-12-20")
    assert api.requests[7].query == {"group_by": "host", "from": "2026-12-01", "to": "2026-12-20"}
    c.network.people(q="ada")
    c.network.settings.get()
    c.network.defaults.get()
    assert [r.route for r in api.requests] == [
        "GET /api/v1/network/boxes/{}/{}",
        "POST /api/v1/network/boxes/{}/{}/check",
        "GET /api/v1/network/overview",
        "GET /api/v1/network/effective",
        "POST /api/v1/network/check",
        "GET /api/v1/network/presets",
        "GET /api/v1/network/agent-hosts",
        "GET /api/v1/network/traffic",
        "GET /api/v1/network/people",
        "GET /api/v1/network/settings",
        "GET /api/v1/me/network-defaults",
    ]


def test_writes(api: MockServer, c: Sandscale) -> None:
    api.json("PUT", "/api/v1/me/network-defaults/{}", 200, {"row": {}})
    api.json("DELETE", "/api/v1/me/network-defaults/{}", 204)
    api.json("PUT", "/api/v1/network/settings/org", 200, {})
    api.json("PUT", "/api/v1/network/settings/teams/{}", 200, {})
    api.json("DELETE", "/api/v1/network/settings/people/{}", 200, {})
    api.json("PUT", "/api/v1/orgs/{}/workspaces/{}/network", 200, {})
    api.json("PUT", "/api/v1/network/settings/people/{}", 200, {})

    c.network.defaults.set("sandboxes", "allowlist", presets=["github"], hosts=["api.example.com"])
    assert api.requests[0].json() == {
        "format": 1,
        "egress": {"mode": "allowlist", "allow": {"presets": ["github"], "hosts": [{"host": "api.example.com"}]}},
    }
    c.network.defaults.clear("build_hosts")
    assert api.requests[1].path == "/api/v1/me/network-defaults/build_hosts"
    c.network.settings.set("org", "allowlist", new_box_default="ceiling", box_open_reverify=False)
    assert api.requests[2].json() == {"format": 1, "egress": {"mode": "allowlist"}, "new_box_default": "ceiling", "box_open_reverify": False}
    c.network.settings.set("team", "none", scope="t-1")
    assert api.requests[3].json() == {"kind": "restrict", "document": {"format": 1, "egress": {"mode": "none"}}}
    c.network.settings.clear("person", scope="u-2")
    assert api.requests[4].path == "/api/v1/network/settings/people/u-2"
    c.network.open_workspace("ws-1")
    c.network.close_workspace("ws-1")
    assert api.requests[5].path == "/api/v1/orgs/org-1/workspaces/ws-1/network"
    assert [api.requests[5].json(), api.requests[6].json()] == [{"network": "default"}, {"network": "none"}]
    # The person level (#2497) takes the document itself, not a kind wrapper.
    c.network.settings.set("person", "none", scope="u-2")
    assert api.requests[7].json() == {"format": 1, "egress": {"mode": "none"}}


@pytest.mark.parametrize("box_id", ["../../settings/org", "a/b", "x?user=other", "%2e%2e"])
def test_crafted_ids_are_one_segment(api: MockServer, c: Sandscale, box_id: str) -> None:
    """Attacking test: a crafted id is one escaped segment of the box route."""
    api.json("GET", "/api/v1/network/boxes/{}/{}", 200, BOX)
    c.network.box("sandbox", box_id)
    assert api.requests[-1].route == "GET /api/v1/network/boxes/{}/{}"
    assert api.requests[-1].query == {}


REFUSED: list[Callable[[Sandscale], Any]] = [
    lambda c: c.network.box("sandbox", ".."),
    lambda c: c.network.box("sandbox", "."),
    lambda c: c.network.box("sandbox/../../settings", "x"),
    lambda c: c.network.box_check("", "x", "h"),
    lambda c: c.network.settings.set("person", "none", scope=".."),
    lambda c: c.network.settings.set("org", "none", scope="x"),
    lambda c: c.network.settings.clear("service", scope="../org"),
    lambda c: c.network.defaults.clear("sandboxes/../../network/settings/org"),
    lambda c: c.network.open_workspace(".."),
    lambda c: c.network.agent_hosts(box_kind="sandbox&box_kind=lease"),
]


@pytest.mark.parametrize("attempt", REFUSED)
def test_refused_before_sending(api: MockServer, c: Sandscale, attempt: Callable[[Sandscale], Any]) -> None:
    """Attacking test: a dot segment, an unknown kind, service or level scope is refused before
    anything is sent. Mutation check: let ``_seg`` pass '..' or ``_kind`` accept any word and
    these fail."""
    with pytest.raises(ConfigurationError):
        attempt(c)
    assert api.requests == []
