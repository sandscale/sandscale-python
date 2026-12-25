# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The egress policy resource against a mock of the Sandscale API."""

from __future__ import annotations

from typing import Iterator

import pytest

from sandscale import EgressRule, Sandscale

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


def test_egress_policy(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/policy/egress", 200, {
        "mode": "enforce", "presets": ["npm"], "revision": 3, "apply_to": {"sandboxes": True, "workspaces": True},
        "rules": [{"action": "allow", "kind": "host", "value": "github.com", "ports": [22, 443]}]})
    api.json("PUT", "/api/v1/sandbox/policy/egress", 200, {
        "mode": "enforce", "presets": [], "rules": [], "revision": 4, "apply_to": {"sandboxes": True, "workspaces": False},
        "running_sandboxes": {"updated": 2}})
    api.json("GET", "/api/v1/sandbox/policy/egress/projects/{}", 200, {
        "project_id": "p1", "presets": [], "rules": [], "inert_rules": [{"action": "allow", "kind": "host", "value": "gitlab.com"}], "revision": 1})
    api.json("PUT", "/api/v1/sandbox/policy/egress/projects/{}", 200, {"project_id": "p1", "presets": [], "rules": [], "inert_rules": [], "revision": 2})
    api.json("GET", "/api/v1/sandbox/policy/egress/effective", 200, {"mode": "enforce", "project_id": "p1", "revision": 4,
                                                                    "rules": [{"action": "deny", "kind": "host", "value": "x.example.com"}]})
    p = c.egress.get()
    assert p.mode == "enforce" and p.rules[0].ports == [22, 443] and p.apply_workspaces
    out = c.egress.set(mode="enforce", rules=[EgressRule("allow", "host", "a.example.com")], apply_sandboxes=True, apply_workspaces=False,
                       revision=3, elevation="elv")
    assert out.revision == 4 and out.running_sandboxes is not None and out.running_sandboxes.updated == 2
    put = api.requests[-1]
    assert put.json() == {"mode": "enforce", "presets": [], "rules": [{"action": "allow", "kind": "host", "value": "a.example.com"}],
                          "apply_to": {"sandboxes": True, "workspaces": False}, "revision": 3}
    assert put.headers.get("X-Keystone-Elevation") == "elv" or put.headers.get("x-keystone-elevation") == "elv"
    assert len(c.egress.project("p1").inert_rules) == 1
    c.egress.set_project("p1", rules=[{"action": "deny", "kind": "host", "value": "x.example.com"}])
    proj_put = api.requests[-1]
    assert proj_put.path == "/api/v1/sandbox/policy/egress/projects/p1" and "mode" not in proj_put.json()
    eff = c.egress.effective("p1")
    assert eff.project_id == "p1" and api.requests[-1].query.get("project_id") == "p1"
