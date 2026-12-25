# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The Network service: what a box may reach and why, the caller's
ceiling, checks of a host, the caller's own defaults per service, hosts agents added, traffic and,
for administrators, the organization's levels. The server decides everything: a level only
narrows what its parent allows, and an organization's enforced rules win over hosts agents added
and personal defaults. Answers are the server's JSON as it sent it."""

from __future__ import annotations

from typing import Any, Optional, Sequence

from ._transport import Transport, seg
from .errors import ConfigurationError

Raw = dict[str, Any]

BOX_KINDS = ("sandbox", "workspace", "workstation", "lease")
SERVICES = ("sandboxes", "workspaces", "workstations", "build_hosts")
LEVELS = ("org", "service", "project", "team", "person")


def _seg(value: str) -> str:
    """One path segment of a network route: escaped, never a dot segment."""
    if value in (".", ".."):
        raise ConfigurationError("an id or host may not be . or ..")
    return seg(value)


def _kind(kind: str) -> str:
    if kind not in BOX_KINDS:
        raise ConfigurationError("box kind must be sandbox, workspace, workstation or lease")
    return kind


def _service(name: str) -> str:
    if name not in SERVICES:
        raise ConfigurationError("service must be sandboxes, workspaces, workstations or build_hosts")
    return name


def document(
    mode: str,
    *,
    presets: Optional[Sequence[str]] = None,
    hosts: Optional[Sequence[str]] = None,
    new_box_default: Optional[str] = None,
    box_open_reverify: Optional[bool] = None,
) -> Raw:
    """A settings document (format 1): ``mode`` none, allowlist or open_web."""
    egress: Raw = {"mode": mode}
    allow: Raw = {}
    if presets:
        allow["presets"] = list(presets)
    if hosts:
        allow["hosts"] = [{"host": h} for h in hosts]
    if allow:
        egress["allow"] = allow
    out: Raw = {"format": 1, "egress": egress}
    if new_box_default is not None:
        out["new_box_default"] = new_box_default
    if box_open_reverify is not None:
        out["box_open_reverify"] = box_open_reverify
    return out


def _level_path(level: str, scope: Optional[str]) -> str:
    if level == "org":
        if scope:
            raise ConfigurationError("the org level takes no scope")
        return "/api/v1/network/settings/org"
    if level == "service":
        return f"/api/v1/network/settings/services/{_service(scope or '')}"
    coll = {"project": "projects", "team": "teams", "person": "people"}.get(level)
    if coll is None:
        raise ConfigurationError("level must be org, service, project, team or person")
    return f"/api/v1/network/settings/{coll}/{_seg(scope or '')}"


def _list_query(
    box_kind: Optional[str], box_id: Optional[str], cursor: Optional[str], limit: Optional[int], **extra: Optional[str]
) -> Raw:
    q: Raw = {}
    if box_kind is not None:
        q["box_kind"] = _kind(box_kind)
    for k, v in (("box_id", box_id), ("cursor", cursor), *extra.items()):
        if v:
            q[k] = v
    if limit:
        q["limit"] = limit
    return q


class NetworkDefaults:
    """The caller's own network defaults per service."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def get(self, *, region: Optional[str] = None) -> Raw:
        """Each service's default with its ceiling and what the ceiling removed."""
        return self._t.request("GET", "/api/v1/me/network-defaults", region=region) or {}

    def set(
        self,
        service: str,
        mode: str,
        *,
        presets: Optional[Sequence[str]] = None,
        hosts: Optional[Sequence[str]] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Stores the caller's default for a service: what their new boxes get when they name no
        network. Never beyond their ceiling; their own sign-in only (an API key or an agent is
        refused ``person_required``)."""
        body = document(mode, presets=presets, hosts=hosts)
        return self._t.request("PUT", f"/api/v1/me/network-defaults/{_service(service)}", region=region, json_body=body) or {}

    def clear(self, service: str, *, region: Optional[str] = None) -> None:
        """Removes the caller's default for a service."""
        self._t.request("DELETE", f"/api/v1/me/network-defaults/{_service(service)}", region=region)


class NetworkSettings:
    """The organization's levels (administrators)."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def get(self, *, region: Optional[str] = None) -> Raw:
        """Every level row of the organization, with presets and the plan and region ceilings."""
        return self._t.request("GET", "/api/v1/network/settings", region=region) or {}

    def set(
        self,
        level: str,
        mode: str,
        *,
        scope: Optional[str] = None,
        kind: str = "restrict",
        presets: Optional[Sequence[str]] = None,
        hosts: Optional[Sequence[str]] = None,
        new_box_default: Optional[str] = None,
        box_open_reverify: Optional[bool] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Writes a level (``scope``: the service, project, team or user ID; none for org).
        Widening needs a person in their own session who re-verifies (403 ``elevation_required``);
        API keys and agents are refused ``person_required``. ``kind`` (project and team levels
        only) is restrict or grant."""
        path = _level_path(level, scope)
        doc = document(mode, presets=presets, hosts=hosts, new_box_default=new_box_default, box_open_reverify=box_open_reverify)
        body: Raw = {"kind": kind, "document": doc} if level in ("project", "team") else doc
        return self._t.request("PUT", path, region=region, json_body=body) or {}

    def clear(self, level: str, *, scope: Optional[str] = None, region: Optional[str] = None) -> None:
        """Removes a level (removing a narrowing row widens: re-verified)."""
        self._t.request("DELETE", _level_path(level, scope), region=region)


class Network:
    """The Network service, as the signed-in caller."""

    def __init__(self, t: Transport) -> None:
        self._t = t
        self.defaults = NetworkDefaults(t)
        self.settings = NetworkSettings(t)

    def overview(self, *, region: Optional[str] = None) -> Raw:
        """The organization's network at a glance: plan and region, levels, enterprise rules,
        private networks, agent hosts and traffic."""
        return self._t.request("GET", "/api/v1/network/overview", region=region) or {}

    def effective(
        self, *, service: Optional[str] = None, user: Optional[str] = None, project: Optional[str] = None, region: Optional[str] = None
    ) -> Raw:
        """The ceiling and default of the caller (or ``user``: sandboxes:read, audited) for a
        service, with where each part came from."""
        q = {k: v for k, v in (("service", service), ("user", user), ("project", project)) if v}
        return self._t.request("GET", "/api/v1/network/effective", region=region, query=q) or {}

    def check(
        self,
        host: str,
        port: Optional[int] = None,
        *,
        service: Optional[str] = None,
        user: Optional[str] = None,
        project: Optional[str] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Could a box of the caller (or ``user``) for a service reach host:port (443 when left
        out), and what limits it when not."""
        body: Raw = {"host": host}
        if port is not None:
            body["port"] = port
        q = {k: v for k, v in (("service", service), ("user", user), ("project", project)) if v}
        return self._t.request("POST", "/api/v1/network/check", region=region, query=q, json_body=body) or {}

    def presets(self, *, region: Optional[str] = None) -> Raw:
        """Presets (named host groups) with their hosts and version."""
        return self._t.request("GET", "/api/v1/network/presets", region=region) or {}

    def box(self, kind: str, box_id: str, *, region: Optional[str] = None) -> Raw:
        """What a box can reach and why: its rules with the level each came from, the hosts
        agents added, enterprise matches, what levels above it removed, whether it is applied."""
        return self._t.request("GET", f"/api/v1/network/boxes/{_kind(kind)}/{_seg(box_id)}", region=region) or {}

    def box_check(self, kind: str, box_id: str, host: str, port: Optional[int] = None, *, region: Optional[str] = None) -> Raw:
        """Whether a box may reach host:port (443 when left out): ``decision`` allow or deny,
        with the deciding ``rule`` and ``level``."""
        body: Raw = {"host": host}
        if port is not None:
            body["port"] = port
        return (
            self._t.request("POST", f"/api/v1/network/boxes/{_kind(kind)}/{_seg(box_id)}/check", region=region, json_body=body) or {}
        )

    def agent_hosts(
        self,
        *,
        box_kind: Optional[str] = None,
        box_id: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Hosts agents added to boxes: the caller's own boxes; every box for sandboxes:read
        administrators."""
        q = _list_query(box_kind, box_id, cursor, limit)
        return self._t.request("GET", "/api/v1/network/agent-hosts", region=region, query=q) or {}

    def traffic(
        self,
        *,
        group_by: Optional[str] = None,
        start: Optional[str] = None,
        end: Optional[str] = None,
        box_kind: Optional[str] = None,
        box_id: Optional[str] = None,
        cursor: Optional[str] = None,
        limit: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Bytes out and in per box, host or day (``available`` false until egress metering).
        ``start`` and ``end`` are the server's ``from`` and ``to`` (Python reserves ``from``):
        dates, ``YYYY-MM-DD`` only."""
        q = _list_query(box_kind, box_id, cursor, limit, group_by=group_by, **{"from": start, "to": end})
        return self._t.request("GET", "/api/v1/network/traffic", region=region, query=q) or {}

    def people(
        self, *, q: Optional[str] = None, cursor: Optional[str] = None, limit: Optional[int] = None, region: Optional[str] = None
    ) -> Raw:
        """People a person or team level narrows (sandboxes:read; audited: it names people)."""
        query = _list_query(None, None, cursor, limit, q=q)
        return self._t.request("GET", "/api/v1/network/people", region=region, query=query) or {}

    def set_workspace(
        self,
        workspace_id: str,
        network: str,
        *,
        hosts: Optional[Sequence[str]] = None,
        presets: Optional[Sequence[str]] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Sets a workspace's network: ``default`` (the person's own default), ``none``,
        ``allowlist`` with hosts or presets, or ``open_web``. Beyond the person's own default the
        person re-verifies in their own session (403 ``elevation_required`` otherwise)."""
        body: Raw = {"network": network}
        if hosts:
            body["hosts"] = list(hosts)
        if presets:
            body["presets"] = list(presets)
        path = f"/api/v1/orgs/{seg(self._t.require_org())}/workspaces/{_seg(workspace_id)}/network"
        return self._t.request("PUT", path, region=region, json_body=body) or {}

    def open_workspace(self, workspace_id: str, *, region: Optional[str] = None) -> Raw:
        """Sets a workspace to its person's own default network."""
        return self.set_workspace(workspace_id, "default", region=region)

    def close_workspace(self, workspace_id: str, *, region: Optional[str] = None) -> Raw:
        """Takes a workspace's network away."""
        return self.set_workspace(workspace_id, "none", region=region)
