# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The organization's and its projects' egress policy (Sandscale Enterprise)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Sequence
from urllib.parse import quote

from ._transport import Transport

_BASE = "/api/v1/sandbox/policy/egress"


@dataclass
class EgressRule:
    """One rule. Deny always wins, then any matching allow.

    ``kind`` is ``host`` (an exact name or ``*.`` and a suffix) or ``cidr`` (a public range);
    empty ``ports`` mean 80 and 443 for allow, every port for deny."""

    action: str
    kind: str
    value: str
    ports: list[int] = field(default_factory=list)
    comment: str = ""

    @classmethod
    def from_raw(cls, r: dict[str, Any]) -> "EgressRule":
        return cls(action=r["action"], kind=r["kind"], value=r["value"], ports=list(r.get("ports") or []), comment=r.get("comment") or "")

    def to_raw(self) -> dict[str, Any]:
        out: dict[str, Any] = {"action": self.action, "kind": self.kind, "value": self.value}
        if self.ports:
            out["ports"] = list(self.ports)
        if self.comment:
            out["comment"] = self.comment
        return out


@dataclass
class EgressPush:
    """What a change did to running sandboxes."""

    updated: int = 0
    paused: int = 0
    stopped: int = 0
    restart_needed: int = 0


@dataclass
class EgressPolicy:
    mode: str
    presets: list[str]
    rules: list[EgressRule]
    apply_sandboxes: bool
    apply_workspaces: bool
    revision: int
    updated_at: Optional[str] = None
    running_sandboxes: Optional[EgressPush] = None


@dataclass
class ProjectEgressPolicy:
    project_id: str
    presets: list[str]
    rules: list[EgressRule]
    #: The project's allow rules the organization's policy no longer covers.
    inert_rules: list[EgressRule]
    revision: int
    updated_at: Optional[str] = None
    running_sandboxes: Optional[EgressPush] = None


@dataclass
class EffectiveEgress:
    mode: str
    rules: list[EgressRule]
    revision: int
    project_id: Optional[str] = None


def _rules(v: Any) -> list[EgressRule]:
    return [EgressRule.from_raw(r) for r in (v or [])]


def _push(v: Any) -> Optional[EgressPush]:
    if not isinstance(v, dict):
        return None
    return EgressPush(updated=v.get("updated", 0), paused=v.get("paused", 0), stopped=v.get("stopped", 0), restart_needed=v.get("restart_needed", 0))


def _raw_rules(rules: Optional[Sequence[EgressRule | dict[str, Any]]]) -> list[dict[str, Any]]:
    return [r.to_raw() if isinstance(r, EgressRule) else dict(r) for r in (rules or [])]


class Egress:
    """The egress policy: allow and deny rules on host names, public address ranges and ports, the
    registry presets and the mode (off, observe, enforce). The server decides every rule, the ceiling
    a project cannot widen and whether a change needs a re-verification (``elevation``); an API key
    may only tighten the policy."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def get(self) -> EgressPolicy:
        return self._policy(self._t.request("GET", _BASE))

    def set(
        self,
        *,
        mode: str,
        presets: Optional[Sequence[str]] = None,
        rules: Optional[Sequence[EgressRule | dict[str, Any]]] = None,
        apply_sandboxes: Optional[bool] = None,
        apply_workspaces: Optional[bool] = None,
        revision: Optional[int] = None,
        elevation: Optional[str] = None,
    ) -> EgressPolicy:
        """Replaces the organization's policy. ``revision``, when given, must be the stored one."""
        body: dict[str, Any] = {"mode": mode, "presets": list(presets or []), "rules": _raw_rules(rules)}
        if apply_sandboxes is not None or apply_workspaces is not None:
            # Workspaces are covered only when asked for; Keystone refuses that until they are enforced.
            body["apply_to"] = {"sandboxes": apply_sandboxes is not False, "workspaces": bool(apply_workspaces)}
        if revision is not None:
            body["revision"] = revision
        return self._policy(self._t.request("PUT", _BASE, json_body=body, elevation=elevation))

    def project(self, project_id: str) -> ProjectEgressPolicy:
        return self._project(self._t.request("GET", f"{_BASE}/projects/{quote(project_id, safe='')}"))

    def set_project(
        self,
        project_id: str,
        *,
        presets: Optional[Sequence[str]] = None,
        rules: Optional[Sequence[EgressRule | dict[str, Any]]] = None,
        revision: Optional[int] = None,
        elevation: Optional[str] = None,
    ) -> ProjectEgressPolicy:
        """Replaces a project's policy: deny rules of its own, allow rules only inside the organization's."""
        body: dict[str, Any] = {"presets": list(presets or []), "rules": _raw_rules(rules)}
        if revision is not None:
            body["revision"] = revision
        return self._project(self._t.request("PUT", f"{_BASE}/projects/{quote(project_id, safe='')}", json_body=body, elevation=elevation))

    def effective(self, project_id: Optional[str] = None) -> EffectiveEgress:
        """The rules a box of ``project_id`` (None: no project) runs with."""
        raw = self._t.request("GET", f"{_BASE}/effective", query={"project_id": project_id})
        return EffectiveEgress(mode=raw.get("mode", "off"), rules=_rules(raw.get("rules")), revision=raw.get("revision", 0), project_id=raw.get("project_id"))

    @staticmethod
    def _policy(raw: dict[str, Any]) -> EgressPolicy:
        apply = raw.get("apply_to") or {}
        return EgressPolicy(mode=raw.get("mode", "off"), presets=list(raw.get("presets") or []), rules=_rules(raw.get("rules")),
                            apply_sandboxes=bool(apply.get("sandboxes")), apply_workspaces=bool(apply.get("workspaces")),
                            revision=raw.get("revision", 0), updated_at=raw.get("updated_at"), running_sandboxes=_push(raw.get("running_sandboxes")))

    @staticmethod
    def _project(raw: dict[str, Any]) -> ProjectEgressPolicy:
        return ProjectEgressPolicy(project_id=raw.get("project_id", ""), presets=list(raw.get("presets") or []), rules=_rules(raw.get("rules")),
                                   inert_rules=_rules(raw.get("inert_rules")), revision=raw.get("revision", 0), updated_at=raw.get("updated_at"),
                                   running_sandboxes=_push(raw.get("running_sandboxes")))
