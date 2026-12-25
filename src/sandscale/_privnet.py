# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Private networks between sandboxes: a sandbox that joins reaches the services other members
offer by name, inside one worker. The server decides who may join, which network and what each box
reaches; the SDK only carries the answer."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from ._transport import Transport, seg

Raw = Dict[str, Any]


def _date(v: Any) -> Optional[datetime]:
    if isinstance(v, str) and v:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    return None


def _str(v: Any) -> str:
    return v if isinstance(v, str) else ""


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _list(v: Any) -> List[Raw]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


@dataclass(kw_only=True)
class PrivateService:
    """One service a sandbox offers on its private network: a name and the port it listens on."""

    name: str
    port: int

    @classmethod
    def from_raw(cls, raw: Raw) -> "PrivateService":
        return cls(name=_str(raw.get("name")), port=_int(raw.get("port")))


def service_body(services: Sequence[Union[PrivateService, Mapping[str, Any]]]) -> List[Raw]:
    out: List[Raw] = []
    for s in services:
        if isinstance(s, PrivateService):
            out.append({"name": s.name, "port": s.port})
        else:
            out.append({"name": s["name"], "port": s["port"]})
    return out


@dataclass(kw_only=True)
class PrivateNetworkMembership:
    """A sandbox's membership after a join or a leave; ``network_id`` is None when it is in none."""

    sandbox_id: str
    network_id: Optional[str] = None
    scope: Optional[str] = None
    joined_at: Optional[datetime] = None
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "PrivateNetworkMembership":
        return cls(
            sandbox_id=_str(raw.get("sandbox_id")),
            network_id=_str(raw.get("network_id")) or None,
            scope=_str(raw.get("scope")) or None,
            joined_at=_date(raw.get("joined_at")),
            region=region,
        )


@dataclass(kw_only=True)
class PrivateServiceRef:
    """A service another member offers that this sandbox reaches, at a loopback address and port."""

    names: List[str]
    address: str
    port: int
    sandbox_id: str


@dataclass(kw_only=True)
class PrivateServices:
    """What a sandbox offers and what it reaches."""

    sandbox_id: str
    network_id: Optional[str] = None
    services: List[PrivateService] = field(default_factory=list)
    reaches: List[PrivateServiceRef] = field(default_factory=list)
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "PrivateServices":
        return cls(
            sandbox_id=_str(raw.get("sandbox_id")),
            network_id=_str(raw.get("network_id")) or None,
            services=[PrivateService.from_raw(s) for s in _list(raw.get("services"))],
            reaches=[
                PrivateServiceRef(
                    names=[n for n in r.get("names") or [] if isinstance(n, str)],
                    address=_str(r.get("address")),
                    port=_int(r.get("port")),
                    sandbox_id=_str(r.get("sandbox_id")),
                )
                for r in _list(raw.get("reaches"))
            ],
            region=region,
        )


@dataclass(kw_only=True)
class PrivateNetworkMember:
    """One member of a private network, with today's traffic (UTC) across workers."""

    sandbox_id: str
    status: str = ""
    name: Optional[str] = None
    user_id: Optional[str] = None
    joined_at: Optional[datetime] = None
    services: List[PrivateService] = field(default_factory=list)
    bytes_in_today: int = 0
    bytes_out_today: int = 0


@dataclass(kw_only=True)
class PrivateNetwork:
    """A private network: its members, and whether an administrator closed it."""

    network_id: str
    scope: str = ""
    killed: bool = False
    members: List[PrivateNetworkMember] = field(default_factory=list)
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "PrivateNetwork":
        return cls(
            network_id=_str(raw.get("network_id")),
            scope=_str(raw.get("scope")),
            killed=raw.get("killed") is True,
            members=[
                PrivateNetworkMember(
                    sandbox_id=_str(m.get("sandbox_id")),
                    status=_str(m.get("status")),
                    name=_str(m.get("name")) or None,
                    user_id=_str(m.get("user_id")) or None,
                    joined_at=_date(m.get("joined_at")),
                    services=[PrivateService.from_raw(s) for s in _list(m.get("services"))],
                    bytes_in_today=_int(m.get("bytes_in_today")),
                    bytes_out_today=_int(m.get("bytes_out_today")),
                )
                for m in _list(raw.get("members"))
            ],
            region=region,
        )


@dataclass(kw_only=True)
class PrivateNetworkList:
    """The private networks you see, and whether an administrator closed all of them."""

    organization_killed: bool = False
    networks: List[PrivateNetwork] = field(default_factory=list)
    region: Optional[str] = None


@dataclass(kw_only=True)
class PrivateNetworkPolicy:
    """The organization's private network setting (off by default; an administrator changes it,
    re-verified). ``plan_scope`` is the widest mode the plan offers; ``available`` is False when
    the deployment has private networks turned off."""

    mode: str = "off"
    wider_peers: bool = False
    projects: Dict[str, str] = field(default_factory=dict)
    plan_scope: str = ""
    available: bool = False
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "PrivateNetworkPolicy":
        raw_projects = raw.get("projects")
        projects = raw_projects if isinstance(raw_projects, dict) else {}
        return cls(
            mode=_str(raw.get("mode")) or "off",
            wider_peers=raw.get("wider_peers") is True,
            projects={k: v for k, v in projects.items() if isinstance(v, str)},
            plan_scope=_str(raw.get("plan_scope")),
            available=raw.get("available") is True,
            region=region,
        )


class PrivateNetworks:
    """The private networks you see, an administrator's kill and lift, and the organization's
    setting. Join, leave and services are per sandbox (``sandboxes.join_private_network``,
    ``leave_private_network``, ``services``, ``set_services``). Kill, lift and turning the setting
    on or widening it ask the person to confirm it is them; an agent gets ``agent_admin_refused``
    and an API key ``person_required``."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def list(self, *, region: Optional[str] = None) -> PrivateNetworkList:
        raw = self._t.request("GET", "/api/v1/sandbox/private-networks", region=region)
        r = self._t.region_of(region)
        return PrivateNetworkList(
            organization_killed=raw.get("organization_killed") is True,
            networks=[PrivateNetwork.from_raw(n, r) for n in _list(raw.get("networks"))],
            region=r,
        )

    def get(self, network_id: str, *, region: Optional[str] = None) -> PrivateNetwork:
        raw = self._t.request("GET", f"/api/v1/sandbox/private-networks/{seg(network_id)}", region=region)
        return PrivateNetwork.from_raw(raw, self._t.region_of(region))

    def kill(self, network_id: str, *, reason: Optional[str] = None, region: Optional[str] = None) -> None:
        """Closes one network: its sandboxes leave it and none joins until it is lifted."""
        self._t.request(
            "POST",
            f"/api/v1/sandbox/private-networks/{seg(network_id)}/kill",
            region=region,
            json_body={"reason": reason} if reason else {},
        )

    def lift(self, network_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/sandbox/private-networks/{seg(network_id)}/kill", region=region)

    def kill_all(self, *, reason: Optional[str] = None, region: Optional[str] = None) -> None:
        """Closes every private network of the organization."""
        self._t.request("POST", "/api/v1/sandbox/private-networks:kill-all", region=region, json_body={"reason": reason} if reason else {})

    def lift_all(self, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", "/api/v1/sandbox/private-networks:kill-all", region=region)

    def get_policy(self, *, region: Optional[str] = None) -> PrivateNetworkPolicy:
        raw = self._t.request("GET", "/api/v1/sandbox/policy/private-network", region=region)
        return PrivateNetworkPolicy.from_raw(raw, self._t.region_of(region))

    def set_policy(
        self,
        mode: str,
        *,
        wider_peers: bool = False,
        projects: Optional[Mapping[str, str]] = None,
        region: Optional[str] = None,
    ) -> PrivateNetworkPolicy:
        """Replaces the whole setting (read it first to change one member)."""
        body: Raw = {"mode": mode, "wider_peers": wider_peers, "projects": dict(projects or {})}
        raw = self._t.request("PUT", "/api/v1/sandbox/policy/private-network", region=region, json_body=body)
        return PrivateNetworkPolicy.from_raw(raw, self._t.region_of(region))
