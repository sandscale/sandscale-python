# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""What the caller can do here now: ``Sandscale.capabilities()``."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ._transport import Transport
from .errors import SandscaleError

Raw = Dict[str, Any]


@dataclass
class Plan:
    code: str
    name: Optional[str] = None
    upgradable: Optional[bool] = None


@dataclass
class Limits:
    max_vcpu_per_box: Optional[int] = None
    max_mem_mb: Optional[int] = None
    max_concurrent_boxes: Optional[int] = None
    running_boxes: Optional[int] = None
    max_ttl_seconds: Optional[int] = None
    default_ttl_seconds: Optional[int] = None
    default_vcpu: Optional[int] = None
    default_mem_mb: Optional[int] = None
    #: The network modes ``create`` accepts now.
    network: List[str] = field(default_factory=list)
    #: Modes that exist but are not available, with the reason.
    network_unavailable: Dict[str, str] = field(default_factory=dict)


@dataclass
class TemplateOption:
    id: str
    startable: bool
    contains: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class RegionOption:
    id: str
    status: Optional[str] = None


@dataclass
class UsageBalance:
    """The vCPU-hour balance. ``resets_at`` is the end of the window the server counts in (never computed
    here). ``available`` is False, with ``code`` and ``reason``, when the caller may not read it."""

    available: bool
    vcpu_hours_used: Optional[float] = None
    #: A number, or ``"unlimited"`` when the plan has no cap.
    vcpu_hours_included: Any = None
    vcpu_hours_remaining: Optional[float] = None
    resets_at: Optional[str] = None
    window_start: Optional[str] = None
    month: Optional[str] = None
    daily_cap_reached: bool = False
    retry_at: Optional[str] = None
    code: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class Capabilities:
    plan: Plan
    limits: Limits
    templates: List[TemplateOption]
    features: Dict[str, bool]
    regions: List[RegionOption]
    usage: UsageBalance
    #: Set when no sandbox can start now whatever is chosen: ``{"code": ..., "reason": ...}``.
    cannot_start: Optional[Dict[str, str]] = None


def _num(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    return int(v) if isinstance(v, float) and v.is_integer() else None


def _str(v: Any) -> Optional[str]:
    return v if isinstance(v, str) and v != "" else None


def _obj(v: Any) -> Raw:
    return v if isinstance(v, dict) else {}


def _list(v: Any) -> List[Raw]:
    return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []


def capabilities(t: Transport, region: Optional[str] = None) -> Capabilities:
    """Reads launch options, quota, usage and regions and returns one answer. Usage needs billing:read and the
    region list may be down: each is reported as missing instead of failing the call."""
    opts = t.request("GET", "/api/v1/sandbox/launch-options", region=region) or {}
    quota = t.request("GET", "/api/v1/sandbox/quota", region=region) or {}
    try:
        usage = _usage(t.request("GET", "/api/v1/sandscale/usage", region=region) or {})
    except SandscaleError as e:
        usage = UsageBalance(available=False, code=e.code or "unavailable", reason=e.message or "the usage could not be read")
    try:
        regions_raw = t.request("GET", "/api/v1/regions", region=region) or {}
    except SandscaleError:
        regions_raw = {}
    size, ttl = _obj(opts.get("size")), _obj(opts.get("ttl"))
    limits = Limits(
        max_vcpu_per_box=_num(size.get("max_cpu")),
        max_mem_mb=_num(size.get("max_mem_mb")),
        max_concurrent_boxes=_num(quota.get("max_instances")),
        running_boxes=_num(quota.get("active_instances")),
        max_ttl_seconds=_num(ttl.get("max_seconds")),
        default_ttl_seconds=_num(ttl.get("default_seconds")),
        default_vcpu=_num(size.get("default_cpu")),
        default_mem_mb=_num(size.get("default_mem_mb")),
    )
    for o in _list(_obj(opts.get("network")).get("options")):
        value = _str(o.get("value"))
        if not value:
            continue
        if o.get("available") is True:
            limits.network.append(value)
        else:
            limits.network_unavailable[value] = _str(o.get("reason")) or "not available"
    out = Capabilities(
        plan=Plan(code=_str(quota.get("plan")) or "", name=_str(quota.get("plan_name")),
                  upgradable=quota.get("plan_upgradable") if isinstance(quota.get("plan_upgradable"), bool) else None),
        limits=limits,
        templates=[
            TemplateOption(id=str(t_.get("id") or ""), startable=t_.get("startable") is True,
                           contains=_str(t_.get("description")), reason=_str(t_.get("reason")))
            for t_ in _list(opts.get("templates"))
        ],
        features={k: _obj(v).get("available") is True for k, v in _obj(opts.get("features")).items()},
        regions=[
            RegionOption(id=_str(r.get("id")) or _str(r.get("region")) or _str(r.get("name")) or "", status=_str(r.get("status")))
            for r in _list(_obj(regions_raw).get("regions"))
        ],
        usage=usage,
    )
    out.regions = [r for r in out.regions if r.id]
    if opts.get("can_start") is False:
        r = _obj(opts.get("refusal"))
        out.cannot_start = {"code": _str(r.get("code")) or "", "reason": _str(r.get("message")) or ""}
    return out


def _usage(u: Raw) -> UsageBalance:
    included = _num(_obj(u.get("limits")).get("vcpu_seconds"))
    used = _num(u.get("vcpu_seconds_used")) or 0
    left = _num(u.get("vcpu_seconds_left"))
    period, daily = _obj(u.get("period")), _obj(u.get("daily"))
    capped = included is not None and included >= 0
    out = UsageBalance(
        available=True,
        vcpu_hours_used=used / 3600,
        vcpu_hours_included=included / 3600 if included is not None and included >= 0 else "unlimited",
        vcpu_hours_remaining=left / 3600 if capped and left is not None and left >= 0 else None,
        resets_at=_str(period.get("resets_at")),
        window_start=_str(period.get("starts_at")),
        month=_str(u.get("month")),
    )
    if daily.get("at_cap") is True:
        out.daily_cap_reached = True
        out.retry_at = _str(daily.get("retry_at"))
    return out
