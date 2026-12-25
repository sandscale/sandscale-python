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
    #: What the plan allows one box, before this region's hosts (max_vcpu_per_box is the lower).
    plan_max_vcpu_per_box: Optional[int] = None
    plan_max_mem_mb: Optional[int] = None
    #: The largest box a host of this region takes now (None when no worker reports one).
    region_max_vcpu_per_box: Optional[int] = None
    region_max_mem_mb: Optional[int] = None
    size_region: Optional[str] = None
    #: Set when the region, not the plan, bounds the size: both numbers and why.
    size_note: Optional[str] = None
    #: The network modes ``create`` accepts now.
    network: List[str] = field(default_factory=list)
    #: Modes that exist but are not available, with the reason.
    network_unavailable: Dict[str, str] = field(default_factory=dict)
    #: Open web for the organization now (Sandscale): offered or why not, and each box's limits.
    open_web: Optional["OpenWeb"] = None


@dataclass
class OpenWeb:
    """Open web (``network="open_web"``) as the server reports it in the launch options."""
    offered: bool
    #: Why not: open_web_not_offered, network_not_in_plan, open_web_disabled (Sandscale), open_web_off_by_organization, open_web_account_standing, egress_monthly_cap_reached or egress_daily_cap_reached.
    reason: Optional[str] = None
    #: cell or organization, when a Sandscale kill switch holds it off.
    kill_switch: Optional[str] = None
    mbps: Optional[int] = None
    max_connections: Optional[int] = None
    new_connections_per_second: Optional[float] = None
    #: The organization's open web bytes of the UTC day (both directions) and its cap.
    daily_cap_bytes: Optional[int] = None
    used_bytes_today: Optional[int] = None
    resets_at: Optional[str] = None
    ports: List[int] = field(default_factory=list)
    mail_ports_blocked: List[int] = field(default_factory=list)
    #: The organization's own switch: "on", or "off" when an administrator turned open web off.
    organization_switch: Optional[str] = None
    #: suspended, trust_limited, payment_restricted or compute_paused (with open_web_account_standing).
    standing: Optional[str] = None
    #: What open web needs, in the server's words.
    requirements: List[str] = field(default_factory=list)
    #: The organization's open web bytes of the calendar month (UTC) and its cap.
    monthly_cap_bytes: Optional[int] = None
    used_bytes_this_month: Optional[int] = None
    month_resets_at: Optional[str] = None


@dataclass
class TemplateOption:
    id: str
    startable: bool
    contains: Optional[str] = None
    reason: Optional[str] = None
    # The least memory the template runs in (builtin:desktop 2048, builtin:browser 1024); a start below it is refused.
    min_mem_mb: Optional[int] = None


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
class WorkstationAllowance:
    """The plan's workstation limits and how many the organization has (the create form's own answer).
    ``available`` is False, with ``code`` and ``reason``, when the caller may not read them."""

    available: bool
    used: Optional[int] = None
    #: A number, or ``"unlimited"`` when the plan has no count.
    max: Any = None
    max_vcpu: Optional[int] = None
    #: The disk a sleeping workstation keeps, GB.
    disk_gb: Optional[int] = None
    max_awake_hours: Optional[int] = None
    max_idle_minutes: Optional[int] = None
    can_create: bool = False
    #: Set when a create would be refused now: ``{"code": ..., "reason": ...}``.
    cannot_create: Optional[Dict[str, str]] = None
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
    workstations: Optional[WorkstationAllowance] = None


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
    """Reads launch options, quota, usage, regions and the workstation options and returns one answer. Usage
    needs billing:read and the region list or workstations may be unavailable: each is reported as missing
    instead of failing the call."""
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
    try:
        workstations = _workstations(t.request("GET", "/api/v1/workstations/launch-options", region=region) or {})
    except SandscaleError as e:
        workstations = WorkstationAllowance(available=False, code=e.code or "unavailable",
                                            reason=e.message or "the workstation limits could not be read")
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
        plan_max_vcpu_per_box=_num(size.get("plan_max_cpu")),
        plan_max_mem_mb=_num(size.get("plan_max_mem_mb")),
        region_max_vcpu_per_box=_num(size.get("region_max_cpu")),
        region_max_mem_mb=_num(size.get("region_max_mem_mb")),
        size_region=_str(size.get("region")),
        size_note=_str(size.get("region_note")),
    )
    limits.open_web = open_web_of(_obj(opts.get("network")))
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
                           contains=_str(t_.get("description")), reason=_str(t_.get("reason")),
                           min_mem_mb=_num(t_.get("min_mem_mb")))
            for t_ in _list(opts.get("templates"))
        ],
        features={k: _obj(v).get("available") is True for k, v in _obj(opts.get("features")).items()},
        regions=[
            RegionOption(id=_str(r.get("id")) or _str(r.get("region")) or _str(r.get("name")) or "", status=_str(r.get("status")))
            for r in _list(_obj(regions_raw).get("regions"))
        ],
        usage=usage,
        workstations=workstations,
    )
    out.regions = [r for r in out.regions if r.id]
    if opts.get("can_start") is False:
        r = _obj(opts.get("refusal"))
        out.cannot_start = {"code": _str(r.get("code")) or "", "reason": _str(r.get("message")) or ""}
    return out


def _workstations(o: Raw) -> WorkstationAllowance:
    lim = _obj(o.get("limits"))
    count = _num(lim.get("max_workstations"))
    out = WorkstationAllowance(
        available=True,
        used=_num(lim.get("used")) or 0,
        max="unlimited" if count is not None and count < 0 else count,
        max_vcpu=_num(lim.get("max_vcpu")),
        disk_gb=_num(lim.get("disk_gb")),
        max_awake_hours=_num(lim.get("max_awake_hours")),
        max_idle_minutes=_num(lim.get("max_idle_minutes")),
        can_create=o.get("can_create") is True,
    )
    r = _obj(o.get("refusal"))
    if not out.can_create and _str(r.get("code")):
        out.cannot_create = {"code": _str(r.get("code")) or "", "reason": _str(r.get("message")) or ""}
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


def open_web_of(network: Raw) -> Optional[OpenWeb]:
    """The launch options' network.open_web, or None when the server reports none (Keystone)."""
    ow = network.get("open_web")
    if not isinstance(ow, dict):
        return None
    limits, usage = _obj(ow.get("limits")), _obj(ow.get("usage"))
    def ints(v: Any) -> list[int]:
        return [x for x in v if isinstance(x, int) and not isinstance(x, bool)] if isinstance(v, list) else []

    rate = limits.get("new_connections_per_second")
    cap = _num(limits.get("daily_cap_bytes"))
    return OpenWeb(
        offered=ow.get("offered") is True,
        reason=_str(ow.get("reason")),
        kill_switch=_str(ow.get("kill_switch")),
        mbps=_num(limits.get("mbps")),
        max_connections=_num(limits.get("max_connections")),
        new_connections_per_second=float(rate) if isinstance(rate, (int, float)) and not isinstance(rate, bool) else None,
        daily_cap_bytes=cap if cap is not None else _num(usage.get("cap_bytes")),
        used_bytes_today=_num(usage.get("reserved_bytes")),
        resets_at=_str(usage.get("reset_at")),
        ports=ints(ow.get("ports")),
        mail_ports_blocked=ints(ow.get("mail_ports_blocked")),
        organization_switch=_str(ow.get("organization_switch")),
        standing=_str(ow.get("standing")),
        requirements=[x for x in ow.get("requirements") or [] if isinstance(x, str)] if isinstance(ow.get("requirements"), list) else [],
        monthly_cap_bytes=_num(usage.get("month_cap_bytes")),
        used_bytes_this_month=_num(usage.get("month_used_bytes")),
        month_resets_at=_str(usage.get("month_reset_at")),
    )
