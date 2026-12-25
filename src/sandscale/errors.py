# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Typed errors.

Every error for an answer of the Sandscale API is a :class:`SandscaleError` carrying the
server's own ``code`` and ``message``. The subclasses only sort those answers so callers can
catch a family (limits, entitlement, region, kill switch); the server decides every refusal,
the SDK never refuses a call on its own.
"""

from __future__ import annotations

import email.utils
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional


class ConfigurationError(Exception):
    """Raised before any call when the client cannot be configured safely."""


class SandscaleError(Exception):
    """An answer of the Sandscale API that is not a success."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        request_id: Optional[str] = None,
        details: Any = None,
        region: Optional[str] = None,
        region_url: Optional[str] = None,
        retry_after: float = 0.0,
    ) -> None:
        super().__init__(message)
        #: HTTP status of the answer (0 when no answer was received).
        self.status = status
        #: The server's error code, e.g. ``quota_exceeded``, ``kill_switch_engaged``.
        self.code = code
        self.message = message
        #: The server's request id; quote it when you contact support.
        self.request_id = request_id
        #: Structured details the server sent (``error.detail`` or ``error.details``).
        self.details = details
        #: The region the server names in the answer (``wrong_region`` answers carry it).
        self.region = region
        #: The API origin of that region (``region_url`` of a ``wrong_region`` answer), when sent.
        self.region_url = region_url
        #: Seconds the server asked to wait (Retry-After); 0 when it did not say.
        self.retry_after = retry_after

    def __repr__(self) -> str:
        return f"{type(self).__name__}(status={self.status}, code={self.code!r}, message={self.message!r})"


class InvalidRequestError(SandscaleError):
    """400, 413 or 422: the request was refused as invalid."""


class AuthenticationError(SandscaleError):
    """401: the API key or token is missing, expired, revoked or of another region."""


class PermissionDeniedError(SandscaleError):
    """403: the caller may not do this (role, policy, host access rules)."""


class NotFoundError(SandscaleError):
    """404: not found, or not visible to the caller."""


class ConflictError(SandscaleError):
    """409: the resource is not in a state that allows the call (paused, ended, busy)."""


@dataclass(frozen=True)
class LimitInfo:
    """What a 402 limit answer names in its details: the plan, which limit refused and, when the
    server sent them, the value in use and the largest the plan allows (``max_*``)."""

    plan: Optional[str] = None
    limit: Optional[str] = None
    used: Optional[int] = None
    max: Optional[int] = None


@dataclass(frozen=True)
class PlanRefusal:
    """What a ``feature_not_in_plan`` answer names: the feature, the lowest plan that includes it
    and the sentences the server wrote for the customer. Every field is the server's, as sent."""

    #: The price book feature, e.g. ``sandscale.sso``.
    feature: Optional[str] = None
    #: The feature's name, e.g. ``Single sign-on``.
    feature_title: Optional[str] = None
    #: What the feature gives, one sentence.
    gives: Optional[str] = None
    #: The lowest plan that includes it, e.g. ``team``.
    plan: Optional[str] = None
    #: How the customer reads that plan, e.g. ``Team``.
    plan_name: Optional[str] = None


class LimitExceededError(SandscaleError):
    """A plan, quota or usage limit refused the call (402, or a quota or limit code)."""

    #: The plan and limit the answer names (402 limit codes), as sent; empty when it named none.
    limit_info: LimitInfo = LimitInfo()


def _when(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _n(value: Any) -> Optional[int]:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


@dataclass(frozen=True)
class FairUseLimit:
    """The ledger's refusal as the server sent it (``limit`` in the answer of a refused start)."""

    #: ``daily_vcpu_hours``, ``vcpu_hours``, ``free_plan``, ``ramp_boxes``, ``ramp_daily_vcpu_hours`` or ``ramp_leases`` (a build host lease).
    limit: Optional[str] = None
    plan: Optional[str] = None
    allowed: Optional[int] = None
    used: Optional[int] = None
    allowed_vcpu_seconds: Optional[int] = None
    used_vcpu_seconds: Optional[int] = None
    #: When the rolling 24-hour cap next has room.
    retry_at: Optional[datetime] = None
    #: When the Free allowance renews (the organization's billing anniversary).
    resets_at: Optional[datetime] = None
    #: When the new-account ramp ends by itself.
    ramp_ends_at: Optional[datetime] = None
    #: What is offered to lift the new-account limit now: ``github_account`` only, a GitHub account
    #: older than ``lift_github_min_age_days`` linked by the person.
    lift: tuple[str, ...] = field(default_factory=tuple)
    #: How old the linked GitHub account must be, in days.
    lift_github_min_age_days: Optional[int] = None

    @classmethod
    def from_raw(cls, raw: Optional[Mapping[str, Any]]) -> "FairUseLimit":
        r = raw or {}
        lift = r.get("lift")
        return cls(
            limit=r["limit"] if isinstance(r.get("limit"), str) else None,
            plan=r["plan"] if isinstance(r.get("plan"), str) else None,
            allowed=_n(r.get("allowed")),
            used=_n(r.get("used")),
            allowed_vcpu_seconds=_n(r.get("allowed_vcpu_seconds")),
            used_vcpu_seconds=_n(r.get("used_vcpu_seconds")),
            retry_at=_when(r.get("retry_at")),
            resets_at=_when(r.get("resets_at")),
            ramp_ends_at=_when(r.get("ramp_ends_at")),
            lift=tuple(x for x in lift if isinstance(x, str)) if isinstance(lift, list) else (),
            lift_github_min_age_days=_n(r.get("lift_github_min_age_days")),
        )


class _FreeLimit(LimitExceededError):
    """Base of the Free fair-use refusals: ``fair_use`` is the ledger's refusal as sent."""

    def __init__(self, status: int, code: str, message: str, *, limit: Optional[Mapping[str, Any]] = None, **extra: Any) -> None:
        super().__init__(status, code, message, **extra)
        self.fair_use = FairUseLimit.from_raw(limit)


class FreeDailyLimitError(_FreeLimit):
    """429 ``free_daily_limit``: the Free plan's vCPU-hours of the last 24 hours are used. Running boxes are
    paused (nothing is deleted); starts and resumes work again at ``retry_at``."""

    @property
    def retry_at(self) -> Optional[datetime]:
        return self.fair_use.retry_at


class FreeMonthlyLimitError(_FreeLimit):
    """402 ``free_monthly_limit``: the Free allowance of this billing period is used; it renews at ``resets_at``."""

    @property
    def resets_at(self) -> Optional[datetime]:
        return self.fair_use.resets_at


class FreeNewAccountLimitError(_FreeLimit):
    """429 ``free_new_account_limit``: a new account's boxes, daily vCPU-hours or build host leases are capped. ``lift``
    names what lifts it now: linking a GitHub account older than ``fair_use.lift_github_min_age_days`` days, the only
    way offered; ``ramp_ends_at`` is when it ends by itself, ``retry_at`` is set for the daily cap."""

    @property
    def lift(self) -> tuple[str, ...]:
        return self.fair_use.lift

    @property
    def ramp_ends_at(self) -> Optional[datetime]:
        return self.fair_use.ramp_ends_at

    @property
    def retry_at(self) -> Optional[datetime]:
        return self.fair_use.retry_at


class RateLimitError(LimitExceededError):
    """429: too many requests; retry after ``retry_after`` seconds."""


class FreeAlreadyClaimedError(PermissionDeniedError):
    """403 ``free_already_claimed``: another organization of your login holds the Free plan."""


class AccountExistsError(ConflictError):
    """409 ``account_exists``: one person has one Sandscale login; sign in to your existing account. The
    server gives the same answer whichever of the address, a GitHub account or a card matched."""


class EntitlementError(SandscaleError):
    """The organization's plan does not include this, or payment is required."""

    #: For ``feature_not_in_plan``: the feature and the plan that includes it, as the server sent them.
    plan_refusal: PlanRefusal = PlanRefusal()


class RegionError(SandscaleError):
    """The call went to a region that cannot serve it (wrong region, region unavailable)."""


class KillSwitchError(SandscaleError):
    """A kill switch (the organization's or Sandscale's) stopped the call."""


class ServerError(SandscaleError):
    """5xx: the server could not answer the call."""

    @property
    def retryable(self) -> bool:
        """True when the same call may succeed a moment later (502, 503 and 504 answers)."""
        return self.status in (502, 503, 504)


class ServiceUnavailableError(ServerError):
    """503: the service cannot answer now and says so; retry after ``retry_after`` seconds."""


class SandboxWakingError(ServiceUnavailableError):
    """503 ``sandbox_waking``: the sandbox is resuming from a pause; retry after ``retry_after``."""


class ImageUpdatingError(ServiceUnavailableError):
    """503 ``image_updating``: Sandscale is updating the template's image on its sandbox hosts and the
    host the start was placed on does not have it yet. Nothing was started; start again after
    ``retry_after`` seconds, or start with ``queue=True``, which waits until a host has it."""


class APIConnectionError(SandscaleError):
    """No answer: the connection failed or the call timed out."""

    def __init__(self, message: str) -> None:
        super().__init__(0, "connection_error", message)


_ENTITLEMENT_CODES = {"not_entitled", "payment_required", "service_not_entitled"}
#: 503 codes that are a moment's refusal (fail closed), never an entitlement answer.
_UNAVAILABLE_CODES = {"entitlement_unavailable"}
_KILL_SWITCH = re.compile(r"(^|_)kill_switch")
_LIMIT = re.compile(r"(^|_)quota(_|$)|(^|_)limit(_|$)|limit_exceeded$")
_BY_STATUS: dict[int, type[SandscaleError]] = {
    400: InvalidRequestError,
    413: InvalidRequestError,
    422: InvalidRequestError,
    401: AuthenticationError,
    403: PermissionDeniedError,
    404: NotFoundError,
    409: ConflictError,
}


_FAIR_USE: dict[str, type[SandscaleError]] = {
    "free_daily_limit": FreeDailyLimitError,
    "free_monthly_limit": FreeMonthlyLimitError,
    "free_new_account_limit": FreeNewAccountLimitError,
    "free_already_claimed": FreeAlreadyClaimedError,
    "account_exists": AccountExistsError,
}


def error_for(status: int, code: str, message: str, **extra: Any) -> SandscaleError:
    """Sorts a server answer into its error class."""
    cls: type[SandscaleError]
    if code in _FAIR_USE:
        cls = _FAIR_USE[code]
    elif _KILL_SWITCH.search(code):
        cls = KillSwitchError
    elif code == "wrong_region" or code.startswith("region_"):
        cls = RegionError
    elif code == "sandbox_waking":
        cls = SandboxWakingError
    elif code == "image_updating":
        cls = ImageUpdatingError
    elif code in _UNAVAILABLE_CODES:
        cls = ServiceUnavailableError
    elif code in _ENTITLEMENT_CODES or code.startswith(("entitlement_", "plan_")) or code.endswith("_not_in_plan"):
        cls = EntitlementError
    elif status == 429:
        cls = RateLimitError
    elif status == 402 or _LIMIT.search(code):
        cls = LimitExceededError
    elif status in _BY_STATUS:
        cls = _BY_STATUS[status]
    elif status == 503:
        cls = ServiceUnavailableError
    elif status >= 500:
        cls = ServerError
    else:
        cls = SandscaleError
    if not issubclass(cls, _FreeLimit):
        extra.pop("limit", None)
    plan_refusal = extra.pop("plan_refusal", None)
    limit_info = extra.pop("limit_info", None)
    err = cls(status, code, message, **extra)
    if isinstance(err, EntitlementError) and plan_refusal is not None:
        err.plan_refusal = plan_refusal
    if isinstance(err, LimitExceededError) and limit_info is not None:
        err.limit_info = limit_info
    return err


def parse_error(status: int, reason: str, text: str, headers: Mapping[str, str]) -> SandscaleError:
    """Reads Sandscale's error envelope ``{"error": {"code", "message", "request_id",
    "detail" | "details"}}``; the ``wrong_region`` answer also carries ``code`` and ``region``
    at the top level."""
    code = f"http_{status}"
    message = reason or f"HTTP {status}"
    extra: dict[str, Any] = {}
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict):
        err = body.get("error") if isinstance(body.get("error"), dict) else body
        assert isinstance(err, dict)
        if isinstance(err.get("code"), str):
            code = err["code"]
        elif isinstance(body.get("code"), str):
            code = body["code"]
        if isinstance(err.get("message"), str):
            message = err["message"]
        if isinstance(err.get("request_id"), str):
            extra["request_id"] = err["request_id"]
        for key in ("detail", "details"):
            if err.get(key) is not None:
                extra["details"] = err[key]
        limit = body.get("limit")
        if limit is None and isinstance(extra.get("details"), dict):
            limit = extra["details"].get("limit")
        if isinstance(limit, dict):
            extra["limit"] = limit
        elif isinstance(limit, str) and isinstance(extra.get("details"), dict):
            # Build Hosts carries the ledger's refusal flat in details (limit is its name).
            extra["limit"] = extra["details"]
        det = extra["details"] if isinstance(extra.get("details"), dict) else {}

        def pick(key: str) -> Any:
            return err.get(key) if err.get(key) is not None else det.get(key)

        def as_text(value: Any) -> Optional[str]:
            return value if isinstance(value, str) and value != "" else None

        refusal = PlanRefusal(
            feature=as_text(pick("feature")),
            feature_title=as_text(pick("feature_title")),
            gives=as_text(pick("gives")),
            plan=as_text(pick("plan")),
            plan_name=as_text(pick("plan_name")),
        )
        if refusal != PlanRefusal():
            extra["plan_refusal"] = refusal
        max_key = next((k for k, v in det.items() if k.startswith("max_") and isinstance(v, (int, float)) and not isinstance(v, bool)), None)
        info = LimitInfo(plan=as_text(det.get("plan")), limit=as_text(det.get("limit")) or as_text(det.get("field")), used=_n(det.get("used")), max=_n(det[max_key]) if max_key else None)
        if info != LimitInfo():
            extra["limit_info"] = info
        region = err.get("region") or body.get("region") or body.get("home_region")
        if isinstance(region, str):
            extra["region"] = region
        region_url = err.get("region_url") or body.get("region_url")
        if isinstance(region_url, str) and region_url:
            extra["region_url"] = region_url
    extra.setdefault("request_id", headers.get("X-Request-ID"))
    extra["retry_after"] = retry_after_seconds(headers.get("Retry-After"))
    if extra["retry_after"] == 0 and isinstance(extra.get("details"), dict):
        # A refusal that says when to retry in its detail and not in a header (snapshot_batches_busy).
        secs = extra["details"].get("retry_after_seconds")
        if isinstance(secs, (int, float)) and not isinstance(secs, bool) and secs > 0:
            extra["retry_after"] = float(secs)
    return error_for(status, code, message, **extra)


def retry_after_seconds(value: Optional[str], now: Optional[float] = None) -> float:
    """Retry-After in seconds (seconds or an HTTP date); 0 when absent or unreadable."""
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        at = email.utils.parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, at - (time.time() if now is None else now))


class ApprovalPendingError(SandscaleError):
    """The call waits for its person's approval (202 ``approval_pending``): an AI agent's
    permission set did not allow it, so nothing ran.
    The person approves or denies it in the Sandscale console; once approved, repeat the same call
    with ``approval_id`` within 15 minutes and it runs once."""

    def __init__(self, message: str, approval_id: str, *, console_url: Optional[str] = None, poll: Optional[str] = None, reason: Optional[str] = None) -> None:
        super().__init__(202, "approval_pending", message)
        #: The approval to repeat the call with.
        self.approval_id = approval_id
        #: The console page where the person decides it.
        self.console_url = console_url
        #: Where to read the approval (GET).
        self.poll = poll
        #: Why it waits.
        self.reason = reason


def approval_pending(text: str) -> Optional[ApprovalPendingError]:
    """The gate's held answer as an error (None for any other 202 body)."""
    try:
        body = json.loads(text)
    except ValueError:
        return None
    if not isinstance(body, dict) or body.get("code") != "approval_pending" or body.get("decided_by") != "agent_permissions":
        return None
    err = body.get("error")
    e: dict[str, Any] = err if isinstance(err, dict) else {}

    def s(v: Any) -> Optional[str]:
        return v if isinstance(v, str) and v else None

    approval_id = s(e.get("approval_id"))
    if approval_id is None:
        return None
    return ApprovalPendingError(
        s(e.get("message")) or "the call waits for the person's approval; nothing ran",
        approval_id,
        console_url=s(e.get("console_url")),
        poll=s(e.get("poll")),
        reason=s(e.get("reason")),
    )
