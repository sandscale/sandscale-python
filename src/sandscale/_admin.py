# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Organization-level sandbox services: snapshots, templates, policy, webhooks and run traces."""

from __future__ import annotations

import hashlib
import hmac
import time
from datetime import datetime
from typing import Any, List, Mapping, Optional, Sequence, Union

from ._services import list_across_regions
from ._transport import Transport, seg
from .admin_models import (
    CreatedWebhook,
    SandboxPolicy,
    SnapshotList,
    SnapshotUsage,
    Template,
    TemplateBuild,
    TemplateBuildStatus,
    Trace,
    TraceExport,
    TraceExportTest,
    TraceSummary,
    Webhook,
    WebhookDelivery,
)
from .models import ListResult, RegionPage, Snapshot

Raw = dict[str, Any]


def _body(fields: Mapping[str, Any]) -> Raw:
    return {k: v for k, v in fields.items() if v is not None}


class Snapshots:
    """The organization's sandbox snapshots (take one with ``sandboxes.snapshot``)."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def list(self, *, limit: Optional[int] = None, region: Optional[str] = None) -> SnapshotList:
        """The snapshots you may see, with the snapshot quota used (summed over the regions read)."""
        usage = SnapshotUsage()

        def one(r: Optional[str]) -> tuple[list[Snapshot], RegionPage]:
            raw = self._t.request("GET", "/api/v1/sandbox/snapshots", region=r, query={"limit": limit})
            u = raw.get("usage") or {}
            usage.count += int(u.get("count") or 0)
            usage.bytes += int(u.get("bytes") or 0)
            return [Snapshot.from_raw(s, r) for s in raw.get("snapshots") or []], RegionPage(region=r)

        merged = list_across_regions(self._t, region, one)
        return SnapshotList(data=merged.data, pages=merged.pages, usage=usage)

    def get(self, snapshot_id: str, *, region: Optional[str] = None) -> Snapshot:
        raw = self._t.request("GET", f"/api/v1/sandbox/snapshots/{seg(snapshot_id)}", region=region)
        return Snapshot.from_raw(raw, self._t.region_of(region))

    def delete(self, snapshot_id: str, *, region: Optional[str] = None) -> None:
        """Deletes the snapshot and its stored copy; sandboxes started from it keep running."""
        self._t.request("DELETE", f"/api/v1/sandbox/snapshots/{seg(snapshot_id)}", region=region)


class Templates:
    def __init__(self, t: Transport) -> None:
        self._t = t

    def create(
        self,
        *,
        name: str,
        version: Optional[str] = None,
        image: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        disk_mb: Optional[int] = None,
        memory_mb: Optional[int] = None,
        cpu_count: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Template:
        """Creates a template from an OCI image pinned by digest (``name@sha256:...``) or a snapshot."""
        body = _body(
            {
                "name": name,
                "version": version,
                "image": image,
                "snapshot_id": snapshot_id,
                "disk_size_mb": disk_mb,
                "mem_size_mb": memory_mb,
                "cpu_count": cpu_count,
            }
        )
        raw = self._t.request("POST", "/api/v1/sandbox/templates", region=region, json_body=body)
        return Template.from_raw(raw, self._t.region_of(region))

    def list(self, *, region: Optional[str] = None) -> ListResult[Template]:
        """The organization's templates and the built-in ones, of one region or of every live region."""

        def one(r: Optional[str]) -> tuple[list[Template], RegionPage]:
            raw = self._t.request("GET", "/api/v1/sandbox/templates", region=r)
            page = RegionPage(region=r, has_more=bool(raw.get("has_more")), next_cursor=raw.get("next_cursor"))
            builtin = [Template.from_builtin(x, r) for x in raw.get("builtin") or []]
            return builtin + [Template.from_raw(x, r) for x in raw.get("data") or []], page

        return list_across_regions(self._t, region, one)

    def get(self, template_id: str, *, region: Optional[str] = None) -> Template:
        raw = self._t.request("GET", f"/api/v1/sandbox/templates/{seg(template_id)}", region=region)
        return Template.from_raw(raw, self._t.region_of(region))

    def delete(self, template_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/sandbox/templates/{seg(template_id)}", region=region)

    def build_status(self, template_id: str, *, region: Optional[str] = None) -> TemplateBuildStatus:
        raw = self._t.request("GET", f"/api/v1/sandbox/templates/{seg(template_id)}/build-status", region=region)
        build = raw.get("build")
        return TemplateBuildStatus(status=str(raw.get("status") or ""), progress_percent=int(raw.get("progress_percent") or 0),
                                   build=TemplateBuild.from_raw(build) if isinstance(build, dict) else None,
                                   error=raw.get("error") if isinstance(raw.get("error"), str) else None)

    def build(
        self,
        *,
        name: str,
        dockerfile: str,
        context: Optional[bytes] = None,
        build_args: Optional[Mapping[str, str]] = None,
        version: Optional[str] = None,
        disk_mb: Optional[int] = None,
        memory_mb: Optional[int] = None,
        cpu_count: Optional[int] = None,
        region: Optional[str] = None,
    ) -> "tuple[Template, TemplateBuild]":
        """Builds a template from a Dockerfile and an optional build context (a gzip tar archive)
        in an isolated builder sandbox of the organization; returns at once with the template
        (status ``building``) and its build. Follow it with ``build_status``, ``build_logs`` or
        ``wait_for_build``."""
        import json
        import secrets as _secrets

        boundary = "sandscale-" + _secrets.token_hex(16)
        parts: list[bytes] = []

        def field(n: str, value: Union[str, bytes], filename: Optional[str] = None) -> None:
            head = f'--{boundary}\r\nContent-Disposition: form-data; name="{n}"'
            if filename:
                head += f'; filename="{filename}"\r\nContent-Type: application/octet-stream'
            parts.append((head + "\r\n\r\n").encode())
            parts.append(value.encode() if isinstance(value, str) else value)
            parts.append(b"\r\n")

        field("name", name)
        if version is not None:
            field("version", version)
        if build_args is not None:
            field("build_args", json.dumps(dict(build_args)))
        for k, v in (("disk_size_mb", disk_mb), ("mem_size_mb", memory_mb), ("cpu_count", cpu_count)):
            if v is not None:
                field(k, str(v))
        field("dockerfile", dockerfile.encode(), "Dockerfile")
        if context is not None:
            field("context", context, "context.tar.gz")
        parts.append(f"--{boundary}--\r\n".encode())
        data = self._t.request_raw("POST", "/api/v1/sandbox/templates", region=region, body=b"".join(parts),
                                   timeout=600, content_type=f"multipart/form-data; boundary={boundary}",
                                   accept="application/json")
        raw = json.loads(data or b"{}")
        return (Template.from_raw(raw.get("template") or {}, self._t.region_of(region)),
                TemplateBuild.from_raw(raw.get("build") or {}))

    def build_logs(self, template_id: str, *, region: Optional[str] = None) -> "tuple[TemplateBuild, str]":
        """The newest build's log (through the organization's DLP rules)."""
        raw = self._t.request("GET", f"/api/v1/sandbox/templates/{seg(template_id)}/build-logs", region=region)
        return TemplateBuild.from_raw(raw.get("build") or {}), str(raw.get("log") or "")

    def wait_for_build(self, template_id: str, *, timeout: float = 3600, interval: float = 2.0,
                       region: Optional[str] = None) -> TemplateBuildStatus:
        """Waits until the template's build ends and returns its last status (ready or failed)."""
        deadline = time.monotonic() + timeout
        while True:
            st = self.build_status(template_id, region=region)
            if st.status != "building" or time.monotonic() > deadline:
                return st
            time.sleep(interval)


class Policy:
    """The organization's sandbox policy."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def get(self, *, region: Optional[str] = None) -> SandboxPolicy:
        raw = self._t.request("GET", "/api/v1/sandbox/policy", region=region)
        return SandboxPolicy.from_raw(raw, self._t.region_of(region))

    def set(
        self,
        *,
        max_concurrent: Optional[int] = None,
        max_exec_time_seconds: Optional[int] = None,
        max_memory_mb: Optional[int] = None,
        max_cpu: Optional[int] = None,
        max_disk_mb: Optional[int] = None,
        max_workspaces_per_user: Optional[int] = None,
        max_cpu_cores_per_user: Optional[int] = None,
        max_memory_gb_per_user: Optional[int] = None,
        egress_allowlist: Optional[Sequence[str]] = None,
        allowed_providers: Optional[Sequence[str]] = None,
        egress_presets: Optional[Sequence[str]] = None,
        hibernation: Optional[str] = None,
        region: Optional[str] = None,
    ) -> SandboxPolicy:
        """Changes the members you name; the rest keep their values. ``hibernation_mode`` is a
        typed seam: sent as ``hibernation_mode`` only when set, and a server without hibernation
        refuses it."""
        body = _body(
            {
                "max_concurrent": max_concurrent,
                "max_exec_time_sec": max_exec_time_seconds,
                "max_mem_mb": max_memory_mb,
                "max_cpu": max_cpu,
                "max_disk_mb": max_disk_mb,
                "max_workspaces_per_user": max_workspaces_per_user,
                "max_cpu_cores_per_user": max_cpu_cores_per_user,
                "max_memory_gb_per_user": max_memory_gb_per_user,
                "egress_allowlist": list(egress_allowlist) if egress_allowlist is not None else None,
                "allowed_providers": list(allowed_providers) if allowed_providers is not None else None,
                "egress_presets": list(egress_presets) if egress_presets is not None else None,
                "hibernation": hibernation,
            }
        )
        raw = self._t.request("PUT", "/api/v1/sandbox/policy", region=region, json_body=body)
        return SandboxPolicy.from_raw(raw, self._t.region_of(region))


def verify_webhook_signature(
    signature: Optional[str],
    body: Union[bytes, str],
    secret: str,
    *,
    tolerance_seconds: float = 300.0,
    now: Optional[float] = None,
) -> bool:
    """True when ``signature`` (the ``X-Sandscale-Signature`` header of a delivery,
    ``t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>.<body>">``) matches the raw request ``body``
    under the webhook's ``secret`` and its timestamp is within the tolerance (default 5 minutes).
    Pass the body exactly as received, before any JSON parsing. During a secret rotation's overlap
    the header carries two ``v1`` values and either may match, so verify with the secret you hold.
    The comparison is constant time; a missing, malformed or stale header is False. Also drop a
    repeated ``X-Sandscale-Event-Id`` to refuse a replay inside the tolerance."""
    if not signature or not secret:
        return False
    t = ""
    sigs: list[str] = []
    for part in signature.split(","):
        k, sep, v = part.partition("=")
        if not sep:
            continue
        k, v = k.strip(), v.strip().lower()
        if k == "t":
            t = v
        elif k == "v1":
            sigs.append(v)
    if not (t.isascii() and t.isdigit() and len(t) <= 15) or not sigs:
        return False
    if abs((time.time() if now is None else now) - int(t)) > tolerance_seconds:
        return False
    data = body.encode() if isinstance(body, str) else body
    expected = hmac.new(secret.encode(), t.encode() + b"." + data, hashlib.sha256).hexdigest()
    ok = False
    for given in sigs:
        if hmac.compare_digest(given.encode(), expected.encode()):
            ok = True
    return ok


class Webhooks:
    """Signed webhooks for your compute events (sandboxes, workspaces, tasks, leases, approvals,
    usage and billing)."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    verify = staticmethod(verify_webhook_signature)

    def list(self, *, region: Optional[str] = None) -> list[Webhook]:
        raw = self._t.request("GET", "/api/v1/sandbox/webhooks", region=region)
        r = self._t.region_of(region)
        return [Webhook.from_raw(w, r) for w in raw.get("webhooks") or []]

    def create(
        self,
        *,
        url: str,
        events: Sequence[str],
        lease_lead_seconds: Optional[int] = None,
        region: Optional[str] = None,
    ) -> CreatedWebhook:
        """Registers an https endpoint for event types (see :meth:`event_types`). The signing
        secret is shown once, on the returned object."""
        body = _body({"url": url, "events": list(events), "lease_lead_seconds": lease_lead_seconds})
        raw = self._t.request("POST", "/api/v1/sandbox/webhooks", region=region, json_body=body)
        return CreatedWebhook.from_raw(raw, self._t.region_of(region))

    def get(self, webhook_id: str, *, region: Optional[str] = None) -> Webhook:
        raw = self._t.request("GET", f"/api/v1/sandbox/webhooks/{seg(webhook_id)}", region=region)
        return Webhook.from_raw(raw, self._t.region_of(region))

    def delete(self, webhook_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/sandbox/webhooks/{seg(webhook_id)}", region=region)

    def rotate_secret(
        self, webhook_id: str, *, overlap_seconds: Optional[int] = None, region: Optional[str] = None
    ) -> CreatedWebhook:
        """Replaces the signing secret; the previous one keeps signing for ``overlap_seconds``
        (default 24 h, at most 7 days, 0 ends it at once). The new secret is shown once."""
        body = None if overlap_seconds is None else {"overlap_seconds": overlap_seconds}
        raw = self._t.request(
            "POST", f"/api/v1/sandbox/webhooks/{seg(webhook_id)}/rotate-secret", region=region, json_body=body
        )
        return CreatedWebhook.from_raw(raw, self._t.region_of(region))

    def test(self, webhook_id: str, *, region: Optional[str] = None) -> WebhookDelivery:
        """Queues one ``webhook.test`` delivery; follow it with :meth:`list_deliveries`."""
        raw = self._t.request("POST", f"/api/v1/sandbox/webhooks/{seg(webhook_id)}/test", region=region)
        return WebhookDelivery.from_raw(raw, self._t.region_of(region))

    def list_deliveries(
        self,
        webhook_id: str,
        *,
        before: Optional[str] = None,
        limit: Optional[int] = None,
        region: Optional[str] = None,
    ) -> tuple[List[WebhookDelivery], Optional[str]]:
        """The delivery log, newest first, and the ``before`` value of the next page (or None)."""
        raw = self._t.request(
            "GET",
            f"/api/v1/sandbox/webhooks/{seg(webhook_id)}/deliveries",
            region=region,
            query={"before": before, "limit": limit},
        )
        r = self._t.region_of(region)
        return [WebhookDelivery.from_raw(d, r) for d in raw.get("deliveries") or []], raw.get("next_before") or None

    def redeliver(self, webhook_id: str, delivery_id: str, *, region: Optional[str] = None) -> WebhookDelivery:
        """Sends a delivery's event again, signed afresh (at most 10 a minute per endpoint)."""
        raw = self._t.request(
            "POST", f"/api/v1/sandbox/webhooks/{seg(webhook_id)}/deliveries/{seg(delivery_id)}/redeliver", region=region
        )
        return WebhookDelivery.from_raw(raw, self._t.region_of(region))

    def event_types(self, *, region: Optional[str] = None) -> List[Raw]:
        raw = self._t.request("GET", "/api/v1/sandbox/webhooks/event-types", region=region)
        return list(raw.get("event_types") or [])


def _iso(value: Union[datetime, str, None]) -> Optional[str]:
    return value.isoformat() if isinstance(value, datetime) else value


class Traces:
    """Run traces and the OpenTelemetry export."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def list(
        self,
        *,
        sandbox_id: Optional[str] = None,
        from_: Union[datetime, str, None] = None,
        to: Union[datetime, str, None] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        region: Optional[str] = None,
    ) -> ListResult[TraceSummary]:
        def one(r: Optional[str]) -> tuple[list[TraceSummary], RegionPage]:
            query = {"sandbox_id": sandbox_id, "from": _iso(from_), "to": _iso(to), "limit": limit, "cursor": cursor}
            raw = self._t.request("GET", "/api/v1/sandbox/traces", region=r, query=query)
            page = RegionPage(region=r, has_more=bool(raw.get("has_more")), next_cursor=raw.get("next_cursor"))
            return [TraceSummary.from_raw(x, r) for x in raw.get("data") or []], page

        return list_across_regions(self._t, region, one)

    def get(self, trace_id: str, *, region: Optional[str] = None) -> Trace:
        raw = self._t.request("GET", f"/api/v1/sandbox/traces/{seg(trace_id)}", region=region)
        return Trace.from_raw(raw, self._t.region_of(region))

    def get_export(self, *, region: Optional[str] = None) -> TraceExport:
        raw = self._t.request("GET", "/api/v1/sandbox/trace-export", region=region)
        return TraceExport.from_raw(raw, self._t.region_of(region))

    def set_export(
        self,
        *,
        protocol: str,
        endpoint: str,
        headers: Optional[Mapping[str, str]] = None,
        enabled: Optional[bool] = None,
        region: Optional[str] = None,
    ) -> TraceExport:
        """Creates or replaces the export. ``headers`` are stored in Sandscale Vault and never answered;
        omit them to keep the stored ones, ``{}`` removes them."""
        body = _body({"protocol": protocol, "endpoint": endpoint, "headers": dict(headers) if headers is not None else None, "enabled": enabled})
        raw = self._t.request("PUT", "/api/v1/sandbox/trace-export", region=region, json_body=body)
        return TraceExport.from_raw(raw, self._t.region_of(region))

    def delete_export(self, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", "/api/v1/sandbox/trace-export", region=region)

    def test_export(self, *, region: Optional[str] = None) -> TraceExportTest:
        raw = self._t.request("POST", "/api/v1/sandbox/trace-export/test", region=region)
        return TraceExportTest(ok=raw.get("ok") is True, trace_id=raw.get("trace_id") or None, error=raw.get("error") or None)
