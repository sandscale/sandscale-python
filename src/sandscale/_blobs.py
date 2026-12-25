# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Downloads, event streams and uploads of bytes: the operations whose answer or request is not a
JSON value (audit exports, invoices, template archives, workspace and build logs, build artifacts
and caches, support attachments). Each is one call to the route of the same catalogue action; the
server decides what is allowed."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Optional, Union

from ._transport import Transport, seg

Bytes = Union[bytes, bytearray, memoryview, str]


@dataclass
class StreamEvent:
    """One server-sent event: its name (``message`` when it sent none) and data (parsed when JSON)."""

    event: str
    data: Any
    id: Optional[str] = None


@dataclass
class InvoiceDownload:
    """An invoice: the hosted page or PDF link, or the PDF's bytes when the server sends them."""

    url: Optional[str] = None
    content: Optional[bytes] = None


def parse_events(lines: Iterable[str]) -> Iterator[StreamEvent]:
    """Reads server-sent events from lines (``event:``, ``data:``, ``id:``; comments are skipped)."""
    event = ""
    ident: Optional[str] = None
    data: list[str] = []

    def flush() -> Optional[StreamEvent]:
        nonlocal event, data
        if not event and not data:
            return None
        text = "\n".join(data)
        parsed: Any = text
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = text
        out = StreamEvent(event or "message", parsed, ident)
        event, data = "", []
        return out

    for raw in lines:
        line = raw.rstrip("\r\n")
        if line == "":
            ev = flush()
            if ev is not None:
                yield ev
        elif line.startswith("event:"):
            event = line[6:].strip()
        elif line.startswith("data:"):
            d = line[5:]
            data.append(d[1:] if d.startswith(" ") else d)
        elif line.startswith("id:"):
            ident = line[3:].strip()
    last = flush()
    if last is not None:
        yield last


def _data(value: Bytes) -> bytes:
    return value.encode("utf-8") if isinstance(value, str) else bytes(value)


class Blobs:
    """``sandscale.blobs``: downloads return ``bytes``, streams yield :class:`StreamEvent`, uploads
    send the bytes as the request body and return the server's JSON answer."""

    def __init__(self, transport: Transport) -> None:
        self._t = transport

    def _org(self) -> str:
        return seg(self._t.require_org())

    # Audit

    def audit_segment_bundle(self, seq: Union[int, str], *, region: Optional[str] = None) -> bytes:
        """One sealed audit segment with its signed manifest (``GET /api/v1/audit-logs/cold-segments/{seq}/bundle``)."""
        return self._t.request_bytes("GET", f"/api/v1/audit-logs/cold-segments/{seg(str(seq))}/bundle", region=region)

    def audit_export_download(self, export_id: str, *, region: Optional[str] = None) -> bytes:
        """An audit export's signed file (``GET /api/v1/audit-logs/exports/{exportID}/download``); the download is audited."""
        return self._t.request_bytes("GET", f"/api/v1/audit-logs/exports/{seg(export_id)}/download", region=region)

    def audit_stream(
        self,
        *,
        action: Optional[str] = None,
        action_prefix: Optional[str] = None,
        resource_type: Optional[str] = None,
        actor_type: Optional[str] = None,
        region: Optional[str] = None,
    ) -> Iterator[StreamEvent]:
        """The organization's new audit entries as they happen (``GET /api/v1/audit-logs/stream``); stop by closing the iterator."""
        query = {"action": action, "action_prefix": action_prefix, "resource_type": resource_type, "actor_type": actor_type}
        return parse_events(self._t.stream_lines("/api/v1/audit-logs/stream", region=region, query=query))

    # Billing

    def invoice_download(self, invoice_id: str, *, region: Optional[str] = None) -> InvoiceDownload:
        """An invoice: its link, or the PDF itself (``GET /api/v1/orgs/{orgID}/billing/invoices/{invoiceID}/download``)."""
        body = self._t.request_bytes("GET", f"/api/v1/orgs/{self._org()}/billing/invoices/{seg(invoice_id)}/download", region=region)
        if not body.startswith(b"%PDF"):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            if isinstance(parsed, dict):
                url = parsed.get("url")
                return InvoiceDownload(url=url if isinstance(url, str) else None)
        return InvoiceDownload(content=body)

    # Build hosts

    def store_artifact(
        self, lease_id: str, data: Bytes, *, name: Optional[str] = None, run_id: Optional[str] = None, region: Optional[str] = None
    ) -> dict[str, Any]:
        """Stores a build output of a lease (``POST .../build/leases/{leaseID}/artifacts``)."""
        return self._send(
            self._t.request_raw(
                "POST", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/artifacts", region=region,
                query={"name": name, "run_id": run_id}, body=_data(data), timeout=600.0, accept="application/json",
            )
        )

    def store_cache_entry(self, lease_id: str, cache_name: str, key: str, data: Bytes, *, region: Optional[str] = None) -> dict[str, Any]:
        """Stores a cache entry under a key (``PUT .../build/leases/{leaseID}/caches/{cacheName}/entries``); keys are immutable."""
        return self._send(
            self._t.request_raw(
                "PUT", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/caches/{seg(cache_name)}/entries", region=region,
                query={"key": key}, body=_data(data), timeout=600.0, accept="application/json",
            )
        )

    def store_run_log(self, lease_id: str, run_id: str, log: Bytes, *, region: Optional[str] = None) -> dict[str, Any]:
        """Stores a run's log, plain text up to 8 MiB, once, by the lease's holder (``PUT .../runs/{runID}/log``)."""
        return self._send(
            self._t.request_raw(
                "PUT", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/runs/{seg(run_id)}/log", region=region,
                body=_data(log), timeout=600.0, content_type="text/plain; charset=utf-8", accept="application/json",
            )
        )

    # Templates

    def import_template_version(self, template_id: str, zip_archive: Bytes, *, region: Optional[str] = None) -> dict[str, Any]:
        """Imports a new template version from a zip archive (``POST /api/v1/orgs/{orgID}/templates/{id}/versions``)."""
        return self._send(
            self._t.request_raw(
                "POST", f"/api/v1/orgs/{self._org()}/templates/{seg(template_id)}/versions", region=region,
                body=_data(zip_archive), timeout=600.0, content_type="application/zip", accept="application/json",
            )
        )

    def template_version_archive(self, template_id: str, version_id: str, *, region: Optional[str] = None) -> bytes:
        """A template version's source archive (``GET .../templates/{id}/versions/{vid}/archive``)."""
        return self._t.request_bytes("GET", f"/api/v1/orgs/{self._org()}/templates/{seg(template_id)}/versions/{seg(version_id)}/archive", region=region)

    # Workspaces and sandboxes: log streams

    def workspace_agent_logs(self, workspace_id: str, *, region: Optional[str] = None) -> Iterator[StreamEvent]:
        """The workspace agent's logs (``GET .../workspaces/{wsID}/agent/logs/stream``)."""
        return parse_events(self._t.stream_lines(f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/agent/logs/stream", region=region, query={}))

    def workspace_build_logs(self, workspace_id: str, build_id: str, *, region: Optional[str] = None) -> Iterator[StreamEvent]:
        """A workspace build's log lines, then an end event with its final state (``GET .../builds/{buildID}/logs/stream``)."""
        path = f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/builds/{seg(build_id)}/logs/stream"
        return parse_events(self._t.stream_lines(path, region=region, query={}))

    def sandbox_logs(self, sandbox_id: str, run_id: str, *, from_chunk: Optional[int] = None, region: Optional[str] = None) -> Iterator[StreamEvent]:
        """The chunk stream of a run started with ``sandboxes.exec``; resume with ``from_chunk`` (``GET /api/v1/sandbox/instances/{id}/logs``)."""
        return parse_events(
            self._t.stream_lines(f"/api/v1/sandbox/instances/{seg(sandbox_id)}/logs", region=region, query={"run_id": run_id, "from_chunk": from_chunk})
        )

    # Support

    def support_attachment(self, case_id: str, attachment_id: str, *, region: Optional[str] = None) -> bytes:
        """One attachment of a support case the caller may read (``GET /api/v1/support/cases/{caseID}/attachments/{attachmentID}``)."""
        return self._t.request_bytes("GET", f"/api/v1/support/cases/{seg(case_id)}/attachments/{seg(attachment_id)}", region=region)

    @staticmethod
    def _send(answer: bytes) -> dict[str, Any]:
        if not answer:
            return {}
        parsed = json.loads(answer)
        return parsed if isinstance(parsed, dict) else {"result": parsed}
