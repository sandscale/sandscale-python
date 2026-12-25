# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Agent permission sets: the AI agents connected to
the person's account, what each may do without asking (run_code, read_only, full), and the
requests they made that wait for the person. The server decides everything; deciding a request and
widening a connection need the person in their own session (and a re-verification where the server
asks for one, 403 ``elevation_required``). An agent reads only its own requests."""

from __future__ import annotations

from typing import Any, Optional, Sequence

from ._transport import Transport, seg

Raw = dict[str, Any]

_UNSET: Any = object()


class AgentPermissions:
    """Agent connections and agent requests, as the signed-in person."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def approvals(self, *, pending: bool = False) -> list[Raw]:
        """The person's agent requests, newest first; only the waiting ones with ``pending``."""
        raw = self._t.request("GET", "/api/v1/me/agent-approvals", query={"state": "pending"} if pending else None) or {}
        return list(raw.get("approvals") or [])

    def approval(self, approval_id: str) -> Raw:
        """One agent request: the route, its ``title`` in words (when the action catalogue names
        it), a redacted preview, why it waits and its state."""
        return self._t.request("GET", f"/api/v1/me/agent-approvals/{seg(approval_id)}") or {}

    def approve(self, approval_id: str) -> Raw:
        """Approves a waiting request: its agent may repeat it once within 15 minutes."""
        return self._t.request("POST", f"/api/v1/me/agent-approvals/{seg(approval_id)}/approve") or {}

    def deny(self, approval_id: str) -> Raw:
        """Denies a waiting request: nothing runs."""
        return self._t.request("POST", f"/api/v1/me/agent-approvals/{seg(approval_id)}/deny") or {}

    def connectors(self) -> list[Raw]:
        """The person's agent connections, live and disconnected, with what each may do."""
        raw = self._t.request("GET", "/api/v1/me/mcp-connectors") or {}
        return list(raw.get("connectors") or [])

    def update_connector(
        self,
        connector_id: str,
        *,
        permission_set: Optional[str] = None,
        project_ids: Optional[Sequence[str]] = None,
        expiry: Optional[str] = None,
        max_vcpu: Any = _UNSET,
        max_mem_mb: Any = _UNSET,
    ) -> Raw:
        """Changes what a connection may do (``max_vcpu=None`` removes the limit); giving it more
        is re-verified by the server."""
        body: Raw = {}
        if permission_set is not None:
            body["permission_set"] = permission_set
        if project_ids is not None:
            body["project_ids"] = list(project_ids)
        if expiry is not None:
            body["expiry"] = expiry
        if max_vcpu is not _UNSET:
            body["max_vcpu"] = max_vcpu
        if max_mem_mb is not _UNSET:
            body["max_mem_mb"] = max_mem_mb
        return self._t.request("PATCH", f"/api/v1/me/mcp-connectors/{seg(connector_id)}", json_body=body) or {}

    def connector_spend_cap(self, connector_id: str) -> Raw:
        """A connection's monthly spend cap (``cap``, with ``owner_set``), the highest limit the
        organization allows (``ceiling``) and what the person may do (``can_raise``,
        ``can_remove``). No billing access is needed for the person's own connection."""
        return self._t.request("GET", f"/api/v1/me/mcp-connectors/{seg(connector_id)}/spend-cap") or {}

    def set_connector_spend_cap(self, connector_id: str, limit: float) -> Raw:
        """Sets a connection's monthly cap in US dollars: never above the organization's or a
        project's cap (403 ``above_org_cap``); a cap the organization set may only be lowered
        (403 ``org_cap``)."""
        return self._t.request("PUT", f"/api/v1/me/mcp-connectors/{seg(connector_id)}/spend-cap", json_body={"limit": limit}) or {}

    def remove_connector_spend_cap(self, connector_id: str) -> None:
        """Removes a cap the person set (one the organization set: 403 ``org_cap``)."""
        self._t.request("DELETE", f"/api/v1/me/mcp-connectors/{seg(connector_id)}/spend-cap")

    def revoke_connector(self, connector_id: str) -> int:
        """Disconnects a connection: its sessions end at once. Returns how many ended."""
        raw = self._t.request("DELETE", f"/api/v1/me/mcp-connectors/{seg(connector_id)}") or {}
        return int(raw.get("sessions_ended") or 0)
