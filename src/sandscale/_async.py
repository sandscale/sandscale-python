# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

"""The asyncio client (``AsyncSandscale``): the sandbox service and its handle with the same
names as the sync client, every call awaited, on one ``httpx.AsyncClient``."""

from __future__ import annotations

import asyncio
import base64
import json
import random
import re
import secrets
import time
from typing import Any, AsyncIterator, Callable, Dict, List, Mapping, Optional, Sequence, Union
from urllib.parse import urlsplit

import httpx

from . import _lifecycle as _lc, _ops, _upload
from ._privnet import PrivateNetworkMembership, PrivateService, PrivateServices, service_body
from ._ops import CommandInfo, FileInfo, FileListing, ForkPage, ListEntry, SandboxLifetime, SandboxMetrics
from ._transport import (
    _MAX_BACKOFF,
    _MAX_RETRY_AFTER,
    _REGION_LIST_TTL,
    _RETRY_STATUSES,
    _SAFE_METHODS,
    SANDSCALE_REGION_URLS,
    TokenSource,
    Transport,
    _https_origin,
    _retryable,
    _sandscale_region,
    _unknown_region,
    check_url,
    redact_link_token,
    seg,
)
from .errors import APIConnectionError, RegionError, SandscaleError, ServerError, approval_pending
from .models import BatchResult, Fork, ListResult, OutputChunk, RegionPage, RunEnd, RunOutput, RunResult, Sandbox, Snapshot, SnapshotBatch

Raw = dict[str, Any]
Callback = Callable[[str], None]
_EXEC_MARGIN = 30.0
_LOG_RECONNECTS = 3
_TRANSFER_TIMEOUT = 1800.0


class AsyncTransport(Transport):
    """The sync transport's rules (URLs, regions, errors, retries) over ``httpx.AsyncClient``."""

    def __init__(self, *, http_client: Optional[httpx.AsyncClient] = None, **options: Any) -> None:
        super().__init__(http_client=httpx.Client(), **options)
        self._http.close()
        self._ahttp = http_client or httpx.AsyncClient(follow_redirects=False)
        self.asleep: Callable[[float], Any] = asyncio.sleep

    async def aclose(self) -> None:
        await self._ahttp.aclose()

    async def _aregion_list(self) -> list[dict[str, Any]]:
        if self._regions is not None and time.monotonic() - self._regions[0] < _REGION_LIST_TTL:
            return self._regions[1]
        resp = await self._asend("GET", f"{self.base_url}/api/v1/regions", {"Accept": "application/json"}, None, None)
        if resp.status_code >= 400:
            raise _parse(resp)
        body = resp.json()
        entries = [r for r in body.get("regions") or [] if isinstance(r, dict) and isinstance(r.get("id"), str)]
        self._regions = (time.monotonic(), entries)
        return entries

    async def aorigin_for(self, region: Optional[str]) -> str:
        if region is None or region in self._region_urls or self._sandscale:
            return self.origin_for(region)
        entries = await self._aregion_list()
        matches = [r for r in entries if r["id"] == region]
        if not matches:
            pattern = re.compile(re.escape(region) + r"\d+")
            matches = [r for r in entries if pattern.fullmatch(r["id"])]
        if not matches:
            raise _unknown_region(region, [r["id"] for r in entries])
        if len(matches) > 1:
            raise RegionError(0, "region_ambiguous", f"region {region} matches {', '.join(r['id'] for r in matches)}; name one")
        entry = matches[0]
        if entry.get("status") != "live" or not entry.get("api_url"):
            raise RegionError(0, "region_unavailable", f"region {entry['id']} is not available now ({entry.get('status') or 'no API URL'})", region=entry["id"])
        return check_url(str(entry["api_url"]), f"the API URL of region {entry['id']}")

    async def alive_regions(self) -> list[str]:
        if self._region_urls:
            return list(self._region_urls)
        live = [r["id"] for r in await self._aregion_list() if r.get("status") == "live" and (self._sandscale or r.get("api_url"))]
        if not self._sandscale:
            return live
        out: list[str] = []
        for name in map(_sandscale_region, live):
            if name in SANDSCALE_REGION_URLS and name not in out:
                out.append(name)
        return out

    async def request(  # type: ignore[override]
        self,
        method: str,
        path: str,
        *,
        region: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
        json_body: Any = None,
        timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
        approval_id: Optional[str] = None,
    ) -> Any:
        resp = await self._acall(method, path, region=region, query=query, json_body=json_body, timeout=timeout, idempotency_key=idempotency_key, approval_id=approval_id)
        return resp.json() if resp.content else None

    async def request_raw(  # type: ignore[override]
        self,
        method: str,
        path: str,
        *,
        region: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
        body: Any = None,
        timeout: Optional[float] = None,
    ) -> bytes:
        resp = await self._acall(method, path, region=region, query=query, json_body=None, timeout=timeout, raw_body=body, accept="application/octet-stream")
        return resp.content

    async def _astream(self, path: str, region: Optional[str], query: Mapping[str, Any], accept: str) -> AsyncIterator[httpx.Response]:
        origin = await self.aorigin_for(self.region_of(region))
        params = {k: v for k, v in query.items() if v is not None}
        self._forward_params(self.region_of(region), path, params)
        try:
            async with self._ahttp.stream(
                "GET", f"{origin}{path}", params=params, headers=self._headers(accept), timeout=httpx.Timeout(self._timeout, read=None)
            ) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    raise _parse(resp)
                yield resp
        except httpx.TransportError as e:
            raise APIConnectionError(f"GET {path} failed: {type(e).__name__}") from e

    async def stream_lines(self, path: str, *, region: Optional[str], query: Mapping[str, Any]) -> AsyncIterator[str]:  # type: ignore[override]
        async for resp in self._astream(path, region, query, "text/event-stream"):
            async for line in resp.aiter_lines():
                yield line

    async def stream_bytes(self, path: str, *, region: Optional[str], query: Mapping[str, Any]) -> AsyncIterator[bytes]:  # type: ignore[override]
        async for resp in self._astream(path, region, query, "application/octet-stream"):
            async for chunk in resp.aiter_bytes():
                yield chunk

    async def _acall(
        self,
        method: str,
        path: str,
        *,
        region: Optional[str],
        query: Optional[Mapping[str, Any]],
        json_body: Any,
        timeout: Optional[float],
        idempotency_key: Optional[str] = None,
        raw_body: Any = None,
        approval_id: Optional[str] = None,
        accept: str = "application/json",
    ) -> httpx.Response:
        origin = await self.aorigin_for(self.region_of(region))
        url = f"{origin}{path}"
        params = {k: v for k, v in (query or {}).items() if v is not None}
        self._forward_params(self.region_of(region), path, params)
        headers = self._headers(accept)
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if approval_id:
            headers["X-Keystone-Approval"] = approval_id
        content: Any = None
        if json_body is not None:
            headers["Content-Type"] = "application/json"
            content = json.dumps(json_body).encode()
        elif raw_body is not None:
            headers["Content-Type"] = "application/octet-stream"
            content = raw_body
        retries = self._max_retries if method in _SAFE_METHODS or idempotency_key else 0
        attempt, followed = 0, False
        while True:
            error: SandscaleError
            try:
                resp = await self._asend(method, url, headers, content, timeout, params)
                if resp.status_code == 202:
                    # The agent permission gate held the call for its person: nothing ran.
                    pending = approval_pending(resp.text)
                    if pending is not None:
                        raise pending
                if resp.status_code < 400:
                    return resp
                error = _parse(resp)
                if resp.status_code == 421 and error.code == "wrong_region" and self.region_of(region) is None and not followed:
                    home = await self._ahome_origin(error.region_url)
                    if home is not None and home != origin:
                        followed = True
                        self._home = origin = home
                        url = f"{origin}{path}"
                        continue
                if resp.status_code not in _RETRY_STATUSES or not _retryable(error):
                    raise error
            except APIConnectionError as e:
                error = e
            if attempt >= retries:
                raise error
            wait = min(error.retry_after, _MAX_RETRY_AFTER) if error.retry_after > 0 else random.uniform(0, min(_MAX_BACKOFF, 0.5 * 2**attempt))
            await self.asleep(wait)
            attempt += 1

    async def _ahome_origin(self, region_url: Optional[str]) -> Optional[str]:
        origin = _https_origin(region_url)
        if origin is None:
            return None
        if self._sandscale:
            return origin if origin in SANDSCALE_REGION_URLS.values() else None
        try:
            entries = await self._aregion_list()
        except SandscaleError:
            return None
        return origin if any(_https_origin(r.get("api_url")) == origin for r in entries) else None

    async def _asend(
        self, method: str, url: str, headers: Mapping[str, str], content: Any, timeout: Optional[float], params: Optional[Mapping[str, Any]] = None
    ) -> httpx.Response:
        try:
            return await self._ahttp.request(method, url, headers=headers, content=content, params=params, timeout=timeout or self._timeout)
        except httpx.TimeoutException as e:
            raise APIConnectionError(f"{method} {redact_link_token(urlsplit(url).path)} timed out") from e
        except httpx.TransportError as e:
            raise APIConnectionError(f"{method} {redact_link_token(urlsplit(url).path)} failed: {type(e).__name__}") from e

    async def aput_link(self, path: str, data: bytes, *, content_type: str, region: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        """The async ``put_link``: one PUT with no credential."""
        r = self.region_of(region)
        origin = self.link_origin(r) if (r is None or r in self._region_urls or self._sandscale) else await self.aorigin_for(r)
        try:
            resp = await self._ahttp.request("PUT", f"{origin}{path}", headers=self.link_headers(content_type), content=data, timeout=timeout or self._timeout)
        except httpx.TimeoutException:
            raise APIConnectionError(f"PUT {redact_link_token(path)} timed out") from None
        except httpx.TransportError as e:
            raise APIConnectionError(f"PUT {redact_link_token(path)} failed: {type(e).__name__}") from None
        if resp.status_code >= 400:
            raise _parse(resp)
        return resp.json() if resp.content else None


def _parse(resp: httpx.Response) -> SandscaleError:
    from .errors import parse_error

    return parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)


def _b64(data: Union[bytes, str]) -> str:
    return base64.b64encode(data.encode("utf-8") if isinstance(data, str) else bytes(data)).decode()


def _json_object(text: str) -> Raw:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


class AsyncSandboxes:
    """The sandbox service of ``AsyncSandscale``: the sync service's names, awaited."""

    def __init__(self, t: AsyncTransport) -> None:
        self._t = t

    async def _do(self, req: _ops.Req, region: Optional[str], **kw: Any) -> Any:
        return await self._t.request(req.method, req.path, region=region, query=req.query, json_body=req.body, **kw)

    # Lifecycle -----------------------------------------------------------------

    async def create(
        self,
        *,
        template: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        cpu_count: Optional[int] = None,
        memory_mb: Optional[int] = None,
        disk_mb: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        env: Optional[Mapping[str, str]] = None,
        command: Optional[Sequence[str]] = None,
        name: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, str]] = None,
        network: Optional[str] = None,
        image: Optional[str] = None,
        environment_id: Optional[str] = None,
        repo: Optional[str] = None,
        ref: Optional[str] = None,
        caches: bool = False,
        private_network: Optional[bool] = None,
        services: Optional[Sequence[Union[PrivateService, Mapping[str, Any]]]] = None,
        idempotency_key: Optional[str] = None,
        region: Optional[str] = None,
        wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Sandbox:
        """Starts a sandbox (as the sync ``create``, waiting for a restore from a snapshot); ``repo`` and ``ref`` start it with a
        repository of a connected source checked out, and ``caches=True`` (with ``repo``) restores
        the organization's dependency caches into it (each restored entry names ``saved_by``)."""
        fields = {
            "template_id": template, "snapshot_id": snapshot_id, "cpu_count": cpu_count, "mem_mb": memory_mb,
            "disk_mb": disk_mb, "ttl_seconds": timeout_seconds, "env": dict(env) if env is not None else None,
            "command": list(command) if command is not None else None, "name": name,
            "labels": dict(labels) if labels is not None else None, "metadata": dict(metadata) if metadata is not None else None,
            "network": network, "image": image, "environment_id": environment_id, "repo": repo, "ref": ref,
            "caches": True if caches else None,
            "private_network": private_network, "services": service_body(services) if services is not None else None,
        }
        body = {k: v for k, v in fields.items() if v is not None}
        raw = await self._t.request("POST", "/api/v1/sandbox/instances", region=region, json_body=body,
                                    idempotency_key=idempotency_key or _lc.call_key("create"))
        box = Sandbox.from_raw(raw, self._t.region_of(region))
        if box.status == "restoring" and wait:
            return await self.wait_restored(box.id, region=region, timeout=wait_timeout)
        return box

    async def wait_restored(self, sandbox_id: str, *, region: Optional[str] = None, timeout: Optional[float] = None) -> Sandbox:
        """Waits until a box started from a snapshot is restored (as the sync ``wait_restored``)."""
        deadline = time.monotonic() + (timeout if timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while True:
            box = await self.get(sandbox_id, region=region)
            done = _lc.restored(box)
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                raise _lc.still_restoring(box)
            await self._t.asleep(_lc.backoff(attempt))
            attempt += 1

    async def snapshot(
        self,
        sandbox_id: str,
        *,
        label: Optional[str] = None,
        region: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Snapshot:
        """Snapshots the sandbox's /workspace (as the sync ``snapshot``, waiting until it is ready)."""
        body = {"label": label} if label is not None else None
        raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/snapshot", region=region, json_body=body,
                                    idempotency_key=idempotency_key or _lc.call_key("snapshot"))
        snap = Snapshot.from_raw(raw, self._t.region_of(region))
        deadline = time.monotonic() + (wait_timeout if wait_timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while wait:
            done = _lc.taken(snap)
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                raise _lc.still_taking(snap)
            await self._t.asleep(_lc.backoff(attempt))
            attempt += 1
            snap = Snapshot.from_raw(await self._t.request("GET", f"/api/v1/sandbox/snapshots/{seg(snap.id)}"), snap.region)
        return snap

    async def create_many(
        self,
        *,
        count: int,
        snapshot_id: Optional[str] = None,
        template: Optional[str] = None,
        cpu_count: Optional[int] = None,
        memory_mb: Optional[int] = None,
        disk_mb: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        command: Optional[Sequence[str]] = None,
        name: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, str]] = None,
        network: Optional[str] = None,
        image: Optional[str] = None,
        region: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> SnapshotBatch:
        """Starts ``count`` (1 to 64) sandboxes from one snapshot (as the sync ``create_many``)."""
        from ._services import SNAPSHOT_BATCH_TIMEOUT, create_many_body

        body = create_many_body(
            count, snapshot_id=snapshot_id, template=template, cpu_count=cpu_count, memory_mb=memory_mb, disk_mb=disk_mb,
            timeout_seconds=timeout_seconds, command=command, name=name, labels=labels, metadata=metadata, network=network, image=image,
        )
        raw = await self._t.request("POST", "/api/v1/sandbox/batches", region=region, json_body=body, timeout=SNAPSHOT_BATCH_TIMEOUT,
                                    idempotency_key=idempotency_key or _lc.call_key("batch"))
        batch = SnapshotBatch.from_raw(raw, self._t.region_of(region))
        deadline = time.monotonic() + (wait_timeout if wait_timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while wait and not batch.complete:
            if time.monotonic() >= deadline:
                raise _lc.still_starting(batch)
            await self._t.asleep(_lc.backoff(attempt))
            attempt += 1
            read = await self._t.request("GET", f"/api/v1/sandbox/batches/{seg(batch.batch_id)}", region=region)
            batch = SnapshotBatch.from_raw(_lc.batch_read(read, raw), batch.region)
        return batch

    async def get(self, sandbox_id: str, *, region: Optional[str] = None) -> Sandbox:
        raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}", region=region)
        return Sandbox.from_raw(raw, self._t.region_of(region))

    async def list(
        self,
        *,
        status: Optional[str] = None,
        project_id: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, str]] = None,
        template: Optional[str] = None,
        started_after: Any = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        region: Optional[str] = None,
    ) -> ListResult[Sandbox]:
        """Lists sandboxes: of one region when one is named, else of every live region."""
        from ._services import list_query

        query = list_query(status, project_id, labels, metadata, template, started_after, limit, cursor)
        named = self._t.region_of(region)
        regions: List[Optional[str]] = [named] if named is not None else list(await self._t.alive_regions()) or [None]
        out: ListResult[Sandbox] = ListResult()
        for r in regions:
            try:
                raw = await self._t.request("GET", "/api/v1/sandbox/instances", region=r, query=query)
            except SandscaleError as e:
                if named is not None:
                    raise
                out.pages.append(RegionPage(region=r, error=e))
                continue
            out.data.extend(Sandbox.from_raw(s, r) for s in raw.get("data") or [])
            out.pages.append(RegionPage(region=r, has_more=bool(raw.get("has_more")), next_cursor=raw.get("next_cursor")))
        if out.pages and all(p.error is not None for p in out.pages):
            raise out.pages[0].error  # type: ignore[misc]
        return out

    async def stop(self, sandbox_id: str, *, region: Optional[str] = None) -> None:
        await self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}", region=region)

    async def pause(self, sandbox_id: str, *, region: Optional[str] = None) -> Raw:
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/pause", region=region)
        return result

    async def resume(self, sandbox_id: str, *, region: Optional[str] = None) -> Raw:
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/resume", region=region)
        return result

    async def fork(
        self,
        sandbox_id: str,
        count: int,
        *,
        timeout_seconds: Optional[int] = None,
        for_user: Optional[str] = None,
        copy_acknowledged: bool = False,
        private_network: Optional[bool] = None,
        region: Optional[str] = None,
    ) -> Fork:
        body: Raw = {"count": count}
        if timeout_seconds is not None:
            body["ttl_seconds"] = timeout_seconds
        if for_user:
            body["for_user"] = for_user
            body["copy_acknowledged"] = copy_acknowledged
        if private_network is not None:
            body["private_network"] = private_network
        raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/fork", region=region, json_body=body)
        return Fork.from_raw(raw, self._t.region_of(region))

    async def join_private_network(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateNetworkMembership:
        """Joins a running sandbox to its private network (as the sync ``join_private_network``)."""
        raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/private-network", region=region)
        return PrivateNetworkMembership.from_raw(raw or {}, self._t.region_of(region))

    async def leave_private_network(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateNetworkMembership:
        raw = await self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/private-network", region=region)
        return PrivateNetworkMembership.from_raw(raw or {}, self._t.region_of(region))

    async def services(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateServices:
        raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/services", region=region)
        return PrivateServices.from_raw(raw, self._t.region_of(region))

    async def set_services(
        self,
        sandbox_id: str,
        services: Sequence[Union[PrivateService, Mapping[str, Any]]],
        *,
        region: Optional[str] = None,
    ) -> PrivateServices:
        raw = await self._t.request(
            "PUT", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/services", region=region, json_body={"services": service_body(services)}
        )
        return PrivateServices.from_raw(raw, self._t.region_of(region))

    async def get_fork(self, fork_id: str, *, region: Optional[str] = None) -> Fork:
        raw = await self._t.request("GET", f"/api/v1/sandbox/forks/{seg(fork_id)}", region=region)
        return Fork.from_raw(raw, self._t.region_of(region))

    async def list_forks(self, sandbox_id: str, *, limit: Optional[int] = None, cursor: Optional[str] = None, region: Optional[str] = None) -> ForkPage:
        return _ops.parse_forks(await self._do(_ops.list_forks(sandbox_id, limit, cursor), region) or {}, self._t.region_of(region))

    async def connect(self, sandbox_id: str, *, region: Optional[str] = None) -> "AsyncSandboxHandle":
        box = await self.get(sandbox_id, region=region)
        if box.status == "paused":
            await self.resume(sandbox_id, region=region)
            box = await self.get(sandbox_id, region=region)
        if not _ops.is_active(box.status):
            raise _ops.not_active(box.status)
        return AsyncSandboxHandle(self, box)

    async def start(self, **create: Any) -> "AsyncSandboxHandle":
        return AsyncSandboxHandle(self, await self.create(**create))

    def handle(self, box: Sandbox) -> "AsyncSandboxHandle":
        return AsyncSandboxHandle(self, box)

    async def set_timeout(self, sandbox_id: str, seconds: int, *, region: Optional[str] = None) -> SandboxLifetime:
        raw = await self._do(_ops.set_timeout(sandbox_id, seconds), region, idempotency_key=f"timeout-{sandbox_id}-{seconds}-{secrets.token_hex(4)}")
        return _ops.parse_lifetime(raw, sandbox_id)

    async def metrics(self, sandbox_id: str, *, region: Optional[str] = None) -> SandboxMetrics:
        return _ops.parse_metrics(await self._do(_ops.metrics(sandbox_id), region) or {})

    async def preview_url(self, sandbox_id: str, port: int, *, visibility: str = "team", ttl_seconds: Optional[int] = None, region: Optional[str] = None) -> str:
        await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports", region=region, json_body={"port": port})
        body: Raw = {"visibility": visibility}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports/{seg(str(port))}/preview-links", region=region, json_body=body)
        return str((raw or {}).get("url") or "")

    # Commands ------------------------------------------------------------------

    async def run(
        self,
        sandbox_id: str,
        command: Union[str, Sequence[str]],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: int = 60,
        stdin: Union[bytes, str, None] = None,
        on_stdout: Optional[Callback] = None,
        on_stderr: Optional[Callback] = None,
        region: Optional[str] = None,
    ) -> RunResult:
        """Runs a command and returns its result; with ``on_stdout``/``on_stderr`` the output arrives live."""
        from ._services import _run_result, shell_command

        if on_stdout is not None or on_stderr is not None:
            handle = await self.start_command(sandbox_id, command, env=env, workdir=workdir, timeout=timeout, stdin=stdin, region=region)
            return await handle.wait(on_stdout=on_stdout, on_stderr=on_stderr)
        argv = shell_command(command) if isinstance(command, str) else list(command)
        body: Raw = {"command": argv, "timeout_sec": timeout}
        if env is not None:
            body["env"] = dict(env)
        if workdir is not None:
            body["workdir"] = workdir
        if stdin is not None:
            body["stdin"] = _b64(stdin)
        # A box still restoring its /workspace (409 sandbox_restoring: nothing ran) is asked again.
        deadline = time.monotonic() + _lc.RESTORING_RETRY
        while True:
            try:
                raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec", region=region, json_body=body, timeout=timeout + _EXEC_MARGIN)
                break
            except SandscaleError as e:
                after = _lc.restoring_wait(e)
                if after is None or time.monotonic() >= deadline:
                    raise
                await self._t.asleep(after)
        return _run_result(raw, str(raw.get("stdout") or ""), str(raw.get("stderr") or ""), False)

    async def start_command(
        self,
        sandbox_id: str,
        command: Union[str, Sequence[str]],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: int = 60,
        stdin: Union[bytes, str, None] = None,
        region: Optional[str] = None,
    ) -> "AsyncCommandHandle":
        from ._services import shell_command

        argv = shell_command(command) if isinstance(command, str) else list(command)
        req = _ops.start_command(sandbox_id, argv, env, workdir, timeout, _b64(stdin) if stdin is not None else None)
        run_id = _ops.run_id_of(await self._do(req, region) or {})
        return AsyncCommandHandle(self, sandbox_id, run_id, self._t.region_of(region))

    async def logs(
        self,
        sandbox_id: str,
        run_id: str,
        *,
        from_chunk: Optional[int] = None,
        region: Optional[str] = None,
        on_done: Optional[Callable[[RunEnd], None]] = None,
    ) -> AsyncIterator[OutputChunk]:
        """Streams a run's output, resuming after a dropped connection."""
        path = f"/api/v1/sandbox/instances/{seg(sandbox_id)}/logs"
        reconnects = 0
        while True:
            done = False
            event, data = "message", []
            try:
                async for line in self._t.stream_lines(path, region=region, query={"run_id": run_id, "from_chunk": from_chunk}):
                    if line.startswith("event:"):
                        event = line[6:].strip()
                    elif line.startswith("data:"):
                        data.append(line[5:].removeprefix(" "))
                    elif line == "" and data:
                        payload = _json_object("\n".join(data))
                        kind, event, data = event, "message", []
                        if kind == "done":
                            done = True
                            if on_done is not None:
                                on_done(RunEnd.from_raw(run_id, payload))
                            break
                        if kind == "error":
                            raise ServerError(503, str(payload.get("code") or "stream_error"), str(payload.get("message") or "the output stream ended with an error"))
                        if kind == "chunk" and isinstance(payload.get("data"), str):
                            index = int(payload.get("chunk_index") or 0)
                            from_chunk = index + 1
                            yield OutputChunk(stream="stderr" if payload.get("stream") == "stderr" else "stdout", data=payload["data"], chunk_index=index)
            except SandscaleError as e:
                if e.status != 0 or reconnects >= _LOG_RECONNECTS:
                    raise
            if done:
                return
            if reconnects >= _LOG_RECONNECTS:
                raise ServerError(0, "stream_ended", "the output stream ended before the run did")
            reconnects += 1

    async def run_output(self, run_id: str, *, view: Optional[str] = None, region: Optional[str] = None, **options: Any) -> RunOutput:
        """Reads a run's kept output, or part of it with ``view`` (as the sync ``run_output``)."""
        query: Optional[Raw] = None
        if view is not None:
            names = {"from_line": "from", "to_line": "to"}
            query = {"view": view, **{names.get(k, k): v for k, v in options.items()}}
        raw = await self._t.request("GET", f"/api/v1/sandbox/runs/{seg(run_id)}/output", query=query, region=region)
        return RunOutput.from_raw(raw)

    async def run_batch(
        self,
        sandbox_id: str,
        commands: Sequence[Any],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: int = 60,
        max_parallel: Optional[int] = None,
        fail_fast: bool = False,
        tail_bytes: Optional[int] = None,
        wait: bool = True,
        region: Optional[str] = None,
    ) -> BatchResult:
        """Runs several commands at once in one sandbox (as the sync ``run_batch``)."""
        body = _ops.batch_body(commands, env, workdir, timeout, max_parallel, fail_fast, tail_bytes, wait)
        raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec/batch", region=region,
                                    json_body=body, timeout=_ops.BATCH_MAX_SECONDS)
        return BatchResult.from_raw(raw)

    async def batch(self, sandbox_id: str, batch_id: str, *, wait: Optional[int] = None, tail_bytes: Optional[int] = None,
                    region: Optional[str] = None) -> BatchResult:
        raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec/batch/{seg(batch_id)}", region=region,
                                    query={"wait": wait, "tail_bytes": tail_bytes}, timeout=(wait or 0) + _EXEC_MARGIN)
        return BatchResult.from_raw(raw)

    async def get_run(self, run_id: str, *, region: Optional[str] = None) -> Raw:
        return await self._do(_ops.get_run(run_id), region) or {}

    async def list_commands(self, sandbox_id: str, *, region: Optional[str] = None) -> List[CommandInfo]:
        return _ops.parse_commands(await self._do(_ops.list_commands(sandbox_id), region) or {})

    async def cancel_run(self, run_id: str, *, region: Optional[str] = None) -> bool:
        try:
            await self._do(_ops.cancel_run(run_id), region)
            return True
        except SandscaleError as e:
            if _ops.already_finished(e):
                return False
            raise

    # Live usage -----------------------------------------------------------------

    async def usage(self, sandbox_id: str, *, processes: Optional[int] = None, start: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """The sandbox's live usage: samples and processes by CPU and memory (as the sync ``usage``)."""
        result: Raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/metrics", region=region,
                                            query={"processes": processes, "start": start})
        return result

    # Test results as data (#2603) --------------------------------------------

    async def run_test_results(self, run_id: str, *, format: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """A finished run's output read as test results (as the sync ``run_test_results``)."""
        result: Raw = await self._t.request("GET", f"/api/v1/sandbox/runs/{seg(run_id)}/test-results", region=region,
                                            query={"format": format} if format else None)
        return result

    async def test_results(self, sandbox_id: str, path: str, *, format: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """A report file the sandbox wrote read as test results (as the sync ``test_results``)."""
        query: Raw = {"path": path}
        if format:
            query["format"] = format
        result: Raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/test-results", region=region, query=query)
        return result

    # Git through the SCM connection (#2604) ----------------------------------

    async def open(self, repository: str, *, ref: Optional[str] = None, pull_request: Optional[int] = None,
                   template_id: Optional[str] = None, name: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """Opens a repository in a new sandbox (as the sync ``open``)."""
        body: Raw = {"repository": repository}
        for key, value in (("ref", ref), ("pull_request", pull_request), ("template_id", template_id), ("name", name)):
            if value is not None:
                body[key] = value
        result: Raw = await self._t.request("POST", "/api/v1/sandbox/open", region=region, json_body=body)
        return result

    # Issue links (Linear, Jira) ---------------------------------------------

    async def issue_trackers(self, *, region: Optional[str] = None) -> List[Raw]:
        """The connected Linear workspaces and Jira sites (as the sync ``issue_trackers``)."""
        raw: Raw = await self._t.request("GET", "/api/v1/sandbox/issue-trackers", region=region)
        return [c for c in (raw.get("connections") or []) if isinstance(c, dict)]

    async def link_issue(self, issue: str, target_kind: str, target_id: str, *, provider: Optional[str] = None,
                         region: Optional[str] = None) -> Raw:
        """Links a run, sandbox or pull request to an issue (as the sync ``link_issue``)."""
        body: Raw = {"issue": issue, "target_kind": target_kind, "target_id": target_id}
        if provider is not None:
            body["provider"] = provider
        result: Raw = await self._t.request("POST", "/api/v1/sandbox/issue-links", region=region, json_body=body)
        return result

    async def issue_links(self, *, provider: Optional[str] = None, target_kind: Optional[str] = None, target_id: Optional[str] = None,
                          issue_key: Optional[str] = None, region: Optional[str] = None) -> List[Raw]:
        """The organization's issue links, newest first (as the sync ``issue_links``)."""
        params = {k: v for k, v in {"provider": provider, "target_kind": target_kind, "target_id": target_id, "issue_key": issue_key}.items() if v}
        raw: Raw = await self._t.request("GET", "/api/v1/sandbox/issue-links", region=region, query=params or None)
        return [link for link in (raw.get("links") or []) if isinstance(link, dict)]

    async def unlink_issue(self, link_id: str, *, region: Optional[str] = None) -> None:
        """Removes an issue link you made (as the sync ``unlink_issue``)."""
        await self._t.request("DELETE", f"/api/v1/sandbox/issue-links/{seg(link_id)}", region=region)

    async def git_grant(self, sandbox_id: str, repository: str, *, connection_id: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """Lets the sandbox reach a repository through the organization's SCM connection (as the sync ``git_grant``)."""
        body: Raw = {"repository": repository}
        if connection_id:
            body["connection_id"] = connection_id
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories", region=region, json_body=body)
        return result

    async def git_clone(self, sandbox_id: str, repository: str, *, dir: Optional[str] = None, connection_id: Optional[str] = None,
                        region: Optional[str] = None) -> Raw:
        """Clones a repository into the sandbox through a source connection (as the sync
        ``git_clone``): grants it, points git's usual URL at the grant and runs ``git clone``. No
        token enters the sandbox. Returns the grant with ``exit_code`` and ``stderr`` of the clone."""
        grant = await self.git_grant(sandbox_id, repository, connection_id=connection_id, region=region)
        for line in grant.get("git_config") or []:
            at = str(line).rfind(".insteadOf=")
            if at < 0:
                continue
            await self.run(sandbox_id, ["git", "config", "--global", "--add", line[: at + len(".insteadOf")], line[at + len(".insteadOf="):]], region=region)
        target = dir or repository.rstrip("/").split("/")[-1]
        res = await self.run(sandbox_id, ["git", "clone", str(grant.get("clone_url", "")), target], timeout=600, region=region)
        out: Raw = dict(grant)
        out["exit_code"], out["stderr"] = res.exit_code, res.stderr
        return out

    async def git_grants(self, sandbox_id: str, *, region: Optional[str] = None) -> List[Raw]:
        raw: Raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories", region=region)
        return [g for g in ((raw or {}).get("repositories") or []) if isinstance(g, dict)]

    async def git_end_grant(self, sandbox_id: str, grant_id: str, *, region: Optional[str] = None) -> None:
        await self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories/{seg(grant_id)}", region=region)

    async def git_pull_request(self, sandbox_id: str, grant_id: str, branch: str, title: str, *, body: Optional[str] = None,
                               base: Optional[str] = None, region: Optional[str] = None) -> Raw:
        req: Raw = {"grant_id": grant_id, "branch": branch, "title": title}
        if body is not None:
            req["body"] = body
        if base is not None:
            req["base"] = base
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/pull-requests", region=region, json_body=req)
        return result

    async def git_publish(self, sandbox_id: str, branch: str, title: str, *, grant_id: Optional[str] = None, repository: Optional[str] = None,
                          dir: Optional[str] = None, message: Optional[str] = None, body: Optional[str] = None, base: Optional[str] = None,
                          region: Optional[str] = None) -> Raw:
        req: Raw = {"branch": branch, "title": title}
        for k, v in (("grant_id", grant_id), ("repository", repository), ("dir", dir), ("message", message), ("body", body), ("base", base)):
            if v is not None:
                req[k] = v
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/publish", region=region, json_body=req)
        return result

    async def source_available_repositories(self, source_id: str, *, region: Optional[str] = None) -> Raw:
        raw: Raw = await self._t.request("GET", f"/api/v1/sandbox/sources/{seg(source_id)}/available-repositories", region=region)
        return raw

    # Files ---------------------------------------------------------------------

    async def write_file(self, sandbox_id: str, path: str, data: Union[bytes, str], *, mode: Optional[str] = None, region: Optional[str] = None) -> None:
        body: Raw = {"path": path, "content": _b64(data)}
        if mode:
            body["mode"] = mode
        await self._t.request("PUT", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, json_body=body)

    async def read_file(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bytes:
        raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, query={"path": path})
        if raw.get("type") != "file":
            raise SandscaleError(400, "not_a_file", f"{path} is not a regular file")
        return base64.b64decode(raw.get("content") or "")

    async def read_text(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> str:
        return (await self.read_file(sandbox_id, path, region=region)).decode("utf-8")

    def read_stream(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> AsyncIterator[bytes]:
        return self._t.stream_bytes(f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, query={"path": path, "raw": 1})

    async def write_stream(self, sandbox_id: str, path: str, data: Any, *, mode: Optional[str] = None, region: Optional[str] = None) -> None:
        """Streams a file in from bytes or an async iterable of chunks."""
        await self._t.request_raw("PUT", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region,
                                  query={"path": path, "mode": mode}, body=data, timeout=_TRANSFER_TIMEOUT)

    async def write_files(self, sandbox_id: str, files: Sequence[Any], *, dir: str = "/workspace", region: Optional[str] = None) -> Raw:
        entries = _ops.entries_of(files)
        req = _ops.project(sandbox_id, dir)
        raw = await self._t.request_raw(req.method, req.path, region=region, query=req.query, body=_ops.tar_gz(entries, dir), timeout=600.0)
        try:
            parsed = json.loads(raw) if raw else None
        except ValueError:
            parsed = None
        return _ops.parse_project(parsed if isinstance(parsed, dict) else None, len(entries))

    async def upload_link(
        self,
        sandbox_id: str,
        *,
        kind: Optional[str] = None,
        dir: Optional[str] = None,
        path: Optional[str] = None,
        mode: Optional[str] = None,
        max_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> "_upload.UploadLink":
        """A single-use upload link (5 minutes) a local tool fills with one PUT of its
        ``content_type`` and no credential: ``kind="archive"`` (a gzip tar archive unpacked into
        ``dir``, default /workspace/project) or ``kind="file"`` (raw bytes written to ``path``).
        Only a person's own sign-in or an API key gets one."""
        req = _upload.link_request(sandbox_id, kind=kind, dir=dir, path=path, mode=mode, max_bytes=max_bytes)
        return _upload.parse_link(await self._do(req, region))

    async def fill_upload_link(self, link: "_upload.UploadLink", data: bytes, *, region: Optional[str] = None) -> "_upload.UploadLinkResult":
        """Fills an upload link with one PUT and no credential. 404 means the link was refused:
        ask for a new one."""
        raw = await self._t.aput_link(_upload.check_link_path(link.path), data, content_type=link.content_type, region=region, timeout=600.0)
        return _upload.parse_result(raw, link)

    async def upload_folder(
        self,
        sandbox_id: str,
        local_dir: str,
        *,
        dir: Optional[str] = None,
        max_part_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> "_upload.UploadFolderResult":
        """Uploads a local folder fast: gzip tar archives of at most 64 MiB, each sent to its own
        upload link with no credential, unpacked into ``dir`` (default /workspace/project). ``.git``
        is left out; the server applies the folder's .gitignore files and its secret file rules to
        every part. Files above 32 MiB are left out and listed in ``too_large``."""
        max_part = _upload.check_max_part(max_part_bytes)
        plan = _upload.plan_folder(local_dir)
        out = _upload.UploadFolderResult(too_large=plan.too_large, not_regular=plan.not_regular)
        for part, files, size in _upload.pack_parts(plan, max_part):
            for attempt in range(1, _upload.PART_ATTEMPTS + 1):
                link = await self.upload_link(sandbox_id, kind="archive", dir=dir, max_bytes=len(part), region=region)
                try:
                    out.parts.append(await self.fill_upload_link(link, part, region=region))
                    break
                except SandscaleError as e:
                    if attempt >= _upload.PART_ATTEMPTS or not _upload.retryable(e):
                        raise
                    await self._t.asleep(0.5 * attempt)
            out.files += files
            out.bytes += size
        return out

    async def stat(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> FileInfo:
        return FileInfo.from_raw(await self._do(_ops.stat(sandbox_id, path), region))

    async def exists(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bool:
        try:
            await self.stat(sandbox_id, path, region=region)
            return True
        except SandscaleError as e:
            if _ops.file_not_found(e):
                return False
            raise

    async def remove(self, sandbox_id: str, path: str, *, recursive: bool = False, region: Optional[str] = None) -> bool:
        return bool((await self._do(_ops.remove(sandbox_id, path, recursive), region) or {}).get("removed"))

    async def rename(self, sandbox_id: str, src: str, dst: str, *, overwrite: bool = False, region: Optional[str] = None) -> FileInfo:
        raw = await self._do(_ops.rename(sandbox_id, src, dst, overwrite), region) or {}
        return FileInfo.from_raw(raw.get("entry") or {})

    async def make_dir(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bool:
        return bool((await self._do(_ops.make_dir(sandbox_id, path), region) or {}).get("created"))

    async def list_tree(self, sandbox_id: str, path: str, *, depth: int = 1, region: Optional[str] = None) -> FileListing:
        return _ops.parse_listing(await self._do(_ops.list_tree(sandbox_id, path, depth), region), path, depth)

    # Sessions ------------------------------------------------------------------

    async def start_session(self, sandbox_id: str, command: Optional[Union[str, Sequence[str]]] = None, *, pty: bool = False,
                            rows: Optional[int] = None, cols: Optional[int] = None, env: Optional[Mapping[str, str]] = None,
                            workdir: Optional[str] = None, timeout_seconds: Optional[int] = None, region: Optional[str] = None) -> Raw:
        body: Raw = {}
        if command is not None:
            body["command"] = ["sh", "-c", command] if isinstance(command, str) else list(command)
        for key, value in (("pty", True if pty else None), ("rows", rows), ("cols", cols), ("workdir", workdir), ("timeout_sec", timeout_seconds)):
            if value is not None:
                body[key] = value
        if env is not None:
            body["env"] = dict(env)
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions", region=region, json_body=body)
        return result

    async def send_session_input(self, sandbox_id: str, session_id: str, data: Union[str, bytes], *, eof: bool = False, region: Optional[str] = None) -> Raw:
        body: Raw = {"data": data} if isinstance(data, str) else {"data_base64": base64.b64encode(data).decode()}
        if eof:
            body["eof"] = True
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/input", region=region, json_body=body)
        return result

    async def read_session(self, sandbox_id: str, session_id: str, *, offset: Optional[int] = None, wait_seconds: Optional[int] = None,
                           max_bytes: Optional[int] = None, region: Optional[str] = None) -> Raw:
        query = {"offset": offset, "wait": wait_seconds, "max_bytes": max_bytes}
        result: Raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}", region=region, query=query)
        return result

    async def resize_session(self, sandbox_id: str, session_id: str, rows: int, cols: int, *, region: Optional[str] = None) -> Raw:
        result: Raw = await self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/resize", region=region, json_body={"rows": rows, "cols": cols})
        return result

    async def close_session(self, sandbox_id: str, session_id: str, *, region: Optional[str] = None) -> None:
        await self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}", region=region)

    async def list_sessions(self, sandbox_id: str, *, region: Optional[str] = None) -> List[Raw]:
        raw = await self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions", region=region)
        return [s for s in (raw or {}).get("sessions") or [] if isinstance(s, dict)]


class AsyncCommandHandle:
    """A command started without waiting, for asyncio (``AsyncSandboxes.start_command``)."""

    def __init__(self, s: AsyncSandboxes, sandbox_id: str, run_id: str, region: Optional[str]) -> None:
        self._s, self.sandbox_id, self.run_id, self.region = s, sandbox_id, run_id, region
        self.stdout = ""
        self.stderr = ""
        self._end: Optional[RunEnd] = None
        self._next: Optional[int] = None
        self._result: Optional[RunResult] = None
        from ._services import _LiveOutput

        self._live = _LiveOutput()

    async def output(self) -> AsyncIterator[OutputChunk]:
        async for chunk in self._s.logs(self.sandbox_id, self.run_id, from_chunk=self._next, region=self.region, on_done=self._done):
            self._next = chunk.chunk_index + 1
            if chunk.stream == "stderr":
                self.stderr += chunk.data
            else:
                self.stdout += chunk.data
            self._live.arrived(chunk.data)
            yield chunk

    def _done(self, end: RunEnd) -> None:
        self._end = end
        self._live.ended()

    async def wait(self, *, on_stdout: Optional[Callback] = None, on_stderr: Optional[Callback] = None) -> RunResult:
        if self._result is not None:
            return self._result
        async for chunk in self.output():
            self._live.call(on_stderr if chunk.stream == "stderr" else on_stdout, chunk.data)
        final = self._end.raw if self._end is not None and self._end.exit_code is not None else await self._s.get_run(self.run_id, region=self.region)
        from ._services import _run_result

        self._result = _run_result({**final, "run_id": self.run_id}, self.stdout, self.stderr, self._live.streamed)
        return self._result

    async def kill(self) -> bool:
        return await self._s.cancel_run(self.run_id, region=self.region)

    async def test_results(self, *, format: Optional[str] = None) -> Raw:
        """This command's output read as test results."""
        return await self._s.run_test_results(self.run_id, format=format, region=self.region)

    async def view(self, view: str = "tail", **options: Any) -> RunOutput:
        return await self._s.run_output(self.run_id, view=view, region=self.region, **options)


class _Bound:
    def __init__(self, s: AsyncSandboxes, sandbox_id: str, region: Optional[str]) -> None:
        self._s, self._id, self._r = s, sandbox_id, region


class AsyncSandboxFiles(_Bound):
    async def read(self, path: str) -> bytes:
        return await self._s.read_file(self._id, path, region=self._r)

    async def read_text(self, path: str) -> str:
        return await self._s.read_text(self._id, path, region=self._r)

    def read_stream(self, path: str) -> AsyncIterator[bytes]:
        return self._s.read_stream(self._id, path, region=self._r)

    async def write(self, path: str, data: Union[bytes, str], *, mode: Optional[str] = None) -> None:
        await self._s.write_file(self._id, path, data, mode=mode, region=self._r)

    async def write_stream(self, path: str, data: Any, *, mode: Optional[str] = None) -> None:
        await self._s.write_stream(self._id, path, data, mode=mode, region=self._r)

    async def write_files(self, files: Sequence[Any], *, dir: str = "/workspace") -> Raw:
        return await self._s.write_files(self._id, files, dir=dir, region=self._r)

    async def upload_link(self, **options: Any) -> "_upload.UploadLink":
        return await self._s.upload_link(self._id, region=self._r, **options)

    async def upload_folder(self, local_dir: str, **options: Any) -> "_upload.UploadFolderResult":
        return await self._s.upload_folder(self._id, local_dir, region=self._r, **options)

    async def list(self, path: str, *, depth: int = 1) -> List[ListEntry]:
        return (await self._s.list_tree(self._id, path, depth=depth, region=self._r)).entries

    async def stat(self, path: str) -> FileInfo:
        return await self._s.stat(self._id, path, region=self._r)

    async def exists(self, path: str) -> bool:
        return await self._s.exists(self._id, path, region=self._r)

    async def remove(self, path: str, *, recursive: bool = False) -> bool:
        return await self._s.remove(self._id, path, recursive=recursive, region=self._r)

    async def rename(self, src: str, dst: str, *, overwrite: bool = False) -> FileInfo:
        return await self._s.rename(self._id, src, dst, overwrite=overwrite, region=self._r)

    async def make_dir(self, path: str) -> bool:
        return await self._s.make_dir(self._id, path, region=self._r)

    async def test_results(self, path: str, *, format: Optional[str] = None) -> Raw:
        return await self._s.test_results(self._id, path, format=format, region=self._r)

class AsyncSandboxCommands(_Bound):
    async def run(self, command: Union[str, Sequence[str]], **options: Any) -> RunResult:
        return await self._s.run(self._id, command, region=self._r, **options)

    async def start(self, command: Union[str, Sequence[str]], **options: Any) -> AsyncCommandHandle:
        return await self._s.start_command(self._id, command, region=self._r, **options)

    async def run_batch(self, commands: Sequence[Any], **options: Any) -> BatchResult:
        return await self._s.run_batch(self._id, commands, region=self._r, **options)

    async def batch(self, batch_id: str, **options: Any) -> BatchResult:
        return await self._s.batch(self._id, batch_id, region=self._r, **options)

    def connect(self, run_id: str) -> AsyncCommandHandle:
        return AsyncCommandHandle(self._s, self._id, run_id, self._r)

    async def list(self) -> List[CommandInfo]:
        return await self._s.list_commands(self._id, region=self._r)

    async def kill(self, run_id: str) -> bool:
        return await self._s.cancel_run(run_id, region=self._r)


class AsyncSandboxSessions(_Bound):
    async def start(self, command: Optional[Union[str, Sequence[str]]] = None, **options: Any) -> Raw:
        return await self._s.start_session(self._id, command, region=self._r, **options)

    async def send_stdin(self, session_id: str, data: Union[str, bytes], *, eof: bool = False) -> Raw:
        return await self._s.send_session_input(self._id, session_id, data, eof=eof, region=self._r)

    async def close_stdin(self, session_id: str) -> Raw:
        return await self._s.send_session_input(self._id, session_id, "", eof=True, region=self._r)

    async def read(self, session_id: str, **options: Any) -> Raw:
        return await self._s.read_session(self._id, session_id, region=self._r, **options)

    async def resize(self, session_id: str, rows: int, cols: int) -> Raw:
        return await self._s.resize_session(self._id, session_id, rows, cols, region=self._r)

    async def kill(self, session_id: str) -> None:
        await self._s.close_session(self._id, session_id, region=self._r)

    async def list(self) -> List[Raw]:
        return await self._s.list_sessions(self._id, region=self._r)


class AsyncSandboxGit(_Bound):
    """One sandbox's repository access, for asyncio (``box.git``)."""

    async def grant(self, repository: str, *, connection_id: Optional[str] = None) -> Raw:
        return await self._s.git_grant(self._id, repository, connection_id=connection_id, region=self._r)

    async def grants(self) -> List[Raw]:
        return await self._s.git_grants(self._id, region=self._r)

    async def end(self, grant_id: str) -> None:
        await self._s.git_end_grant(self._id, grant_id, region=self._r)

    async def pull_request(self, grant_id: str, branch: str, title: str, *, body: Optional[str] = None, base: Optional[str] = None) -> Raw:
        return await self._s.git_pull_request(self._id, grant_id, branch, title, body=body, base=base, region=self._r)

    async def publish(self, branch: str, title: str, *, grant_id: Optional[str] = None, repository: Optional[str] = None,
                      dir: Optional[str] = None, message: Optional[str] = None, body: Optional[str] = None, base: Optional[str] = None) -> Raw:
        return await self._s.git_publish(self._id, branch, title, grant_id=grant_id, repository=repository, dir=dir, message=message,
                                         body=body, base=base, region=self._r)


class AsyncSandboxHandle:
    """One sandbox with its files, commands and sessions, for asyncio."""

    def __init__(self, s: AsyncSandboxes, info: Sandbox) -> None:
        self._s = s
        self.info = info
        self.files = AsyncSandboxFiles(s, info.id, info.region)
        self.commands = AsyncSandboxCommands(s, info.id, info.region)
        self.sessions = AsyncSandboxSessions(s, info.id, info.region)
        self.git = AsyncSandboxGit(s, info.id, info.region)

    @property
    def id(self) -> str:
        return self.info.id

    @property
    def region(self) -> Optional[str]:
        return self.info.region

    async def refresh(self) -> Sandbox:
        self.info = await self._s.get(self.id, region=self.region)
        return self.info

    async def is_running(self) -> bool:
        return (await self.refresh()).status == "running"

    async def upload_folder(self, local_dir: str, **options: Any) -> "_upload.UploadFolderResult":
        return await self.files.upload_folder(local_dir, **options)

    async def kill(self) -> None:
        try:
            await self._s.stop(self.id, region=self.region)
        except SandscaleError as e:
            if not _ops.ended_or_gone(e):
                raise

    async def set_timeout(self, seconds: int) -> SandboxLifetime:
        return await self._s.set_timeout(self.id, seconds, region=self.region)

    async def preview_url(self, port: int, **options: Any) -> str:
        return await self._s.preview_url(self.id, port, region=self.region, **options)

    async def metrics(self) -> SandboxMetrics:
        return await self._s.metrics(self.id, region=self.region)

    async def usage(self, *, processes: Optional[int] = None) -> Raw:
        return await self._s.usage(self.id, processes=processes, region=self.region)

    async def pause(self) -> Raw:
        result: Raw = await self._s.pause(self.id, region=self.region)
        return result

    async def resume(self) -> Raw:
        return await self._s.resume(self.id, region=self.region)

    async def fork(self, count: int, **options: Any) -> "tuple[Fork, List[AsyncSandboxHandle]]":
        fork = await self._s.fork(self.id, count, region=self.region, **options)
        children = [AsyncSandboxHandle(self._s, Sandbox(id=c.id, status=c.status, raw={}, region=self.region)) for c in fork.children if c.status == "running"]
        return fork, children

    async def list_forks(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> ForkPage:
        return await self._s.list_forks(self.id, limit=limit, cursor=cursor, region=self.region)


class AsyncSandscale:
    """The Sandscale client for asyncio: ``sandboxes`` with the sync client's names, awaited::

        async with AsyncSandscale() as sandscale:
            box = await sandscale.sandboxes.start(template="builtin:python")
            result = await (await box.commands.start("python -V")).wait()
            await box.kill()

    The arguments are the sync ``Sandscale``'s; ``http_client`` is an ``httpx.AsyncClient``.
    """

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        token: Optional[TokenSource] = None,
        base_url: Optional[str] = None,
        org_id: Optional[str] = None,
        region: Optional[str] = None,
        region_urls: Optional[Mapping[str, str]] = None,
        timeout: float = 60.0,
        max_retries: int = 2,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.transport = AsyncTransport(
            api_key=api_key, token=token, base_url=base_url, org_id=org_id, region=region,
            region_urls=region_urls, timeout=timeout, max_retries=max_retries, http_client=http_client,
        )
        self.sandboxes = AsyncSandboxes(self.transport)

    async def call(self, method: str, path: str, *, region: Optional[str] = None, query: Optional[Dict[str, Any]] = None,
                   json_body: Any = None, idempotency_key: Optional[str] = None) -> Any:
        """Any Sandscale API route, as the caller, with the client's retries and errors."""
        return await self.transport.request(method, path, region=region, query=query, json_body=json_body, idempotency_key=idempotency_key)

    async def aclose(self) -> None:
        await self.transport.aclose()

    async def __aenter__(self) -> "AsyncSandscale":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()
