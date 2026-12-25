# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Sandboxes, volumes, caches, workspaces and build hosts."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import secrets
import time
from typing import Any, Callable, Iterator, List, Mapping, Optional, Sequence, TypeVar, Union

from ._processes import (
    PROCESS_KILL_SCRIPT,
    PROCESS_LIST_SCRIPT,
    PROCESS_LOGS_SCRIPT,
    PROCESS_START_SCRIPT,
    PROCESS_WAIT_PORT_SCRIPT,
)
from ._handle import SandboxOps
from . import _lifecycle as _lc
from . import _workspace_runs as _wr
from ._privnet import PrivateNetworkMembership, PrivateService, PrivateServices, service_body
from ._transport import Transport, seg
from .errors import SandboxWakingError, SandscaleError, ServerError
from .lease_exec import LeaseExecResult, LeaseRunOutput
from .admin_models import (
    AppShareResult,
    BackupVerification,
    CacheView,
    LeaseArtifact,
    LeaseRun,
    OpenLink,
    PortExposure,
    PreviewLink,
    PublicPreviewStatus,
    SandboxSshCertificate,
    SandboxSshInfo,
    WorkspaceApp,
    WorkspaceBackup,
)
from .models import (
    BatchResult,
    DependencyCache,
    CacheResult,
    ConnectInfo,
    FileEntry,
    Fork,
    ForkChild,
    Lease,
    LeaseConnectInfo,
    ListResult,
    Notice,
    OutputChunk,
    Pool,
    RegionPage,
    RunEnd,
    RunOutput,
    RunResult,
    Sandbox,
    SandboxActivity,
    ComputeActivity,
    Snapshot,
    SnapshotBatch,
    SSHCertificate,
    VaultEnvRef,
    Volume,
    VolumeAttachment,
    Workspace,
    WorkspaceBuild,
    parse_time,
)

T = TypeVar("T")
Raw = dict[str, Any]
# keep_awake retries a sandbox that is still waking this often, waiting at most this long each time.
_WAKING_RETRIES = 3
_WAKING_MAX_WAIT = 10.0
Callback = Callable[[str], None]

# The server waits for the command up to its timeout plus a 30 s worker margin.
_EXEC_MARGIN = 30.0
# The longest a batch may take as a whole (the server's bound, batch_too_long above it).
_BATCH_MAX_SECONDS = 3600.0 + 45.0
_LOG_RECONNECTS = 3


def list_across_regions(
    t: Transport, region: Optional[str], one: Callable[[Optional[str]], tuple[list[T], RegionPage]]
) -> ListResult[T]:
    """One list call per live region (or the named one), merged."""
    named = t.region_of(region)
    if named is not None:
        data, page = one(named)
        return ListResult(data=data, pages=[page])
    try:
        regions: list[Optional[str]] = list(t.live_regions())
    except SandscaleError:
        regions = []
    if not regions:
        regions = [None]  # a single-region installation
    out: ListResult[T] = ListResult()
    for r in regions:
        try:
            data, page = one(r)
        except SandscaleError as e:
            out.pages.append(RegionPage(region=r, error=e))
            continue
        out.data.extend(data)
        out.pages.append(page)
    if all(p.error is not None for p in out.pages):
        error = out.pages[0].error
        assert error is not None
        raise error
    return out


def list_query(
    status: Optional[str],
    project_id: Optional[str],
    labels: Optional[Mapping[str, str]],
    metadata: Optional[Mapping[str, str]],
    template: Optional[str],
    started_after: Any,
    limit: Optional[int],
    cursor: Optional[str],
) -> dict[str, Any]:
    """The query of a sandbox list with its filters."""
    from datetime import datetime, timezone

    if isinstance(started_after, datetime):
        moment = started_after if started_after.tzinfo else started_after.replace(tzinfo=timezone.utc)
        started_after = moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    query: dict[str, Any] = {"status": status, "project_id": project_id, "template": template, "started_after": started_after,
                             "limit": limit, "cursor": cursor}
    for prefix, pairs in (("label", labels), ("metadata", metadata)):
        for key, value in (pairs or {}).items():
            query[f"{prefix}.{key}"] = value
    return query


def _b64(data: Union[bytes, str]) -> str:
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode("ascii")


@dataclass
class ProcessStart:
    """A background process of a sandbox, just started (``Sandboxes.start_process``)."""

    process_id: str
    pid: int


@dataclass
class ProcessInfo:
    """A background process of a sandbox: state is ``running``, ``exited`` (with ``exit_code``) or ``lost``."""

    process_id: str
    state: str
    command: str
    exit_code: Optional[int] = None
    pid: Optional[int] = None
    started_at: Optional[int] = None
    ended_at: Optional[int] = None
    duration_seconds: Optional[int] = None
    last_line: Optional[str] = None


@dataclass
class ProcessLogs:
    """A read of a background process's output (``Sandboxes.process_logs``)."""

    process_id: str
    state: str
    text: str
    #: Pass as ``offset`` to read on from here.
    next_offset: int
    log_bytes: int
    exit_code: Optional[int] = None


#: How long one streamed file transfer may take (the server bounds it at 30 minutes).
_TRANSFER_TIMEOUT = 1800.0

# Runs a shell line with bash -lc where the sandbox's image has bash, else sh -c (the server's
# sandboxwire.ShellCommand); the line is an argument, so its quoting and exit code are kept.
SHELL_SCRIPT = 'command -v bash >/dev/null 2>&1 && exec bash -lc "$1"; exec sh -c "$1"'


def shell_command(line: str) -> list[str]:
    return ["sh", "-c", SHELL_SCRIPT, "sh", line]


#: The most sandboxes one batch from a snapshot starts (the server's bound).
MAX_SNAPSHOT_BATCH = 64
#: How long ``create_many`` waits for its answer: the server bounds the whole batch to 4 minutes.
SNAPSHOT_BATCH_TIMEOUT = 300.0


def create_many_body(
    count: int,
    *,
    snapshot_id: Optional[str],
    template: Optional[str],
    cpu_count: Optional[int],
    memory_mb: Optional[int],
    disk_mb: Optional[int],
    timeout_seconds: Optional[int],
    command: Optional[Sequence[str]],
    name: Optional[str],
    labels: Optional[Mapping[str, str]],
    metadata: Optional[Mapping[str, str]],
    network: Optional[str],
    image: Optional[str],
) -> dict[str, Any]:
    """The body of a batch from a snapshot; refuses one that names no snapshot or template."""
    if not snapshot_id and not template:
        raise SandscaleError(0, "invalid_request", "create_many starts sandboxes from a snapshot: pass snapshot_id, or template naming a template made from a snapshot")
    fields = {
        "count": count,
        "snapshot_id": snapshot_id,
        "template_id": template,
        "cpu_count": cpu_count,
        "mem_mb": memory_mb,
        "disk_mb": disk_mb,
        "ttl_seconds": timeout_seconds,
        "command": list(command) if command is not None else None,
        "name": name,
        "labels": dict(labels) if labels is not None else None,
        "metadata": dict(metadata) if metadata is not None else None,
        "network": network,
        "image": image,
    }
    return {k: v for k, v in fields.items() if v is not None}


class Sandboxes(SandboxOps):
    def __init__(self, t: Transport) -> None:
        self._t = t

    def create(
        self,
        *,
        template: Optional[str] = None,
        snapshot_id: Optional[str] = None,
        cpu_count: Optional[int] = None,
        memory_mb: Optional[int] = None,
        disk_mb: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        env: Optional[Mapping[str, str]] = None,
        vault_env: Optional[Sequence[Union[VaultEnvRef, Mapping[str, str]]]] = None,
        command: Optional[Sequence[str]] = None,
        name: Optional[str] = None,
        labels: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, str]] = None,
        network: Optional[str] = None,
        image: Optional[str] = None,
        runtime: Optional[str] = None,
        environment_id: Optional[str] = None,
        repo: Optional[str] = None,
        ref: Optional[str] = None,
        caches: bool = False,
        private_network: Optional[bool] = None,
        services: Optional[Sequence[Union[PrivateService, Mapping[str, Any]]]] = None,
        idempotency_key: Optional[str] = None,
        region: Optional[str] = None,
        queue: Optional[bool] = None,
        priority: Optional[int] = None,
        wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Sandbox:
        """Starts a sandbox. Limits, entitlement and policy are decided by the server.

        ``queue=True`` asks that a start the plan's concurrent boxes, the region's capacity or the
        fair share holds back waits in the start queue instead of being refused (the server
        decides which limits queue); ``priority`` (0 to 9, higher first) orders the
        organization's own queue. A start held back answers a sandbox with status ``queued``, no
        id, and the queued start in ``raw["queued"]``: follow it with
        ``client.parallel.queued_start``.

        ``repo`` starts it with a repository checked out: a repository of one of the
        organization's source connections, ``owner/name`` for GitHub or a GitLab project path such
        as ``group/sub/app``, at ``ref`` (a branch, tag or commit; left out is the default branch).
        The server clones it in the sandbox and no provider token reaches the sandbox or this SDK;
        the answer's ``repo`` says where it is and ``start`` whether the sandbox was ``warm`` or
        ``cold``. A repository no connection covers is refused with 404 ``repository_not_covered``
        and nothing is started.

        ``caches=True`` (with ``repo`` only) also restores the organization's dependency caches
        for the lockfiles in the checkout (``repo.caches``, each restored entry with
        ``saved_by``). It is off unless asked: an entry is whatever a member of the organization
        saved first under the lockfile's key, so restoring it trusts that member's files.

        ``idempotency_key`` makes the start safe to retry: the same key starts one sandbox (the
        server stores it per organization), and a connection error or a 429, 502, 503 or 504 is
        retried automatically. Left out, a key of this call's own is sent, the same on every
        retry of it.

        A start from a snapshot whose /workspace is still being restored answers ``restoring``;
        ``create`` then waits until the box is ``running`` (``wait_timeout`` seconds, default
        1800). ``wait=False`` returns the restoring box at once (commands sent to it wait for the
        restore). A box whose restore failed raises ``snapshot_restore_failed``.

        ``vault_env`` names Sandscale Vault values for the sandbox's environment
        (``VaultEnvRef(name, path, field)`` or a mapping with those keys). The server reads each
        as the caller and hands it to the sandbox only: values never pass through the SDK.

        ``network`` is the network mode (``none``, ``allowlist`` for the organization's hosts, or
        ``full`` for any public host on ports 80 and 443 on Pro and higher; ``capabilities()``
        says which the organization can use now),
        ``image`` an OCI image pinned by digest (``name@sha256:...``) on a worker that runs
        images of its own, ``runtime`` ``firecracker`` (or another runtime where allowed) and
        ``environment_id`` a cloud environment the launch options list.

        ``private_network`` joins the sandbox to its private network when it starts (placed on the
        worker of the network's running boxes; it waits in the start queue when that worker is
        full) and ``services`` is what it offers there (at most 16, each a name and a port)."""
        fields = {
            "template_id": template,
            "snapshot_id": snapshot_id,
            "cpu_count": cpu_count,
            "mem_mb": memory_mb,
            "disk_mb": disk_mb,
            "ttl_seconds": timeout_seconds,
            "env": dict(env) if env is not None else None,
            "vault_env": [_vault_ref(r) for r in vault_env] if vault_env is not None else None,
            "command": list(command) if command is not None else None,
            "name": name,
            "labels": dict(labels) if labels is not None else None,
            "metadata": dict(metadata) if metadata is not None else None,
            "network": network,
            "image": image,
            "runtime": runtime,
            "environment_id": environment_id,
            "queue": queue,
            "priority": priority,
            "repo": repo,
            "ref": ref,
            "caches": True if caches else None,
            "private_network": private_network,
            "services": service_body(services) if services is not None else None,
        }
        body = {k: v for k, v in fields.items() if v is not None}
        raw = self._t.request("POST", "/api/v1/sandbox/instances", region=region, json_body=body,
                              idempotency_key=idempotency_key or _lc.call_key("create"))
        if isinstance(raw, dict) and isinstance(raw.get("queued"), dict):
            return Sandbox(id="", status="queued", raw=raw, region=self._t.region_of(region))
        box = Sandbox.from_raw(raw, self._t.region_of(region))
        if box.status == "restoring" and wait:
            return self.wait_restored(box.id, region=region, timeout=wait_timeout)
        return box

    def wait_restored(self, sandbox_id: str, *, region: Optional[str] = None, timeout: Optional[float] = None) -> Sandbox:
        """Waits until a box started from a snapshot has its /workspace restored (``running``);
        raises ``snapshot_restore_failed`` when the server ended it because its restore failed."""
        deadline = time.monotonic() + (timeout if timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while True:
            box = self.get(sandbox_id, region=region)
            done = _lc.restored(box)
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                raise _lc.still_restoring(box)
            self._t.sleep(_lc.backoff(attempt))
            attempt += 1

    def create_many(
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
        """Starts ``count`` (1 to 64) sandboxes from one snapshot (``snapshot_id``, or a
        ``template`` made from a snapshot) in one call.

        Each box is admitted like a single start from the snapshot. Nothing waits in the queue:
        a box the plan's concurrent boxes, the region's capacity or any other check refuses is
        listed ``failed`` with its ``error_code``; start the rest with another batch once boxes
        have ended. ``name`` is given to each box with its number (``name-1``, ``name-2``, ...).
        A whole batch is refused with an error carrying the server's code
        (``snapshot_not_found``, ``snapshot_not_ready``, ``start_not_queueable``,
        ``invalid_request``, ``kill_switch_engaged``, ``snapshot_restore_failed``,
        ``snapshot_batches_busy`` with ``retry_after``, ``queue_full``, ``queue_unavailable``,
        ``not_sandscale``). It is sent with an ``Idempotency-Key`` (``idempotency_key``, or one of
        the call's own), so a retry never starts more boxes.

        The batch answers within about 20 seconds; while boxes are still starting (``complete``
        False) ``create_many`` reads the batch until every box started or failed (``wait_timeout``
        seconds, default 1800). ``wait=False`` returns the incomplete batch."""
        body = create_many_body(
            count, snapshot_id=snapshot_id, template=template, cpu_count=cpu_count, memory_mb=memory_mb, disk_mb=disk_mb,
            timeout_seconds=timeout_seconds, command=command, name=name, labels=labels, metadata=metadata, network=network, image=image,
        )
        raw = self._t.request("POST", "/api/v1/sandbox/batches", region=region, json_body=body, timeout=SNAPSHOT_BATCH_TIMEOUT,
                              idempotency_key=idempotency_key or _lc.call_key("batch"))
        batch = SnapshotBatch.from_raw(raw, self._t.region_of(region))
        deadline = time.monotonic() + (wait_timeout if wait_timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while wait and not batch.complete:
            if time.monotonic() >= deadline:
                raise _lc.still_starting(batch)
            self._t.sleep(_lc.backoff(attempt))
            attempt += 1
            read = self._t.request("GET", f"/api/v1/sandbox/batches/{seg(batch.batch_id)}", region=region)
            batch = SnapshotBatch.from_raw(_lc.batch_read(read, raw), batch.region)
        return batch

    def get(self, sandbox_id: str, *, region: Optional[str] = None) -> Sandbox:
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}", region=region)
        return Sandbox.from_raw(raw, self._t.region_of(region))

    def list(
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
        """Lists sandboxes: of one region when one is named, else of every live region. ``labels``
        and ``metadata`` keep the sandboxes carrying every pair, ``template`` a template id or a
        built-in name, ``started_after`` a ``datetime`` (or RFC 3339 text)."""
        query = list_query(status, project_id, labels, metadata, template, started_after, limit, cursor)

        def one(r: Optional[str]) -> tuple[list[Sandbox], RegionPage]:
            raw = self._t.request("GET", "/api/v1/sandbox/instances", region=r, query=query)
            data = [Sandbox.from_raw(s, r) for s in raw.get("data") or []]
            return data, RegionPage(region=r, has_more=bool(raw.get("has_more")), next_cursor=raw.get("next_cursor"))

        return list_across_regions(self._t, region, one)

    def activity(self, *, days: Optional[int] = None, region: Optional[str] = None) -> SandboxActivity:
        """Your own commands (one per exec) per UTC day for the last ``days`` days ending today
        (1 to 371, 365 by default), in one region. Other people's commands are never counted."""
        raw = self._t.request("GET", "/api/v1/sandbox/activity", region=region, query={"days": days})
        return SandboxActivity.from_raw(raw, self._t.region_of(region))

    def compute_activity(
        self, *, days: Optional[int] = None, scope: Optional[str] = None, region: Optional[str] = None
    ) -> ComputeActivity:
        """What you did on compute (sandbox commands and starts, batch runs, workspace sessions and
        commands, workstation sessions, build host leases and jobs, agent runs) per UTC day with the
        vCPU-hours each day used, in one region. ``days`` is 1 to 371 (365 by default); ``scope`` is
        ``"me"`` (default) or ``"organization"``, everyone in the organization for Owners and
        Administrators (no person is named). A Member asking for the organization gets a
        ``PermissionDeniedError`` with code ``forbidden``; a credential that acts for no person gets
        ``person_required``."""
        raw = self._t.request("GET", "/api/v1/sandbox/compute-activity", region=region, query={"days": days, "scope": scope})
        return ComputeActivity.from_raw(raw, self._t.region_of(region))

    def run_test_results(self, run_id: str, *, format: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """A finished run's output read as test results (``go test -json`` prints its report): the
        counts and every failed test with ``file``, ``line`` and ``message``."""
        query: Raw = {"format": format} if format else {}
        result: Raw = self._t.request("GET", f"/api/v1/sandbox/runs/{seg(run_id)}/test-results", region=region, query=query)
        return result

    def test_results(self, sandbox_id: str, path: str, *, format: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """A report file the sandbox wrote (JUnit XML, pytest or Jest/Vitest JSON, go test -json)
        read as test results."""
        query: Raw = {"path": path}
        if format:
            query["format"] = format
        result: Raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/test-results", region=region, query=query)
        return result

    def network(self, sandbox_id: str, *, region: Optional[str] = None) -> Raw:
        """What the sandbox's network reaches, the hosts added to it and by whom, and how to add
        more."""
        result: Raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/network", region=region)
        return result

    def add_hosts(self, sandbox_id: str, hosts: Sequence[str], *, region: Optional[str] = None) -> Raw:
        """Adds public hosts to the sandbox's allowlist and puts them in force at once, with no list
        and no approval. Only a sandbox started with network allowlist takes added hosts (its network
        mode never changes), and an agent or API key adds them only to its own person's sandboxes.
        At most 16 hosts per call and 32 per sandbox; refused hosts are answered in ``refused``."""
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/network/hosts", region=region,
                                      json_body={"hosts": list(hosts)})
        return result

    def remove_host(self, sandbox_id: str, host: str, *, region: Optional[str] = None) -> None:
        """Takes a host added to the sandbox away (the organization's own hosts are not removed here)."""
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/network/hosts/{seg(host)}", region=region)

    def open(self, repository: str, *, ref: Optional[str] = None, pull_request: Optional[int] = None,
             template_id: Optional[str] = None, name: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """Opens a repository in a new sandbox: starts one, grants
        it the repository through the source connection that covers it and starts cloning it into
        ``dir`` (a pull request's head, a ref or the default branch). Nothing starts when no source
        connection reaches the repository. Wait for ``clone_run_id`` before running commands in ``dir``."""
        body: Raw = {"repository": repository}
        for key, value in (("ref", ref), ("pull_request", pull_request), ("template_id", template_id), ("name", name)):
            if value is not None:
                body[key] = value
        result: Raw = self._t.request("POST", "/api/v1/sandbox/open", region=region, json_body=body)
        return result

    def git_grant(self, sandbox_id: str, repository: str, *, connection_id: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """Lets the sandbox reach a repository through the organization's SCM connection: the
        answer's ``clone_url`` works inside the sandbox with no token in it."""
        body: Raw = {"repository": repository}
        if connection_id:
            body["connection_id"] = connection_id
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories", region=region, json_body=body)
        return result

    def git_clone(self, sandbox_id: str, repository: str, *, dir: Optional[str] = None, connection_id: Optional[str] = None,
                  region: Optional[str] = None) -> Raw:
        """Clones a repository into the sandbox through a source connection: grants it, points git's
        usual URL at the grant and runs ``git clone``. No token enters the sandbox. Returns the grant
        with ``exit_code`` and ``stderr`` of the clone (0 is success)."""
        grant = self.git_grant(sandbox_id, repository, connection_id=connection_id, region=region)
        for line in grant.get("git_config") or []:
            at = str(line).rfind(".insteadOf=")
            if at < 0:
                continue
            self.run(sandbox_id, ["git", "config", "--global", "--add", line[: at + len(".insteadOf")], line[at + len(".insteadOf="):]], region=region)
        target = dir or repository.rstrip("/").split("/")[-1]
        res = self.run(sandbox_id, ["git", "clone", str(grant.get("clone_url", "")), target], timeout=600, region=region)
        out: Raw = dict(grant)
        out["exit_code"], out["stderr"] = res.exit_code, res.stderr
        return out

    def git_grants(self, sandbox_id: str, *, region: Optional[str] = None) -> List[Raw]:
        """The sandbox's repository grants."""
        raw: Raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories", region=region)
        return [g for g in (raw.get("repositories") or []) if isinstance(g, dict)]

    def git_end_grant(self, sandbox_id: str, grant_id: str, *, region: Optional[str] = None) -> None:
        """Ends a repository grant."""
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/repositories/{seg(grant_id)}", region=region)

    def git_pull_request(self, sandbox_id: str, grant_id: str, branch: str, title: str, *, body: Optional[str] = None,
                         base: Optional[str] = None, region: Optional[str] = None) -> Raw:
        """Opens a pull request from a branch the sandbox pushed, through write mode."""
        req: Raw = {"grant_id": grant_id, "branch": branch, "title": title}
        if body is not None:
            req["body"] = body
        if base is not None:
            req["base"] = base
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/pull-requests", region=region, json_body=req)
        return result

    def sources(self, *, region: Optional[str] = None) -> List[Raw]:
        """The organization's source connections: which
        repositories sandboxes may be granted, never a credential. Connecting and changing them
        is a person's in the console."""
        raw: Raw = self._t.request("GET", "/api/v1/sandbox/sources", region=region)
        return [s for s in (raw.get("sources") or []) if isinstance(s, dict)]

    def source_repositories(self, source_id: str, *, region: Optional[str] = None) -> List[Raw]:
        """The repositories sandboxes may be granted through one source connection."""
        raw: Raw = self._t.request("GET", f"/api/v1/sandbox/sources/{seg(source_id)}/repositories", region=region)
        return [r for r in (raw.get("repositories") or []) if isinstance(r, dict)]

    def source_available_repositories(self, source_id: str, *, region: Optional[str] = None) -> Raw:
        """The repositories one source connection reaches (a GitHub installation's), each marked
        ``listed`` when sandboxes may be granted it. Adding one to the list is a person's act in the
        console; ``configure_url`` is where a person changes what the installation reaches."""
        raw: Raw = self._t.request("GET", f"/api/v1/sandbox/sources/{seg(source_id)}/available-repositories", region=region)
        return raw

    def git_publish(self, sandbox_id: str, branch: str, title: str, *, grant_id: Optional[str] = None, repository: Optional[str] = None,
                    dir: Optional[str] = None, message: Optional[str] = None, body: Optional[str] = None, base: Optional[str] = None,
                    region: Optional[str] = None) -> Raw:
        """Commits every change in the checkout, pushes it on a branch through the sandbox's git relay
        (no token in the sandbox) and opens a pull request from it, in one call."""
        req: Raw = {"branch": branch, "title": title}
        for k, v in (("grant_id", grant_id), ("repository", repository), ("dir", dir), ("message", message), ("body", body), ("base", base)):
            if v is not None:
                req[k] = v
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/git/publish", region=region, json_body=req)
        return result
    def discord_connections(self, *, region: Optional[str] = None) -> List[Raw]:
        """The organization's Discord servers connected through the Sandscale Discord app, with the
        channels people picked for event groups: the only channels post_discord_message reaches.
        Connecting, picking channels and disconnecting are a person's in the console
        (Integrations > Discord)."""
        raw: Raw = self._t.request("GET", "/api/v1/sandbox/integrations/discord/connections", region=region)
        return [c for c in (raw.get("connections") or []) if isinstance(c, dict)]

    def discord_channels(self, guild_id: str, *, region: Optional[str] = None) -> List[Raw]:
        """The text channels of a connected Discord server."""
        raw: Raw = self._t.request("GET", f"/api/v1/sandbox/integrations/discord/guilds/{seg(guild_id)}/channels", region=region)
        return [c for c in (raw.get("channels") or []) if isinstance(c, dict)]

    def post_discord_message(self, guild_id: str, channel_id: str, text: str, *, region: Optional[str] = None) -> None:
        """Posts text (1 to 2000 characters) as the Sandscale bot to a channel a person picked; any
        other channel is refused with discord_channel_not_linked. Mentions never ping."""
        self._t.request("POST", "/api/v1/sandbox/integrations/discord/messages",
                        json_body={"guild_id": guild_id, "channel_id": channel_id, "text": text}, region=region)
    def issue_trackers(self, *, region: Optional[str] = None) -> List[Raw]:
        """The Linear workspaces and Jira sites the organization connected. Only their issues can be
        linked. Connecting and disconnecting are a person's in the console."""
        raw: Raw = self._t.request("GET", "/api/v1/sandbox/issue-trackers", region=region)
        return [c for c in (raw.get("connections") or []) if isinstance(c, dict)]

    def link_issue(
        self, issue: str, target_kind: str, target_id: str, *, provider: Optional[str] = None, region: Optional[str] = None
    ) -> Raw:
        """Links a run or sandbox you started, or a pull request URL of a repository on the
        organization's source connections (target_kind run, sandbox or pull_request), to an issue
        named by its key (ENG-123) or URL. Sandscale comments the link on the issue once (never
        output); the same pair again answers the existing link."""
        body: Raw = {"issue": issue, "target_kind": target_kind, "target_id": target_id}
        if provider is not None:
            body["provider"] = provider
        out: Raw = self._t.request("POST", "/api/v1/sandbox/issue-links", json_body=body, region=region)
        return out

    def issue_links(
        self,
        *,
        provider: Optional[str] = None,
        target_kind: Optional[str] = None,
        target_id: Optional[str] = None,
        issue_key: Optional[str] = None,
        region: Optional[str] = None,
    ) -> List[Raw]:
        """The organization's issue links, newest first."""
        params = {k: v for k, v in {"provider": provider, "target_kind": target_kind, "target_id": target_id, "issue_key": issue_key}.items() if v}
        raw: Raw = self._t.request("GET", "/api/v1/sandbox/issue-links", query=params or None, region=region)
        return [link for link in (raw.get("links") or []) if isinstance(link, dict)]

    def unlink_issue(self, link_id: str, *, region: Optional[str] = None) -> None:
        """Removes an issue link you made; the comment on the issue stays."""
        self._t.request("DELETE", f"/api/v1/sandbox/issue-links/{seg(link_id)}", region=region)

    def start_session(
        self,
        sandbox_id: str,
        command: Optional[Union[str, Sequence[str]]] = None,
        *,
        pty: bool = False,
        rows: Optional[int] = None,
        cols: Optional[int] = None,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Starts an interactive session: a shell, or ``command``, kept by the sandbox between
        calls, its standard input open, on a terminal with ``pty``."""
        body: Raw = {}
        if command is not None:
            body["command"] = ["sh", "-c", command] if isinstance(command, str) else list(command)
        if pty:
            body["pty"] = True
        if rows is not None:
            body["rows"] = rows
        if cols is not None:
            body["cols"] = cols
        if env is not None:
            body["env"] = dict(env)
        if workdir is not None:
            body["workdir"] = workdir
        if timeout_seconds is not None:
            body["timeout_sec"] = timeout_seconds
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions", region=region, json_body=body)
        return result

    def send_session_input(
        self, sandbox_id: str, session_id: str, data: Union[str, bytes], *, eof: bool = False, region: Optional[str] = None
    ) -> Raw:
        """Writes to a session's standard input; ``eof`` closes it afterwards."""
        body: Raw = {"data": data} if isinstance(data, str) else {"data_base64": base64.b64encode(data).decode()}
        if eof:
            body["eof"] = True
        result: Raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/input", region=region, json_body=body
        )
        return result

    def read_session(
        self,
        sandbox_id: str,
        session_id: str,
        *,
        offset: Optional[int] = None,
        wait_seconds: Optional[int] = None,
        max_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Raw:
        """Reads a session's output from ``offset``, waiting up to ``wait_seconds`` (at most 20);
        pass the answer's ``next`` as the next offset."""
        query: Raw = {}
        if offset is not None:
            query["offset"] = offset
        if wait_seconds is not None:
            query["wait"] = wait_seconds
        if max_bytes is not None:
            query["max_bytes"] = max_bytes
        result: Raw = self._t.request(
            "GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}", region=region, query=query
        )
        return result

    def resize_session(self, sandbox_id: str, session_id: str, rows: int, cols: int, *, region: Optional[str] = None) -> Raw:
        """Resizes a session's terminal."""
        result: Raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/resize", region=region,
            json_body={"rows": rows, "cols": cols},
        )
        return result

    def signal_session(self, sandbox_id: str, session_id: str, signal: str = "SIGKILL", *, region: Optional[str] = None) -> Raw:
        """Signals a session's process (SIGKILL by default)."""
        result: Raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/signal", region=region,
            json_body={"signal": signal},
        )
        return result

    def close_session(self, sandbox_id: str, session_id: str, *, region: Optional[str] = None) -> None:
        """Kills a session if it runs and forgets it."""
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}", region=region)

    def list_sessions(self, sandbox_id: str, *, region: Optional[str] = None) -> List[Raw]:
        """The sandbox's sessions: running ones, and those that ended in the last 10 minutes."""
        raw: Raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions", region=region)
        sessions = raw.get("sessions") or []
        return [s for s in sessions if isinstance(s, dict)]

    def session_ticket(self, sandbox_id: str, session_id: str, origin: str, *, region: Optional[str] = None) -> Raw:
        """A single-use ticket for a session's live WebSocket, for a browser page that holds no
        token: ask from your server with the person's own sign-in session; the page opens
        ``path`` on the API origin offering ``subprotocols`` within 30 seconds."""
        result: Raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/sessions/{seg(session_id)}/tickets", region=region,
            json_body={"origin": origin},
        )
        return result

    def stop(self, sandbox_id: str, *, region: Optional[str] = None) -> None:
        """Stops the sandbox and releases it."""
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}", region=region)

    def pause(self, sandbox_id: str, *, region: Optional[str] = None) -> Raw:
        """Pauses a microVM sandbox (409 pause_unsupported for a container sandbox)."""
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/pause", region=region)
        return result

    def resume(self, sandbox_id: str, *, region: Optional[str] = None) -> Raw:
        result: Raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/resume", region=region)
        return result

    def grow_disk(self, sandbox_id: str, disk_mb: int, *, region: Optional[str] = None) -> Raw:
        """Grows a running sandbox's disk to ``disk_mb`` MiB in place (no restart, files stay).

        The disk only grows, within the plan's and the policy's max_disk_mb; the part above the
        plan's included disk drains the plan's hours from now (``extra_disk_mb``).
        """
        result: Raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/disk", region=region, json_body={"disk_mb": disk_mb}
        )
        return result

    def keep_awake(
        self, sandbox_id: str, ttl_seconds: int, *, reason: Optional[str] = None, region: Optional[str] = None
    ) -> Raw:
        """Keeps the sandbox from hibernating between tool calls for ``ttl_seconds`` (0 clears it).

        A sandbox idle between two calls is hibernated (memory compressed in RAM) and woken by the
        next call; use this for a box that must stay awake. ``reason`` is shown to people who ask.
        """
        body: Raw = {"ttl_seconds": ttl_seconds}
        if reason:
            body["reason"] = reason
        # Idempotent: a 503 ``sandbox_waking`` is retried a few times after Retry-After.
        for attempt in range(_WAKING_RETRIES + 1):
            try:
                result: Raw = self._t.request(
                    "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/keep-awake", region=region, json_body=body
                )
                return result
            except SandboxWakingError as e:
                if attempt >= _WAKING_RETRIES:
                    raise
                self._t.sleep(min(e.retry_after, _WAKING_MAX_WAIT) if e.retry_after > 0 else 0.5 * 2**attempt)
        raise AssertionError("unreachable")

    def prepare(self, sandbox_id: str, *, region: Optional[str] = None) -> None:
        """Optional "about to call" hint: a hibernated sandbox starts waking early.

        Fire-and-forget: it never raises (``SandboxWakingError`` included) and never waits for the wake; skipping it only changes the
        latency of the next call.
        """
        try:
            self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/prepare", region=region, timeout=2.0)
        except Exception:  # a hint: whatever goes wrong, the call itself wakes the sandbox
            pass

    def snapshot(
        self,
        sandbox_id: str,
        *,
        label: Optional[str] = None,
        region: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        wait: bool = True,
        wait_timeout: Optional[float] = None,
    ) -> Snapshot:
        """Snapshots the sandbox's /workspace; start from it with ``create(snapshot_id=...)``.

        A large workspace answers ``creating`` (the snapshot is taken on the server's own time);
        ``snapshot`` then reads it until it is ``ready`` (``wait_timeout`` seconds, default 1800)
        and raises ``snapshot_failed`` with its failure. ``wait=False`` returns it ``creating``.
        It is sent with an ``Idempotency-Key`` (``idempotency_key``, or one of the call's own), so
        a retry never takes a second snapshot."""
        body = {"label": label} if label is not None else None
        raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/snapshot", region=region, json_body=body,
            idempotency_key=idempotency_key or _lc.call_key("snapshot"),
        )
        snap = Snapshot.from_raw(raw, self._t.region_of(region))
        deadline = time.monotonic() + (wait_timeout if wait_timeout is not None else _lc.LONG_WAIT_DEFAULT)
        attempt = 0
        while wait:
            done = _lc.taken(snap)
            if done is not None:
                return done
            if time.monotonic() >= deadline:
                raise _lc.still_taking(snap)
            self._t.sleep(_lc.backoff(attempt))
            attempt += 1
            snap = Snapshot.from_raw(self._t.request("GET", f"/api/v1/sandbox/snapshots/{seg(snap.id)}"), snap.region)
        return snap

    def fork(
        self,
        sandbox_id: str,
        count: int,
        *,
        timeout_seconds: Optional[int] = None,
        vault_env: Optional[Sequence[Union[VaultEnvRef, Mapping[str, str]]]] = None,
        for_user: Optional[str] = None,
        copy_acknowledged: bool = False,
        private_network: Optional[bool] = None,
        region: Optional[str] = None,
    ) -> Fork:
        """Forks a running microVM sandbox into ``count`` sandboxes from one memory snapshot, each
        with a copy-on-write copy of its disk (best-of-N, evaluations, rollouts). Every child is a
        sandbox of its own. A parent given Keystone Vault values forks only when ``vault_env``
        re-grants exactly those variables (409 fork_secrets_not_regranted otherwise). ``for_user``
        (a teammate's user ID or email) forks it for them: the children are theirs, and
        ``copy_acknowledged=True`` says the sandbox's files and environment variables are copied as
        they are. Children join the parent's private network unless ``private_network`` is False."""
        body: Raw = {"count": count}
        if timeout_seconds is not None:
            body["ttl_seconds"] = timeout_seconds
        if vault_env:
            body["vault_env"] = [_vault_ref(r) for r in vault_env]
        if for_user:
            body["for_user"] = for_user
            body["copy_acknowledged"] = copy_acknowledged
        if private_network is not None:
            body["private_network"] = private_network
        raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/fork", region=region, json_body=body)
        return Fork.from_raw(raw, self._t.region_of(region))

    def join_private_network(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateNetworkMembership:
        """Joins a running sandbox to its private network (yours, or the project's when the setting
        says so); it then reaches what the other members offer by name. The server decides: the
        setting, the plan, your Run code permission on the box, the same worker and the kill
        switches."""
        raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/private-network", region=region)
        return PrivateNetworkMembership.from_raw(raw or {}, self._t.region_of(region))

    def leave_private_network(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateNetworkMembership:
        """Takes a sandbox out of its private network; its links close."""
        raw = self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/private-network", region=region)
        return PrivateNetworkMembership.from_raw(raw or {}, self._t.region_of(region))

    def services(self, sandbox_id: str, *, region: Optional[str] = None) -> PrivateServices:
        """What a sandbox offers on its private network and the services of other members it reaches."""
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/services", region=region)
        return PrivateServices.from_raw(raw, self._t.region_of(region))

    def set_services(
        self,
        sandbox_id: str,
        services: Sequence[Union[PrivateService, Mapping[str, Any]]],
        *,
        region: Optional[str] = None,
    ) -> PrivateServices:
        """Replaces what a sandbox offers (at most 16 services); an empty list offers nothing."""
        raw = self._t.request(
            "PUT",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/services",
            region=region,
            json_body={"services": service_body(services)},
        )
        return PrivateServices.from_raw(raw, self._t.region_of(region))

    def get_fork(self, fork_id: str, *, region: Optional[str] = None) -> Fork:
        raw = self._t.request("GET", f"/api/v1/sandbox/forks/{seg(fork_id)}", region=region)
        return Fork.from_raw(raw, self._t.region_of(region))

    def list_snapshots(self, sandbox_id: str, *, region: Optional[str] = None) -> List[Snapshot]:
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/snapshots", region=region)
        # The server answers {"snapshots": [...]}.
        return [Snapshot.from_raw(s, self._t.region_of(region)) for s in raw.get("snapshots") or []]

    def run(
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
        notify_after_seconds: Optional[int] = None,
    ) -> RunResult:
        """Runs a command and returns its exit code and output.

        ``notify_after_seconds`` tells your inbox (console and the MCP ``sandscale_inbox``) when the
        command ends if it ran at least this long: ``None`` is the server's default (600), 0 never,
        otherwise 60 to 86400 (the server refuses other values).

        With ``on_stdout`` or ``on_stderr`` the command is started without waiting (``wait``
        false): the server answers with its run id at once, and the output is delivered live, in
        this thread, from that run's log stream; the exit code comes from the stream's end. A
        server that answers with the finished result instead (a server before ``wait``, or a
        sandbox without live output) gets the callbacks the final output once (``streamed``
        False)."""
        argv = shell_command(command) if isinstance(command, str) else list(command)
        body: Raw = {"command": argv, "timeout_sec": timeout}
        if env is not None:
            body["env"] = dict(env)
        if workdir is not None:
            body["workdir"] = workdir
        if stdin is not None:
            body["stdin"] = _b64(stdin)
        if notify_after_seconds is not None:
            body["notify_after_sec"] = notify_after_seconds
        live = on_stdout is not None or on_stderr is not None
        if live:
            body["wait"] = False
        # A box still restoring its /workspace (409 sandbox_restoring: nothing ran) is asked again.
        deadline = time.monotonic() + _lc.RESTORING_RETRY
        while True:
            try:
                raw: Raw = self._t.request(
                    "POST",
                    f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec",
                    region=region,
                    json_body=body,
                    timeout=timeout + _EXEC_MARGIN,
                )
                break
            except SandscaleError as e:
                after = _lc.restoring_wait(e)
                if after is None or time.monotonic() >= deadline:
                    raise
                self._t.sleep(after)
        if not live or "exit_code" in raw:
            result = _run_result(raw, str(raw.get("stdout") or ""), str(raw.get("stderr") or ""), False)
            if live:
                if result.stdout and on_stdout is not None:
                    on_stdout(result.stdout)
                if result.stderr and on_stderr is not None:
                    on_stderr(result.stderr)
            return result
        # 202: the run is queued; its output and end come from its log stream.
        run_id = str(raw.get("run_id") or "")
        out = {"stdout": "", "stderr": ""}
        ends: list[RunEnd] = []
        clock = _LiveOutput()

        def done(end: RunEnd) -> None:
            ends.append(end)
            clock.ended()

        for chunk in self.logs(sandbox_id, run_id, region=region, on_done=done):
            out[chunk.stream] += chunk.data
            clock.arrived(chunk.data)
            clock.call(on_stderr if chunk.stream == "stderr" else on_stdout, chunk.data)
        clock.ended()
        final: Raw = ends[0].raw if ends else {}
        if not ends or ends[0].exit_code is None:
            # A server whose stream end carries no result: read the run.
            final = self._t.request("GET", f"/api/v1/sandbox/runs/{seg(run_id)}", region=region)
        return _run_result({**final, "run_id": run_id}, out["stdout"], out["stderr"], clock.streamed)

    def run_batch(
        self,
        sandbox_id: str,
        commands: Sequence[Union[str, Sequence[str], Mapping[str, Any]]],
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
        """Runs several commands at once in one sandbox (test shards) and waits for all of them:
        every exit code and output, in order.

        A command is a shell line, an argv list, or a mapping with ``command`` and optionally
        ``name``, ``env``, ``workdir``, ``timeout`` and ``stdin``. At most the box's parallelism run
        at once (2 per vCPU, at most 16; ``max_parallel`` lowers it). Each command is checked,
        recorded and audited as ``run``'s. With ``wait=False`` the answer comes as soon as every
        command is recorded: read it with ``batch``."""
        from ._ops import batch_body

        body = batch_body(commands, env, workdir, timeout, max_parallel, fail_fast, tail_bytes, wait)
        raw: Raw = self._t.request(
            "POST",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec/batch",
            region=region,
            json_body=body,
            timeout=_BATCH_MAX_SECONDS + _EXEC_MARGIN,
        )
        return BatchResult.from_raw(raw)

    def batch(
        self,
        sandbox_id: str,
        batch_id: str,
        *,
        wait: Optional[int] = None,
        tail_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> BatchResult:
        """Reads a batch ``run_batch`` started: every command as it stands, the ended ones with
        their output. ``wait`` (seconds, at most 50) answers as soon as every command ended."""
        raw = self._t.request(
            "GET",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec/batch/{seg(batch_id)}",
            region=region,
            query={"wait": wait, "tail_bytes": tail_bytes},
            timeout=(wait or 0) + _EXEC_MARGIN,
        )
        return BatchResult.from_raw(raw)

    def run_output(
        self,
        run_id: str,
        *,
        view: Optional[str] = None,
        stream: Optional[str] = None,
        lines: Optional[int] = None,
        from_line: Optional[int] = None,
        to_line: Optional[int] = None,
        pattern: Optional[str] = None,
        regex: Optional[bool] = None,
        ignore_case: Optional[bool] = None,
        context: Optional[int] = None,
        max_matches: Optional[int] = None,
        region: Optional[str] = None,
    ) -> RunOutput:
        """Reads the output of a run started without waiting (``wait: False``), once it ended.

        ``finished`` False: still running, read again later; ``output_available`` False with
        ``reason`` ``"not_kept"``: no output is kept (a waited run's went to its caller, or the
        retention in ``output_expires_at`` passed).

        With ``view`` (``"tail"``, ``"head"``, ``"range"``, ``"search"`` or ``"errors"``) part of
        the output comes back in ``view`` instead of both streams, each line with its number; a
        view also reads a run that is still running (its output so far, ``view.partial``)."""
        query = None
        if view is not None:
            query = {
                "view": view,
                "stream": stream,
                "lines": lines,
                "from": from_line,
                "to": to_line,
                "pattern": pattern,
                "regex": regex,
                "ignore_case": ignore_case,
                "context": context,
                "max_matches": max_matches,
            }
        raw = self._t.request("GET", f"/api/v1/sandbox/runs/{seg(run_id)}/output", query=query, region=region)
        return RunOutput.from_raw(raw)

    def logs(
        self,
        sandbox_id: str,
        run_id: str,
        *,
        from_chunk: Optional[int] = None,
        region: Optional[str] = None,
        on_done: Optional[Callable[[RunEnd], None]] = None,
    ) -> Iterator[OutputChunk]:
        """Streams a run's output (Server-Sent Events), resuming after a dropped connection.
        ``on_done`` receives how the run ended, from the stream's done event."""
        path = f"/api/v1/sandbox/instances/{seg(sandbox_id)}/logs"
        reconnects = 0
        while True:
            done = False
            event, data = "message", []
            try:
                for line in self._t.stream_lines(path, region=region, query={"run_id": run_id, "from_chunk": from_chunk}):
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
                            # The server withheld the rest (its DLP scan failed): never a silent cut.
                            raise ServerError(
                                503,
                                str(payload.get("code") or "stream_error"),
                                str(payload.get("message") or "the output stream ended with an error"),
                            )
                        if kind == "chunk" and isinstance(payload.get("data"), str):
                            index = int(payload.get("chunk_index") or 0)
                            from_chunk = index + 1
                            stream = "stderr" if payload.get("stream") == "stderr" else "stdout"
                            yield OutputChunk(stream=stream, data=payload["data"], chunk_index=index)
            except SandscaleError as e:
                if e.status != 0 or reconnects >= _LOG_RECONNECTS:
                    raise
            if done:
                return
            if reconnects >= _LOG_RECONNECTS:
                raise ServerError(0, "stream_ended", "the output stream ended before the run did")
            reconnects += 1

    def write_file(
        self, sandbox_id: str, path: str, data: Union[bytes, str], *, mode: Optional[str] = None, region: Optional[str] = None
    ) -> None:
        body: Raw = {"path": path, "content": _b64(data)}
        if mode:
            body["mode"] = mode
        self._t.request("PUT", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, json_body=body)

    def read_file(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bytes:
        raw = self._files(sandbox_id, path, region)
        if raw.get("type") != "file":
            raise SandscaleError(400, "not_a_file", f"{path} is not a regular file")
        return base64.b64decode(raw.get("content") or "")

    def upload(
        self, sandbox_id: str, path: str, data: Union[bytes, str], *, mode: Optional[str] = None, region: Optional[str] = None
    ) -> None:
        """Writes a file as a streamed transfer (raw bytes, up to the server's transfer bound, 1 GiB
        by default), for files too large for ``write_file``. The file appears only once every byte
        arrived."""
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        self._t.request_raw(
            "PUT",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files",
            region=region,
            query={"path": path, "mode": mode},
            body=payload,
            timeout=_TRANSFER_TIMEOUT,
        )

    def download(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bytes:
        """Reads a file as a streamed transfer (raw bytes, up to the server's transfer bound)."""
        return self._t.request_raw(
            "GET",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files",
            region=region,
            query={"path": path, "raw": 1},
            timeout=_TRANSFER_TIMEOUT,
        )

    def read_text(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> str:
        """Reads a UTF-8 text file as a string (a file that is not valid UTF-8 raises UnicodeDecodeError)."""
        return self.read_file(sandbox_id, path, region=region).decode("utf-8")

    def start_process(
        self,
        sandbox_id: str,
        command: str,
        *,
        workdir: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        region: Optional[str] = None,
    ) -> "ProcessStart":
        """Starts a shell line in the background and returns at once with its ``process_id``.

        Read its output with :meth:`process_logs`, stop it with :meth:`kill_process`, wait for a port
        with :meth:`wait_for_port`. The process, its log and its exit code live in the sandbox."""
        process_id = "p" + secrets.token_hex(4)
        out = self._shell(sandbox_id, PROCESS_START_SCRIPT, [process_id, workdir or "", command], region, env)
        digits = out.strip()
        return ProcessStart(process_id=process_id, pid=int(digits) if digits.isdigit() else 0)

    def list_processes(self, sandbox_id: str, *, region: Optional[str] = None) -> List["ProcessInfo"]:
        """The sandbox's background processes with their state (running, exited with an exit code, or lost)."""
        out = self._shell(sandbox_id, PROCESS_LIST_SCRIPT, [], region)
        procs: List[ProcessInfo] = []
        now = 0
        for line in out.split("\n"):
            if line.startswith("now "):
                now = int(line[4:].strip() or 0) if line[4:].strip().isdigit() else 0
                continue
            f = line.split("\t")
            if len(f) < 5:
                continue
            info = ProcessInfo(
                process_id=f[0],
                state=f[1],
                command=f[4].strip(),
                exit_code=int(f[2]) if f[2].lstrip("-").isdigit() else None,
                pid=int(f[3]) if f[3].isdigit() else None,
            )
            if len(f) >= 9:
                started = int(f[5]) if f[5].isdigit() else 0
                ended = int(f[6]) if f[6].isdigit() else 0
                if started > 0:
                    info.started_at = started
                    info.ended_at = ended or None
                    end = ended or (now if info.state == "running" else 0)
                    if end >= started and end > 0:
                        info.duration_seconds = end - started
                last = " ".join(f[8:]).strip()
                info.last_line = last or None
            procs.append(info)
        procs.sort(key=lambda p: p.started_at or 0, reverse=True)
        return procs

    def process_logs(
        self,
        sandbox_id: str,
        process_id: str,
        *,
        offset: Optional[int] = None,
        tail_bytes: int = 8192,
        region: Optional[str] = None,
    ) -> "ProcessLogs":
        """Reads a process's output. With ``offset`` it reads from that byte and ``next_offset`` is where
        to continue; without it, the last ``tail_bytes`` (at most 65536)."""
        limit = min(max(tail_bytes, 1), 65536)
        start = -1 if offset is None else offset
        out = self._shell(sandbox_id, PROCESS_LOGS_SCRIPT, [process_id, str(start), str(limit)], region)
        size_line, _, rest = out.partition("\n")
        state_line, _, text = rest.partition("\n")
        state = state_line.strip()
        exit_code: Optional[int] = None
        if state.startswith("exited "):
            exit_code = int(state[len("exited ") :])
            state = "exited"
        size = int(size_line) if size_line.strip().isdigit() else 0
        return ProcessLogs(
            process_id=process_id,
            state=state,
            text=text,
            next_offset=size if start < 0 else start + len(text),
            log_bytes=size,
            exit_code=exit_code,
        )

    def kill_process(self, sandbox_id: str, process_id: str, *, force: bool = False, region: Optional[str] = None) -> bool:
        """Stops a background process (SIGTERM, or SIGKILL with ``force``). False when it was not running."""
        out = self._shell(sandbox_id, PROCESS_KILL_SCRIPT, [process_id, "KILL" if force else "TERM"], region)
        return out.strip() == "signalled"

    def wait_for_port(self, sandbox_id: str, port: int, *, timeout: int = 30, region: Optional[str] = None) -> bool:
        """Waits until a TCP port listens in the sandbox (default 30 s, at most 120). Whether it did."""
        wait = min(max(timeout, 1), 120)
        result = self.run(sandbox_id, ["sh", "-c", PROCESS_WAIT_PORT_SCRIPT, "sh", str(port), str(wait)], timeout=wait + 15, region=region)
        return result.exit_code == 0 and result.stdout.strip() == "ready"

    def _shell(
        self, sandbox_id: str, script: str, args: List[str], region: Optional[str], env: Optional[Mapping[str, str]] = None
    ) -> str:
        result = self.run(sandbox_id, ["sh", "-c", script, "sh", *args], env=env, timeout=60, region=region)
        if result.exit_code != 0:
            first = (result.stderr.strip().splitlines() or [""])[0]
            raise SandscaleError(422, "process_failed", f"{first or 'the command failed'} (exit {result.exit_code})")
        return result.stdout

    def list_files(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> List[FileEntry]:
        raw = self._files(sandbox_id, path, region)
        if raw.get("type") != "dir":
            raise SandscaleError(400, "not_a_directory", f"{path} is not a directory")
        prefix = path if path.endswith("/") else path + "/"
        return [
            FileEntry(name=str(e.get("name")), path=prefix + str(e.get("name")), is_dir=e.get("type") == "dir", size=e.get("size_bytes"))
            for e in raw.get("entries") or []
        ]

    def attach_volume(
        self,
        sandbox_id: str,
        volume_id: str,
        mount_path: str,
        *,
        mode: str = "rw",
        region: Optional[str] = None,
    ) -> VolumeAttachment:
        """Attaches a persistent volume at ``mount_path`` (``mode`` ``"rw"`` or ``"ro"``). One
        sandbox at a time may hold a volume read-write (409 volume_writer_attached otherwise)."""
        body = {"volume_id": volume_id, "mount_path": mount_path, "mode": mode}
        raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/volumes", region=region, json_body=body
        )
        return VolumeAttachment.from_raw(raw)

    def list_attachments(self, sandbox_id: str, *, region: Optional[str] = None) -> List[VolumeAttachment]:
        """The volumes attached to the sandbox."""
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/volumes", region=region)
        return [VolumeAttachment.from_raw(a) for a in raw.get("data") or []]

    def commit_volume(self, sandbox_id: str, volume_id: str, *, region: Optional[str] = None) -> Volume:
        """Writes a read-write attachment's contents back as the volume's next version (409
        volume_read_only for a read-only attachment)."""
        raw = self._t.request(
            "POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/volumes/{seg(volume_id)}/commit", region=region
        )
        return Volume.from_raw(raw, self._t.region_of(region))

    def detach_volume(
        self, sandbox_id: str, volume_id: str, *, commit: bool = True, region: Optional[str] = None
    ) -> None:
        """Detaches a volume; a read-write attachment is committed first unless ``commit=False``."""
        self._t.request(
            "DELETE",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/volumes/{seg(volume_id)}",
            region=region,
            query={"commit": None if commit else "false"},
        )

    def restore_cache(
        self, sandbox_id: str, *, ecosystem: str, lockfile: str, path: Optional[str] = None, region: Optional[str] = None
    ) -> CacheResult:
        """Restores the organization's dependency cache for ``lockfile`` into the sandbox. The
        server reads the lockfile in the sandbox and computes the key; ``hit`` says whether one
        was restored. ``ecosystem`` is npm, pip, cargo or gomod."""
        raw = self._t.request(
            "POST",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/caches/restore",
            region=region,
            json_body=_cache_body(ecosystem, lockfile, path),
        )
        return CacheResult.from_raw(raw)

    def save_cache(
        self, sandbox_id: str, *, ecosystem: str, lockfile: str, path: Optional[str] = None, region: Optional[str] = None
    ) -> CacheResult:
        """Saves the sandbox's dependency directory as the lockfile's cache; an existing entry is
        never overwritten (``exists``)."""
        raw = self._t.request(
            "POST",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/caches/save",
            region=region,
            json_body=_cache_body(ecosystem, lockfile, path),
        )
        return CacheResult.from_raw(raw)
    # --- ports, preview links, SSH ---------------------------------------------------------

    def expose_port(
        self, sandbox_id: str, port: int, *, ttl_seconds: Optional[int] = None, region: Optional[str] = None
    ) -> PortExposure:
        """Opens a TCP port of the running sandbox to you alone, through Sandscale."""
        body: Raw = {"port": port}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports", region=region, json_body=body)
        return PortExposure.from_raw(raw, self._t.region_of(region))

    def list_ports(self, sandbox_id: str, *, region: Optional[str] = None) -> List[PortExposure]:
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports", region=region)
        return [PortExposure.from_raw(p, self._t.region_of(region)) for p in raw.get("ports") or []]

    def close_port(self, sandbox_id: str, port: Union[int, str], *, region: Optional[str] = None) -> None:
        """Closes an exposure by its id or port number."""
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports/{seg(str(port))}", region=region)

    def create_preview_link(
        self,
        sandbox_id: str,
        port: Union[int, str],
        *,
        visibility: str = "team",
        ttl_seconds: Optional[int] = None,
        region: Optional[str] = None,
    ) -> PreviewLink:
        """Shares your exposed port as a URL on the preview domain. A ``team`` link opens for members
        of the organization after they sign in; ``public`` only where ``preview_visibilities`` offers
        it (otherwise ``public_preview_unavailable``: not available yet)."""
        body: Raw = {"visibility": visibility}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        raw = self._t.request(
            "POST",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ports/{seg(str(port))}/preview-links",
            region=region,
            json_body=body,
        )
        return PreviewLink.from_raw(raw, self._t.region_of(region))

    def list_preview_links(self, sandbox_id: str, *, region: Optional[str] = None) -> List[PreviewLink]:
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/preview-links", region=region)
        return [PreviewLink.from_raw(p, self._t.region_of(region)) for p in raw.get("preview_links") or []]

    def preview_visibilities(self, sandbox_id: str, *, region: Optional[str] = None) -> List[str]:
        """The visibilities a new preview link may have here: ``["team"]`` while public links are not available yet."""
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/preview-links", region=region)
        return list(raw.get("visibilities") or ["team"])

    def public_preview_status(self, sandbox_id: str, *, region: Optional[str] = None) -> PublicPreviewStatus:
        """Whether a public link can be made to the sandbox now and, if not, why (``code``, ``reason``)."""
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/preview-links", region=region)
        pub = raw.get("public")
        if not isinstance(pub, dict):
            return PublicPreviewStatus(code="public_preview_unavailable", reason="public links are not available here")
        return PublicPreviewStatus.from_raw(pub)

    def public_preview_policy(self, *, region: Optional[str] = None) -> PublicPreviewStatus:
        """The organization's public preview switch (``public_links``) and whether public links can be made now."""
        return PublicPreviewStatus.from_raw(self._t.request("GET", "/api/v1/sandbox/policy/public-preview", region=region))

    def set_public_preview(self, on: bool, *, region: Optional[str] = None) -> PublicPreviewStatus:
        """Turns public preview links on or off for the organization. Turning them on is done by a
        person in their own signed-in session and is re-verified (``person_required`` for API keys
        and agents). Turning them off ends every live public link of the organization at once."""
        raw = self._t.request("PUT", "/api/v1/sandbox/policy/public-preview", region=region, json_body={"public_links": on})
        return PublicPreviewStatus.from_raw(raw)

    def revoke_preview_link(self, sandbox_id: str, link_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/preview-links/{seg(link_id)}", region=region)

    def ssh_info(self, sandbox_id: str, *, region: Optional[str] = None) -> SandboxSshInfo:
        """The host key to trust, the user and the route to connect through."""
        raw = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ssh", region=region)
        return SandboxSshInfo.from_raw(raw, self._t.region_of(region))

    def ssh_certificate(self, sandbox_id: str, public_key: str, *, region: Optional[str] = None) -> SandboxSshCertificate:
        """A short-lived SSH certificate for this sandbox, for your public key."""
        raw = self._t.request(
            "POST",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/ssh/certificate",
            region=region,
            json_body={"public_key": public_key},
        )
        return SandboxSshCertificate.from_raw(raw, self._t.region_of(region))

    def _files(self, sandbox_id: str, path: str, region: Optional[str]) -> Raw:
        raw: Raw = self._t.request(
            "GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, query={"path": path}
        )
        return raw


def _cache_body(ecosystem: str, lockfile: str, path: Optional[str]) -> Raw:
    body: Raw = {"ecosystem": ecosystem, "lockfile": lockfile}
    if path is not None:
        body["path"] = path
    return body


def _vault_ref(ref: Union[VaultEnvRef, Mapping[str, str]]) -> dict[str, str]:
    if isinstance(ref, VaultEnvRef):
        return {"name": ref.name, "path": ref.path, "field": ref.field}
    return {"name": ref["name"], "path": ref["path"], "field": ref["field"]}


#: How long before a run's end its output must have reached the callbacks for the run to count as
#: streamed: a server or proxy that holds the stream delivers every chunk with the end at once.
LIVE_MARGIN_SECONDS = 0.25


class _LiveOutput:
    """Tells whether output arrived while the run still ran, leaving out the time spent in the
    caller's callbacks."""

    def __init__(self) -> None:
        self._first: Optional[float] = None
        self._end: Optional[float] = None
        self._busy = 0.0

    def arrived(self, data: str) -> None:
        if self._first is None and data:
            self._first = time.monotonic()

    def call(self, callback: Optional[Callback], data: str) -> None:
        if callback is None:
            return
        started = time.monotonic()
        try:
            callback(data)
        finally:
            if self._first is not None:
                self._busy += time.monotonic() - started

    def ended(self) -> None:
        if self._end is None:
            self._end = time.monotonic()

    @property
    def streamed(self) -> bool:
        if self._first is None:
            return False
        end = self._end if self._end is not None else time.monotonic()
        return end - self._first - self._busy >= LIVE_MARGIN_SECONDS


def _run_result(raw: Raw, stdout: str, stderr: str, streamed: bool) -> RunResult:
    exit_code = raw.get("exit_code")
    return RunResult(
        run_id=str(raw.get("run_id") or raw.get("id") or ""),
        exit_code=int(exit_code) if isinstance(exit_code, int) else -1,
        stdout=stdout,
        stderr=stderr,
        duration_ms=int(raw.get("duration_ms") or 0),
        oom_killed=raw.get("oom_killed") is True or raw.get("status") == "oom_killed",
        timed_out=raw.get("timed_out") is True or raw.get("status") == "timed_out",
        error=(raw.get("error") or None) if isinstance(raw.get("error"), str) else None,
        streamed=streamed,
        notices=Notice.list_from_raw(raw.get("notices")),
    )


def _json_object(text: str) -> Raw:
    try:
        value = json.loads(text)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


class Volumes:
    """Persistent volumes of the organization; attach one with ``sandboxes.attach_volume``."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def create(self, name: str, *, max_bytes: Optional[int] = None, region: Optional[str] = None) -> Volume:
        """Creates an empty volume. Quota and size limits are decided by the server."""
        body: Raw = {"name": name}
        if max_bytes is not None:
            body["max_bytes"] = max_bytes
        raw = self._t.request("POST", "/api/v1/sandbox/volumes", region=region, json_body=body)
        return Volume.from_raw(raw, self._t.region_of(region))

    def get(self, volume_id: str, *, region: Optional[str] = None) -> Volume:
        raw = self._t.request("GET", f"/api/v1/sandbox/volumes/{seg(volume_id)}", region=region)
        return Volume.from_raw(raw, self._t.region_of(region))

    def list(self, *, region: Optional[str] = None) -> ListResult[Volume]:
        """Lists volumes: of one region when one is named, else of every live region."""

        def one(r: Optional[str]) -> tuple[list[Volume], RegionPage]:
            raw = self._t.request("GET", "/api/v1/sandbox/volumes", region=r)
            return [Volume.from_raw(v, r) for v in raw.get("volumes") or raw.get("data") or []], RegionPage(region=r)

        return list_across_regions(self._t, region, one)

    def delete(self, volume_id: str, *, region: Optional[str] = None) -> None:
        """Deletes a volume (409 volume_in_use while it is attached)."""
        self._t.request("DELETE", f"/api/v1/sandbox/volumes/{seg(volume_id)}", region=region)


class Caches:
    """Dependency caches of the organization; restore and save them with
    ``sandboxes.restore_cache`` and ``sandboxes.save_cache``. Keys are computed by the server
    from the lockfile, and caches are shared within the organization only."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def list(self, *, region: Optional[str] = None) -> ListResult[DependencyCache]:
        """Lists cache entries: of one region when one is named, else of every live region."""

        def one(r: Optional[str]) -> tuple[list[DependencyCache], RegionPage]:
            raw = self._t.request("GET", "/api/v1/sandbox/caches", region=r)
            # The route answers {"caches": [...]}; "data" is read for an older server.
            return [DependencyCache.from_raw(c, r) for c in raw.get("caches") or raw.get("data") or []], RegionPage(region=r)

        return list_across_regions(self._t, region, one)

    def delete(self, cache_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/sandbox/caches/{seg(cache_id)}", region=region)


class Workspaces:
    def __init__(self, t: Transport) -> None:
        self._t = t

    def _org(self) -> str:
        return seg(self._t.require_org())

    def list(
        self,
        *,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
        all: bool = False,  # noqa: A002 - the API's own name
        region: Optional[str] = None,
    ) -> ListResult[Workspace]:
        """Lists workspaces: of one region when one is named, else of every live region."""

        def one(r: Optional[str]) -> tuple[list[Workspace], RegionPage]:
            query = {"limit": limit, "cursor": cursor, "all": "true" if all else None}
            raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/workspaces", region=r, query=query)
            cursor_out = raw.get("next_cursor") or None
            data = [Workspace.from_raw(w, r) for w in raw.get("workspaces") or []]
            return data, RegionPage(region=r, has_more=cursor_out is not None, next_cursor=cursor_out)

        return list_across_regions(self._t, region, one)

    def get(self, workspace_id: str, *, region: Optional[str] = None) -> Workspace:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}", region=region)
        return Workspace.from_raw(raw, self._t.region_of(region))

    def start(self, workspace_id: str, *, region: Optional[str] = None) -> WorkspaceBuild:
        """Queues a start build."""
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/start", region=region)
        return WorkspaceBuild.from_raw(raw, self._t.region_of(region))

    def stop(self, workspace_id: str, *, region: Optional[str] = None) -> WorkspaceBuild:
        """Queues a stop build."""
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/stop", region=region)
        return WorkspaceBuild.from_raw(raw, self._t.region_of(region))

    def create(
        self,
        *,
        name: str,
        template_id: Optional[str] = None,
        template_version_id: Optional[str] = None,
        parameters: Optional[Mapping[str, str]] = None,
        ttl_seconds: Optional[int] = None,
        idle_timeout_seconds: Optional[int] = None,
        autostart_schedule: Optional[str] = None,
        project_id: Optional[str] = None,
        environment_id: Optional[str] = None,
        repository: Optional[str] = None,
        region: Optional[str] = None,
    ) -> tuple[Workspace, WorkspaceBuild]:
        """Creates a workspace and queues its first build; returns both."""
        fields = {
            "name": name,
            "template_id": template_id,
            "template_version_id": template_version_id,
            "parameters": dict(parameters) if parameters is not None else None,
            "ttl_seconds": ttl_seconds,
            "idle_timeout_seconds": idle_timeout_seconds,
            "autostart_schedule": autostart_schedule,
            "project_id": project_id,
            "environment_id": environment_id,
            "repository": repository,
        }
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/workspaces",
            region=region,
            json_body={k: v for k, v in fields.items() if v is not None},
        )
        r = self._t.region_of(region)
        return Workspace.from_raw(raw.get("workspace") or {}, r), WorkspaceBuild.from_raw(raw.get("build") or {}, r)

    def update(
        self,
        workspace_id: str,
        *,
        name: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        idle_timeout_seconds: Optional[int] = None,
        autostart_schedule: Optional[str] = None,
        region: Optional[str] = None,
    ) -> Workspace:
        fields = {
            "name": name,
            "ttl_seconds": ttl_seconds,
            "idle_timeout_seconds": idle_timeout_seconds,
            "autostart_schedule": autostart_schedule,
        }
        raw = self._t.request(
            "PATCH",
            f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}",
            region=region,
            json_body={k: v for k, v in fields.items() if v is not None},
        )
        return Workspace.from_raw(raw, self._t.region_of(region))

    def delete(self, workspace_id: str, *, region: Optional[str] = None) -> None:
        self._t.request("DELETE", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}", region=region)

    def rebuild(
        self,
        workspace_id: str,
        *,
        template_version_id: Optional[str] = None,
        parameters: Optional[Mapping[str, str]] = None,
        region: Optional[str] = None,
    ) -> WorkspaceBuild:
        """Queues a rebuild (optionally on another template version)."""
        body: Raw = {}
        if template_version_id is not None:
            body["template_version_id"] = template_version_id
        if parameters is not None:
            body["parameters"] = dict(parameters)
        raw = self._t.request(
            "POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/rebuild", region=region, json_body=body
        )
        return WorkspaceBuild.from_raw(raw, self._t.region_of(region))

    def open_link(self, workspace_id: str, ide: str, *, region: Optional[str] = None) -> OpenLink:
        """The link that opens the workspace in ``ide``, built by the server and only for the IDEs the policy allows."""
        raw = self._t.request(
            "GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/open", region=region, query={"ide": ide}
        )
        return OpenLink.from_raw(raw)

    def list_backups(self, workspace_id: str, *, limit: Optional[int] = None, region: Optional[str] = None) -> List[WorkspaceBackup]:
        raw = self._t.request(
            "GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/backups", region=region, query={"limit": limit}
        )
        return [WorkspaceBackup.from_raw(b, self._t.region_of(region)) for b in raw.get("backups") or []]

    def create_backup(self, workspace_id: str, *, region: Optional[str] = None) -> WorkspaceBackup:
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/backups", region=region)
        return WorkspaceBackup.from_raw(raw, self._t.region_of(region))

    def verify_backup(self, backup_id: str, *, region: Optional[str] = None) -> BackupVerification:
        """Checks the backup's integrity (its checksum)."""
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/backups/{seg(backup_id)}/verify", region=region)
        errors = raw.get("errors")
        return BackupVerification(
            backup_id=str(raw.get("backup_id") or ""),
            valid=raw.get("valid") is True,
            checksum_match=raw.get("checksum_match") is True,
            errors=[str(e) for e in errors] if isinstance(errors, list) else [],
            verified_at=parse_time(raw.get("verified_at")),
        )

    def list_apps(self, workspace_id: str, *, region: Optional[str] = None) -> List[WorkspaceApp]:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/apps", region=region)
        return [WorkspaceApp.from_raw(a, self._t.region_of(region)) for a in raw.get("apps") or []]

    def share_app(self, workspace_id: str, slug: str, share: str, *, region: Optional[str] = None) -> AppShareResult:
        """Sets an app's share level (``owner``, ``members``, ``org`` or ``public``); the policy decides."""
        raw: Raw = self._t.request(
            "PATCH",
            f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/apps/{seg(slug)}/share",
            region=region,
            json_body={"share": share},
        ) or {}
        return AppShareResult.from_raw(raw)

    def connect_info(self, workspace_id: str, *, region: Optional[str] = None) -> ConnectInfo:
        """SSH host and command, port forwarding and editor links, as the server allows."""
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/connect", region=region)
        return ConnectInfo.from_raw(raw)

    def exec(  # noqa: A003 - the API's own name
        self,
        workspace_id: str,
        command: Sequence[str],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin: Optional[str] = None,
        region: Optional[str] = None,
    ) -> _wr.WorkspaceExecResult:
        """Runs one command in a running workspace as you and waits for it (the owner only)."""
        body = _wr.exec_body(command, env, workdir, timeout, stdin, False)
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/exec", region=region,
                              json_body=body, timeout=float((timeout or 60) + 30))
        return _wr.WorkspaceExecResult.from_raw(raw)

    def exec_background(
        self,
        workspace_id: str,
        command: Sequence[str],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin: Optional[str] = None,
        region: Optional[str] = None,
    ) -> _wr.WorkspaceRunStart:
        """Starts one command in the background (up to 3600 s) and answers its run at once."""
        body = _wr.exec_body(command, env, workdir, timeout, stdin, True)
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/exec", region=region, json_body=body)
        return _wr.WorkspaceRunStart.from_raw(raw)

    def run_output(
        self,
        workspace_id: str,
        run_id: str,
        *,
        view: Optional[str] = None,
        stream: Optional[str] = None,
        lines: Optional[int] = None,
        from_line: Optional[int] = None,
        to_line: Optional[int] = None,
        pattern: Optional[str] = None,
        regex: Optional[bool] = None,
        ignore_case: Optional[bool] = None,
        context: Optional[int] = None,
        max_matches: Optional[int] = None,
        wait: Optional[int] = None,
        region: Optional[str] = None,
    ) -> _wr.WorkspaceRunOutput:
        """A background run's state and a view of its output (default the last 50 lines), also while
        it runs; ``wait`` (0 to 50 s) holds the answer until it ends."""
        query = _wr.view_query(view, {"stream": stream, "lines": lines, "from_line": from_line, "to_line": to_line, "pattern": pattern,
                                      "regex": regex, "ignore_case": ignore_case, "context": context, "max_matches": max_matches}, wait)
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/runs/{seg(run_id)}/output", region=region,
                              query=query, timeout=float((wait or 0) + 60))
        return _wr.WorkspaceRunOutput.from_raw(raw)

    def stop_run(self, workspace_id: str, run_id: str, *, region: Optional[str] = None) -> bool:
        """Ends a background run with its child processes; False when it had already ended."""
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/workspaces/{seg(workspace_id)}/runs/{seg(run_id)}/stop", region=region)
        return bool(raw.get("stopped"))


def _lease_exec_body(
    command: Sequence[str], cwd: Optional[str], env: Optional[Mapping[str, str]], timeout_sec: Optional[int], stdin: Optional[str]
) -> dict[str, Any]:
    if isinstance(command, str) or not command:
        raise ValueError("the command is a non-empty list of arguments")
    body: dict[str, Any] = {"command": list(command)}
    for k, v in (("cwd", cwd), ("env", dict(env) if env else None), ("timeout_sec", timeout_sec), ("stdin", stdin)):
        if v is not None:
            body[k] = v
    return body


class BuildHosts:
    def __init__(self, t: Transport, workspaces: Workspaces) -> None:
        self._t = t
        self._workspaces = workspaces

    def _org(self) -> str:
        return seg(self._t.require_org())

    def list_pools(self, *, region: Optional[str] = None) -> ListResult[Pool]:

        def one(r: Optional[str]) -> tuple[list[Pool], RegionPage]:
            raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/pools", region=r)
            return [Pool.from_raw(p, r) for p in raw.get("pools") or []], RegionPage(region=r)

        return list_across_regions(self._t, region, one)

    def list(
        self,
        *,
        scope: Optional[str] = None,
        state: Optional[str] = None,
        limit: Optional[int] = None,
        region: Optional[str] = None,
    ) -> ListResult[Lease]:
        """The caller's leases (``scope="org"`` for every lease, where the server allows it)."""

        def one(r: Optional[str]) -> tuple[list[Lease], RegionPage]:
            raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases", region=r, query={"scope": scope, "state": state, "limit": limit})
            return [Lease.from_raw(item, r) for item in raw.get("leases") or []], RegionPage(region=r)

        return list_across_regions(self._t, region, one)

    def get(self, lease_id: str, *, region: Optional[str] = None) -> Lease:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}", region=region)
        return Lease.from_raw(raw, self._t.region_of(region))

    def start(
        self,
        pool_id: str,
        *,
        size: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        purpose: Optional[str] = None,
        repo: Optional[str] = None,
        region: Optional[str] = None,
    ) -> Lease:
        """Takes a build host lease from a pool (it may wait for approval: ``pending_approval``)."""
        fields = {"size": size, "ttl_seconds": ttl_seconds, "purpose": purpose, "repo": repo}
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/build/pools/{seg(pool_id)}/leases",
            region=region,
            json_body={k: v for k, v in fields.items() if v is not None},
        )
        return Lease.from_raw(raw, self._t.region_of(region))

    def stop(self, lease_id: str, *, region: Optional[str] = None) -> Lease:
        """Releases the lease; the server wipes and deletes its host."""
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/release", region=region)
        return Lease.from_raw(raw, self._t.region_of(region))

    def renew(self, lease_id: str, ttl_seconds: int, *, region: Optional[str] = None) -> Lease:
        """Extends the lease (the plan's lease hours and the lease's hard maximum still apply)."""
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/renew",
            region=region,
            json_body={"ttl_seconds": ttl_seconds},
        )
        return Lease.from_raw(raw, self._t.region_of(region))

    def kill(self, lease_id: str, *, reason: Optional[str] = None, region: Optional[str] = None) -> Lease:
        """Ends any lease at once (administrators)."""
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/kill",
            region=region,
            json_body={"reason": reason or ""},
        )
        return Lease.from_raw(raw, self._t.region_of(region))

    def list_runs(self, lease_id: str, *, region: Optional[str] = None) -> List[LeaseRun]:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/runs", region=region)
        return [LeaseRun.from_raw(r, self._t.region_of(region)) for r in raw.get("runs") or []]

    def get_run(self, lease_id: str, run_id: str, *, region: Optional[str] = None) -> LeaseRun:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/runs/{seg(run_id)}", region=region)
        return LeaseRun.from_raw(raw, self._t.region_of(region))

    def exec(
        self,
        lease_id: str,
        command: Sequence[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_sec: Optional[int] = None,
        stdin: Optional[str] = None,
        region: Optional[str] = None,
    ) -> LeaseExecResult:
        """Runs one command on a cloud lease's host without SSH and answers when it ends
        (``timeout_sec`` at most 600). The server records it as a run of the lease; only the
        lease's holder reaches it, and a lab lease is refused (409 ``lease_host_not_workspace``)."""
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/exec",
            region=region,
            json_body=_lease_exec_body(command, cwd, env, timeout_sec, stdin),
            # The command may run its whole timeout (the server's default 60 s) plus the worker's margin;
            # the client's default request timeout would otherwise cut it.
            timeout=float(timeout_sec if timeout_sec and timeout_sec > 0 else 60) + _EXEC_MARGIN,
        )
        return LeaseExecResult.from_raw(raw, self._t.region_of(region))

    def exec_background(
        self,
        lease_id: str,
        command: Sequence[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_sec: Optional[int] = None,
        stdin: Optional[str] = None,
        region: Optional[str] = None,
    ) -> LeaseRun:
        """Starts one command on a cloud lease's host and answers at once with its run (the
        server bounds it to 15 minutes); read its log with ``run_output``."""
        body = _lease_exec_body(command, cwd, env, timeout_sec, stdin)
        body["wait"] = False
        raw = self._t.request("POST", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/exec", region=region, json_body=body)
        run = raw.get("run")
        if not isinstance(run, dict):
            run = {"id": raw.get("run_id"), "lease_id": raw.get("lease_id"), "state": raw.get("state")}
        return LeaseRun.from_raw(run, self._t.region_of(region))

    def run_output(
        self,
        lease_id: str,
        run_id: str,
        *,
        view: Optional[str] = None,
        lines: Optional[int] = None,
        from_line: Optional[int] = None,
        to_line: Optional[int] = None,
        pattern: Optional[str] = None,
        regex: Optional[bool] = None,
        ignore_case: Optional[bool] = None,
        context: Optional[int] = None,
        max_matches: Optional[int] = None,
        region: Optional[str] = None,
    ) -> LeaseRunOutput:
        """Part of a lease run's log (``view`` ``"tail"`` by default, or ``"head"``,
        ``"range"``, ``"search"``, ``"errors"``). Holder only; ``running`` True: read again later."""
        query = {
            "view": view,
            "lines": lines,
            "from": from_line,
            "to": to_line,
            "pattern": pattern,
            "regex": regex,
            "ignore_case": ignore_case,
            "context": context,
            "max_matches": max_matches,
        }
        raw = self._t.request(
            "GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/runs/{seg(run_id)}/output", query=query, region=region
        )
        return LeaseRunOutput.from_raw(raw, self._t.region_of(region))

    def list_artifacts(self, lease_id: str, *, region: Optional[str] = None) -> List[LeaseArtifact]:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/artifacts", region=region)
        return [LeaseArtifact.from_raw(a, self._t.region_of(region)) for a in raw.get("artifacts") or []]

    def get_artifact(self, lease_id: str, artifact_id: str, *, region: Optional[str] = None) -> LeaseArtifact:
        raw = self._t.request(
            "GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/artifacts/{seg(artifact_id)}", region=region
        )
        return LeaseArtifact.from_raw(raw, self._t.region_of(region))

    def download_artifact(self, lease_id: str, artifact_id: str, *, region: Optional[str] = None) -> bytes:
        """The artifact's content."""
        return self._t.request_bytes(
            "GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/artifacts/{seg(artifact_id)}/content", region=region
        )

    def delete_artifact(self, lease_id: str, artifact_id: str, *, region: Optional[str] = None) -> None:
        self._t.request(
            "DELETE", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/artifacts/{seg(artifact_id)}", region=region
        )

    def list_caches(self, lease_id: str, *, region: Optional[str] = None) -> List[CacheView]:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/caches", region=region)
        return [CacheView.from_raw(c, self._t.region_of(region)) for c in raw.get("caches") or []]

    def list_pool_caches(self, pool_id: str, *, region: Optional[str] = None) -> List[CacheView]:
        raw = self._t.request("GET", f"/api/v1/orgs/{self._org()}/build/pools/{seg(pool_id)}/caches", region=region)
        return [CacheView.from_raw(c, self._t.region_of(region)) for c in raw.get("caches") or []]

    def purge_pool_cache(self, pool_id: str, cache_name: str, *, region: Optional[str] = None) -> None:
        self._t.request(
            "DELETE", f"/api/v1/orgs/{self._org()}/build/pools/{seg(pool_id)}/caches/{seg(cache_name)}", region=region
        )

    def connect_info(self, lease_id: str, *, region: Optional[str] = None) -> LeaseConnectInfo:
        """How to reach the lease's host: its workspace's connect info, or a lab host's SSH relay."""
        lease = self.get(lease_id, region=region)
        if lease.workspace_id:
            return LeaseConnectInfo(
                lease=lease, kind="workspace", workspace=self._workspaces.connect_info(lease.workspace_id, region=region)
            )
        if lease.lab_host_id:
            relay = f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/ssh"
            return LeaseConnectInfo(lease=lease, kind="lab", ssh_relay_path=relay, ssh_user=lease.ssh_user)
        return LeaseConnectInfo(lease=lease, kind="pending")

    def ssh_certificate(self, lease_id: str, public_key: str, *, region: Optional[str] = None) -> SSHCertificate:
        """A short-lived SSH certificate for the lease's host, for your public key."""
        raw = self._t.request(
            "POST",
            f"/api/v1/orgs/{self._org()}/build/leases/{seg(lease_id)}/ssh/certificate",
            region=region,
            json_body={"public_key": public_key},
        )
        return SSHCertificate(
            certificate=str(raw.get("certificate") or ""),
            serial=str(raw.get("serial") or ""),
            key_id=str(raw.get("key_id") or ""),
            principals=list(raw.get("principals") or []),
            ssh=dict(raw.get("ssh") or {}),
            valid_after=parse_time(raw.get("valid_after")),
            valid_before=parse_time(raw.get("valid_before")),
        )


class Workstations:
    """Workstations: persistent computers with a desktop."""

    def __init__(self, t: Transport) -> None:
        self._t = t

    def wake(
        self,
        workstation_id: str,
        *,
        wait: bool = True,
        timeout: float = 300.0,
        poll: float = 5.0,
        region: Optional[str] = None,
    ) -> Raw:
        """Wakes a sleeping or stopped workstation from its last save and answers it.

        The route waits for the machine about 20 seconds and then answers state ``waking`` while
        it boots on; with ``wait`` (the default) this reads the workstation until it is no longer
        waking, within ``timeout`` seconds. The answer's ``state`` is ``running`` once the desktop
        is up; ``sleeping`` or ``stopped`` with ``state_reason`` when the start failed; still
        ``waking`` when the wait ran out (call ``wake`` again: it waits for the same wake)."""
        path = f"/api/v1/workstations/{seg(workstation_id)}"
        ws: Raw = self._t.request("POST", path + "/wake", region=region, json_body={})
        until = time.monotonic() + timeout
        while wait and ws.get("state") == "waking" and time.monotonic() < until:
            self._t.sleep(min(poll, max(until - time.monotonic(), 0.0)))
            ws = self._t.request("GET", path, region=region)
        return ws

    def remote_desktop(
        self,
        workstation_id: str,
        *,
        ttl_seconds: Optional[int] = None,
        drive_redirection: bool = False,
        region: Optional[str] = None,
    ) -> Raw:
        """Takes the workstation's turn and opens a Remote Desktop connection to its desktop.

        Only a person in their own sign-in session (never an API key or an agent: 403
        ``person_required``). The answer's ``rdp`` holds a single-use ``ticket`` for the WebSocket at
        ``connect_path`` (offer ``subprotocol`` and ``ticket_protocol_prefix + ticket``, within a
        minute) and the ``username`` and one-time ``password`` of this connection. The Sandscale CLI
        does all of this: ``sandscale workstation rdp <id>``. The connection ends when the turn ends.
        ``drive_redirection`` needs the organization's Remote Desktop policy to allow it."""
        body: Raw = {}
        if ttl_seconds is not None:
            body["ttl_seconds"] = ttl_seconds
        if drive_redirection:
            body["drive_redirection"] = True
        result: Raw = self._t.request("POST", f"/api/v1/workstations/{seg(workstation_id)}/rdp", region=region, json_body=body)
        return result
