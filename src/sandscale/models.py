# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""What the API answers, as dataclasses. Every model keeps the server's full answer in ``raw``
and the ``region`` it was read from, so later calls on it go there."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Generic, List, Mapping, Optional, TypeVar

from .errors import SandscaleError

T = TypeVar("T")
Raw = dict[str, Any]


def parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _str(raw: Mapping[str, Any], key: str) -> Optional[str]:
    value = raw.get(key)
    return value if isinstance(value, str) and value else None


@dataclass
class RegionPage:
    """One region's page of a list; lists without a region read every live region."""

    region: Optional[str]
    has_more: bool = False
    next_cursor: Optional[str] = None
    #: Set when this region could not be read; the other regions' items are still returned.
    error: Optional[SandscaleError] = None


@dataclass
class ListResult(Generic[T]):
    data: list[T] = field(default_factory=list)
    pages: list[RegionPage] = field(default_factory=list)


@dataclass
class Sandbox:
    id: str
    status: str
    raw: Raw
    region: Optional[str] = None
    name: Optional[str] = None
    template_id: Optional[str] = None
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    timeout_seconds: Optional[int] = None
    status_reason: Optional[str] = None
    end_reason: Optional[str] = None
    end_summary: Optional[str] = None
    created_at: Optional[datetime] = None
    can_pause: Optional[bool] = None
    can_resume: Optional[bool] = None
    #: What it was started from: a built-in template (``builtin:go``), the organization
    #: template's id, or ``builtin:base``.
    template: Optional[str] = None
    #: The image it runs, pinned by digest; None for the workers' default image.
    image: Optional[str] = None
    labels: Optional[dict[str, str]] = None
    metadata: Optional[dict[str, str]] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Sandbox":
        suspend = raw.get("suspend") if isinstance(raw.get("suspend"), dict) else None
        return cls(
            id=str(raw.get("id")),
            status=str(raw.get("status") or ""),
            raw=raw,
            region=region,
            name=_str(raw, "name"),
            template_id=_str(raw, "template_id"),
            cpu_count=raw.get("cpu_count"),
            memory_mb=raw.get("mem_mb"),
            timeout_seconds=raw.get("ttl_seconds"),
            status_reason=_str(raw, "status_reason"),
            end_reason=_str(raw, "end_reason"),
            end_summary=_str(raw, "end_summary"),
            created_at=parse_time(raw.get("created_at")),
            can_pause=suspend.get("can_pause") if suspend else None,
            can_resume=suspend.get("can_resume") if suspend else None,
            template=_str(raw, "template"),
            image=_str(raw, "image"),
            labels=raw.get("labels") if isinstance(raw.get("labels"), dict) else None,
            metadata=raw.get("metadata") if isinstance(raw.get("metadata"), dict) else None,
        )


@dataclass
class RunResult:
    run_id: str
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int = 0
    oom_killed: bool = False
    timed_out: bool = False
    #: Why the sandbox could not run the command at all (``exit_code`` is then -1); a command
    #: that ran and failed has none.
    error: Optional[str] = None
    #: True when the output callbacks received live output; False when they got it at the end.
    streamed: bool = False
    #: What about the result needs attention (empty when nothing does); key on ``kind``.
    notices: "list[Notice]" = field(default_factory=list)


@dataclass
class RunEnd:
    """How a run ended, as its log stream's done event says (``exit_code`` once it ended)."""

    run_id: str
    raw: Raw
    status: Optional[str] = None
    exit_code: Optional[int] = None
    oom_killed: bool = False
    timed_out: bool = False

    @classmethod
    def from_raw(cls, run_id: str, raw: Raw) -> "RunEnd":
        code = raw.get("exit_code")
        return cls(
            run_id=str(raw.get("run_id") or run_id),
            raw=raw,
            status=_str(raw, "status"),
            exit_code=code if isinstance(code, int) else None,
            oom_killed=raw.get("oom_killed") is True,
            timed_out=raw.get("timed_out") is True,
        )


@dataclass
class Notice:
    """A notice of a result (https://sandscale.dev/docs/reference/api/sandboxes, the account notices' shape): its ``id``, a
    stable ``kind`` to key on, one ``message`` for a person, a ``severity``, and the kind's own
    fields (``action``, ``host``, ``seconds_left``, ...) in ``fields``."""

    id: str
    kind: str
    message: str
    severity: str = "info"
    command: Optional[str] = None
    url: Optional[str] = None
    fields: Raw = field(default_factory=dict)

    @property
    def action(self) -> Optional[str]:
        """What to do, in one sentence."""
        value = self.fields.get("action")
        return value if isinstance(value, str) else None

    @classmethod
    def from_raw(cls, raw: Raw) -> "Notice":
        rest = {k: v for k, v in raw.items() if k not in ("id", "kind", "message", "severity", "command", "url")}
        return cls(
            id=str(raw.get("id") or raw.get("kind") or ""),
            kind=str(raw.get("kind") or ""),
            message=str(raw.get("message") or ""),
            severity=str(raw.get("severity") or "info"),
            command=_str(raw, "command"),
            url=_str(raw, "url"),
            fields={k: v for k, v in raw.items() if k not in ("id", "kind", "severity", "message", "command", "url")},
        )

    @classmethod
    def list_from_raw(cls, raw: Any) -> "list[Notice]":
        """The notices of an answer; entries without a kind are left out."""
        return [cls.from_raw(n) for n in raw if isinstance(n, dict) and isinstance(n.get("kind"), str)] if isinstance(raw, list) else []


@dataclass
class BatchCommandResult:
    """One command of a batch (``Sandboxes.run_batch``)."""

    index: int
    run_id: str
    #: queued, running, completed, failed, timed_out, oom_killed, killed, refused or not_started.
    status: str
    finished: bool = False
    name: Optional[str] = None
    exit_code: Optional[int] = None
    duration_ms: int = 0
    oom_killed: bool = False
    timed_out: bool = False
    output_available: bool = False
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    error: Optional[str] = None
    reason: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw) -> "BatchCommandResult":
        code = raw.get("exit_code")
        return cls(
            index=int(raw.get("index") or 0),
            run_id=str(raw.get("run_id") or ""),
            status=str(raw.get("status") or ""),
            finished=raw.get("finished") is True,
            name=_str(raw, "name"),
            exit_code=code if isinstance(code, int) and not isinstance(code, bool) else None,
            duration_ms=int(raw.get("duration_ms") or 0),
            oom_killed=raw.get("oom_killed") is True,
            timed_out=raw.get("timed_out") is True,
            output_available=raw.get("output_available") is True,
            stdout=str(raw.get("stdout") or ""),
            stderr=str(raw.get("stderr") or ""),
            stdout_truncated=raw.get("stdout_truncated") is True,
            stderr_truncated=raw.get("stderr_truncated") is True,
            error=_str(raw, "error"),
            reason=_str(raw, "reason"),
        )


@dataclass
class BatchResult:
    """Several commands run at once in one sandbox (``Sandboxes.run_batch``, ``Sandboxes.batch``)."""

    batch_id: str
    raw: Raw
    instance_id: str = ""
    finished: bool = False
    parallel: int = 0
    total: int = 0
    succeeded: int = 0
    failed: int = 0
    not_started: int = 0
    running: int = 0
    queued: int = 0
    results: list[BatchCommandResult] = field(default_factory=list)
    notices: list[Notice] = field(default_factory=list)

    @classmethod
    def from_raw(cls, raw: Raw) -> "BatchResult":
        return cls(
            batch_id=str(raw.get("batch_id") or ""),
            raw=raw,
            instance_id=str(raw.get("instance_id") or ""),
            finished=raw.get("finished") is True,
            parallel=int(raw.get("parallel") or 0),
            total=int(raw.get("total") or 0),
            succeeded=int(raw.get("succeeded") or 0),
            failed=int(raw.get("failed") or 0),
            not_started=int(raw.get("not_started") or 0),
            running=int(raw.get("running") or 0),
            queued=int(raw.get("queued") or 0),
            results=[BatchCommandResult.from_raw(r) for r in raw.get("results") or []],
            notices=[Notice.from_raw(n) for n in raw.get("notices") or []],
        )


@dataclass
class OutputLine:
    """One numbered line of a view (``n`` counts from 1 in its stream)."""

    stream: str
    n: int
    text: str
    match: bool = False
    #: errors: the kind of error line (``go_compile``, ``python_traceback``, ...).
    rule: Optional[str] = None
    cut_bytes: int = 0


@dataclass
class OutputView:
    """A view of a run's output (https://sandscale.dev/docs/reference/api/sandboxes)."""

    kind: str
    stream: str
    lines: List[OutputLine]
    total_stdout_lines: int = 0
    total_stderr_lines: int = 0
    #: search and errors: every match of the output, also the ones not answered.
    match_count: Optional[int] = None
    rules: List[str] = field(default_factory=list)
    truncated: bool = False
    truncated_reason: Optional[str] = None
    #: The run is still running: its output so far.
    partial: bool = False
    #: A running run's start is no longer held: lines count from the oldest held line.
    numbered_from_window: bool = False

    @classmethod
    def from_raw(cls, raw: Any) -> Optional["OutputView"]:
        if not isinstance(raw, dict):
            return None
        total_lines = raw.get("total_lines")
        totals: dict[str, Any] = total_lines if isinstance(total_lines, dict) else {}
        count = raw.get("match_count")
        lines = []
        for item in raw.get("lines") or []:
            if not isinstance(item, dict):
                continue
            n = item.get("n")
            cut = item.get("cut_bytes")
            lines.append(
                OutputLine(
                    stream=str(item.get("stream") or ""),
                    n=n if isinstance(n, int) and not isinstance(n, bool) else 0,
                    text=str(item.get("text") or ""),
                    match=item.get("match") is True,
                    rule=_str(item, "rule"),
                    cut_bytes=cut if isinstance(cut, int) and not isinstance(cut, bool) else 0,
                )
            )
        so, se = totals.get("stdout"), totals.get("stderr")
        return cls(
            kind=str(raw.get("kind") or ""),
            stream=str(raw.get("stream") or ""),
            lines=lines,
            total_stdout_lines=so if isinstance(so, int) else 0,
            total_stderr_lines=se if isinstance(se, int) else 0,
            match_count=count if isinstance(count, int) and not isinstance(count, bool) else None,
            rules=[str(r) for r in raw.get("rules") or []],
            truncated=raw.get("truncated") is True,
            truncated_reason=_str(raw, "truncated_reason"),
            partial=raw.get("partial") is True,
            numbered_from_window=raw.get("numbered_from_window") is True,
        )


@dataclass
class RunOutput:
    """A run's kept output (``Sandboxes.run_output``)."""

    run_id: str
    raw: Raw
    instance_id: str = ""
    status: str = ""
    exit_code: Optional[int] = None
    finished: bool = False
    oom_killed: bool = False
    timed_out: bool = False
    output_available: bool = False
    stdout: str = ""
    stderr: str = ""
    #: Why the sandbox could not run the command, or why its output was withheld.
    error: Optional[str] = None
    output_expires_at: Optional[datetime] = None
    #: ``"running"`` or ``"not_kept"`` when there is no output.
    reason: Optional[str] = None
    #: What about the finished run needs attention (empty when nothing does).
    notices: list[Notice] = field(default_factory=list)
    #: The view asked for; stdout and stderr are then empty.
    view: Optional[OutputView] = None

    @classmethod
    def from_raw(cls, raw: Raw) -> "RunOutput":
        code = raw.get("exit_code")
        return cls(
            run_id=str(raw.get("run_id") or ""),
            raw=raw,
            instance_id=str(raw.get("instance_id") or ""),
            status=str(raw.get("status") or ""),
            exit_code=code if isinstance(code, int) and not isinstance(code, bool) else None,
            finished=raw.get("finished") is True,
            oom_killed=raw.get("oom_killed") is True,
            timed_out=raw.get("timed_out") is True,
            output_available=raw.get("output_available") is True,
            stdout=str(raw.get("stdout") or ""),
            stderr=str(raw.get("stderr") or ""),
            error=_str(raw, "error"),
            output_expires_at=parse_time(raw.get("output_expires_at")),
            reason=_str(raw, "reason"),
            notices=Notice.list_from_raw(raw.get("notices")),
            view=OutputView.from_raw(raw.get("view")),
        )


@dataclass(frozen=True)
class VaultEnvRef:
    """One Sandscale Vault value of a sandbox's environment: variable ``name`` gets ``field`` of
    the secret at ``path``."""

    name: str
    path: str
    field: str


@dataclass
class OutputChunk:
    stream: str  # "stdout" or "stderr"
    data: str
    chunk_index: int


@dataclass
class FileEntry:
    name: str
    path: str
    is_dir: bool
    size: Optional[int] = None


@dataclass
class ActivityDay:
    """One UTC day (``YYYY-MM-DD``) with at least one of your commands."""

    date: str
    count: int


@dataclass
class SandboxActivity:
    """Your own sandbox commands per UTC day (``sandboxes.activity``): ``from_`` and ``to`` are the
    first and last day counted (``to`` is today), ``days`` the days with a command, oldest first."""

    from_: str
    to: str
    total: int
    days: list[ActivityDay]
    raw: Raw
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "SandboxActivity":
        days = [d for d in raw.get("days") or [] if isinstance(d, Mapping)]
        return cls(
            from_=str(raw.get("from") or ""),
            to=str(raw.get("to") or ""),
            total=int(raw.get("total") or 0),
            days=[ActivityDay(date=str(d.get("date") or ""), count=int(d.get("count") or 0)) for d in days],
            raw=raw,
            region=region,
        )


@dataclass
class Snapshot:
    id: str
    instance_id: str
    status: str
    label: str
    size_bytes: int
    raw: Raw
    region: Optional[str] = None
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    failure: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Snapshot":
        return cls(
            id=str(raw.get("id")),
            instance_id=str(raw.get("instance_id") or ""),
            status=str(raw.get("status") or ""),
            label=str(raw.get("label") or ""),
            size_bytes=int(raw.get("size_bytes") or 0),
            raw=raw,
            region=region,
            created_at=parse_time(raw.get("created_at")),
            expires_at=parse_time(raw.get("expires_at")),
            failure=_str(raw, "failure"),
        )


@dataclass
class Volume:
    """A persistent volume: versioned contents kept between sandboxes, in one region."""

    id: str
    name: str
    status: str
    raw: Raw
    region: Optional[str] = None
    #: The committed version (0 for an empty volume).
    version: int = 0
    size_bytes: int = 0
    max_bytes: int = 0
    sha256: Optional[str] = None
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    #: The sandbox holding the read-write attachment, when one does.
    writer_instance_id: Optional[str] = None
    #: How many read-only attachments there are.
    readers: int = 0

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Volume":
        return cls(
            id=str(raw.get("id")),
            name=str(raw.get("name") or ""),
            status=str(raw.get("status") or ""),
            raw=raw,
            region=region,
            version=int(raw.get("version") or 0),
            size_bytes=int(raw.get("size_bytes") or 0),
            max_bytes=int(raw.get("max_bytes") or 0),
            sha256=_str(raw, "sha256"),
            created_by=_str(raw, "created_by"),
            created_at=parse_time(raw.get("created_at")),
            updated_at=parse_time(raw.get("updated_at")),
            writer_instance_id=_str(raw, "writer_instance_id"),
            readers=int(raw.get("readers") or 0),
        )


@dataclass
class VolumeAttachment:
    """A volume attached to a sandbox."""

    id: str
    volume_id: str
    volume_name: str
    instance_id: str
    mode: str  # "rw" or "ro"
    mount_path: str
    raw: Raw
    #: The volume version the attachment started from.
    base_version: int = 0
    attached_by: Optional[str] = None
    attached_at: Optional[datetime] = None

    @classmethod
    def from_raw(cls, raw: Raw) -> "VolumeAttachment":
        return cls(
            id=str(raw.get("id") or ""),
            volume_id=str(raw.get("volume_id") or ""),
            volume_name=str(raw.get("volume_name") or ""),
            instance_id=str(raw.get("instance_id") or ""),
            mode=str(raw.get("mode") or ""),
            mount_path=str(raw.get("mount_path") or ""),
            raw=raw,
            base_version=int(raw.get("base_version") or 0),
            attached_by=_str(raw, "attached_by"),
            attached_at=parse_time(raw.get("attached_at")),
        )


@dataclass
class CacheResult:
    """The answer of a cache restore or save. The server computed ``key`` from the lockfile."""

    key: str
    ecosystem: str
    path: str
    raw: Raw
    cache_id: Optional[str] = None
    #: Restore: a cache entry was found and unpacked.
    hit: bool = False
    #: Save: a new entry was written.
    saved: bool = False
    #: An entry for the key exists (a save never overwrites it).
    exists: bool = False
    size_bytes: int = 0

    @classmethod
    def from_raw(cls, raw: Raw) -> "CacheResult":
        return cls(
            key=str(raw.get("key") or ""),
            ecosystem=str(raw.get("ecosystem") or ""),
            path=str(raw.get("path") or ""),
            raw=raw,
            cache_id=_str(raw, "cache_id"),
            hit=raw.get("hit") is True,
            saved=raw.get("saved") is True,
            exists=raw.get("exists") is True,
            size_bytes=int(raw.get("size_bytes") or 0),
        )


@dataclass
class DependencyCache:
    """A dependency cache entry of the organization."""

    id: str
    ecosystem: str
    key: str
    status: str
    raw: Raw
    region: Optional[str] = None
    lockfile_name: Optional[str] = None
    path: Optional[str] = None
    size_bytes: int = 0
    created_by: Optional[str] = None
    created_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "DependencyCache":
        return cls(
            id=str(raw.get("id")),
            ecosystem=str(raw.get("ecosystem") or ""),
            key=str(raw.get("key") or ""),
            status=str(raw.get("status") or ""),
            raw=raw,
            region=region,
            lockfile_name=_str(raw, "lockfile_name"),
            path=_str(raw, "path"),
            size_bytes=int(raw.get("size_bytes") or 0),
            created_by=_str(raw, "created_by"),
            created_at=parse_time(raw.get("created_at")),
            last_used_at=parse_time(raw.get("last_used_at")),
            expires_at=parse_time(raw.get("expires_at")),
        )


@dataclass
class Workspace:
    id: str
    name: str
    status: str
    raw: Raw
    region: Optional[str] = None
    health: Optional[str] = None
    template_id: Optional[str] = None
    owner_id: Optional[str] = None
    project_id: Optional[str] = None
    created_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Workspace":
        return cls(
            id=str(raw.get("id")),
            name=str(raw.get("name") or ""),
            status=str(raw.get("status") or ""),
            raw=raw,
            region=region,
            health=_str(raw, "health"),
            template_id=_str(raw, "template_id"),
            owner_id=_str(raw, "owner_id"),
            project_id=_str(raw, "project_id"),
            created_at=parse_time(raw.get("created_at")),
            last_used_at=parse_time(raw.get("last_used_at")),
        )


@dataclass
class WorkspaceBuild:
    """Start and stop are builds the server queues (202 Accepted)."""

    id: str
    workspace_id: str
    state: str
    raw: Raw
    region: Optional[str] = None
    desired_state: Optional[str] = None
    build_number: Optional[int] = None
    failure_message: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "WorkspaceBuild":
        return cls(
            id=str(raw.get("id")),
            workspace_id=str(raw.get("workspace_id") or ""),
            state=str(raw.get("state") or ""),
            raw=raw,
            region=region,
            desired_state=_str(raw, "desired_state"),
            build_number=raw.get("build_number"),
            failure_message=_str(raw, "failure_message"),
        )


@dataclass
class ConnectInfo:
    ssh_host: str
    ssh_ready: bool
    raw: Raw
    ssh_command: Optional[str] = None
    port_forward_command: Optional[str] = None
    folder: Optional[str] = None
    ssh_unavailable_reason: Optional[str] = None
    links: list[Raw] = field(default_factory=list)

    @classmethod
    def from_raw(cls, raw: Raw) -> "ConnectInfo":
        return cls(
            ssh_host=str(raw.get("ssh_host") or ""),
            ssh_ready=raw.get("ssh_ready") is True,
            raw=raw,
            ssh_command=_str(raw, "ssh_command"),
            port_forward_command=_str(raw, "port_forward_command"),
            folder=_str(raw, "folder"),
            ssh_unavailable_reason=_str(raw, "ssh_unavailable_reason"),
            links=list(raw.get("links") or []),
        )


@dataclass
class Lease:
    id: str
    pool_id: str
    state: str
    raw: Raw
    region: Optional[str] = None
    size: Optional[str] = None
    workspace_id: Optional[str] = None
    lab_host_id: Optional[str] = None
    ssh_user: Optional[str] = None
    expires_at: Optional[datetime] = None
    end_reason: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Lease":
        size: Raw = raw["size"] if isinstance(raw.get("size"), dict) else {}
        host: Raw = raw["host"] if isinstance(raw.get("host"), dict) else {}
        return cls(
            id=str(raw.get("id")),
            pool_id=str(raw.get("pool_id") or ""),
            state=str(raw.get("state") or ""),
            raw=raw,
            region=region,
            size=_str(size, "name"),
            workspace_id=_str(raw, "workspace_id"),
            lab_host_id=_str(raw, "lab_host_id"),
            ssh_user=_str(host, "ssh_user"),
            expires_at=parse_time(raw.get("expires_at")),
            end_reason=_str(raw, "end_reason"),
        )


@dataclass
class Pool:
    id: str
    name: str
    backend: str
    raw: Raw
    region: Optional[str] = None
    sizes: list[str] = field(default_factory=list)
    requires_approval: bool = False

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Pool":
        return cls(
            id=str(raw.get("id")),
            name=str(raw.get("name") or ""),
            backend=str(raw.get("backend") or ""),
            raw=raw,
            region=region,
            sizes=[str(s.get("name")) for s in raw.get("sizes") or [] if isinstance(s, dict)],
            requires_approval=raw.get("requires_approval") is True,
        )


@dataclass
class LeaseConnectInfo:
    lease: Lease
    #: "workspace": connect like a workspace; "lab": SSH through the relay; "pending": no host yet.
    kind: str
    workspace: Optional[ConnectInfo] = None
    #: For a lab lease: the relay path (WebSocket, binary SSH) on the region's API origin.
    ssh_relay_path: Optional[str] = None
    ssh_user: Optional[str] = None


@dataclass
class SSHCertificate:
    certificate: str
    serial: str
    key_id: str
    principals: list[str]
    ssh: Raw
    valid_after: Optional[datetime] = None
    valid_before: Optional[datetime] = None


@dataclass
class ForkChild:
    id: str
    status: str
    error: Optional[str] = None


@dataclass
class ForkNotice:
    """One notice of a fork answer."""

    code: str
    message: str


@dataclass
class ForkPerson:
    """The teammate a fork was for."""

    user_id: str
    label: str


@dataclass
class Fork:
    """A fork of a running sandbox into N sandboxes (each child a sandbox of its own)."""

    id: str
    parent_id: str
    status: str
    requested: int
    started: int
    children: "list[ForkChild]"
    raw: Raw
    region: Optional[str] = None
    created_at: Optional[datetime] = None
    parent_stopped_ms: Optional[int] = None
    notices: "list[ForkNotice]" = field(default_factory=list)
    for_user: Optional[ForkPerson] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "Fork":
        fu = raw.get("for_user")
        return cls(
            id=str(raw.get("id")),
            parent_id=str(raw.get("parent_id") or ""),
            status=str(raw.get("status") or ""),
            requested=int(raw.get("requested") or 0),
            started=int(raw.get("started") or 0),
            children=[
                ForkChild(id=str(c.get("id")), status=str(c.get("status") or ""), error=_str(c, "error"))
                for c in raw.get("children") or []
            ],
            raw=raw,
            region=region,
            created_at=parse_time(raw.get("created_at")),
            parent_stopped_ms=int(raw["parent_stopped_ms"]) if isinstance(raw.get("parent_stopped_ms"), int) else None,
            notices=[ForkNotice(code=str(n.get("code") or ""), message=str(n.get("message") or "")) for n in raw.get("notices") or []],
            for_user=ForkPerson(user_id=str(fu.get("user_id") or ""), label=str(fu.get("label") or "")) if isinstance(fu, dict) else None,
        )
