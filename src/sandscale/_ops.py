# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

"""The requests and answers of the sandbox handle's operations, shared by the sync and async
clients: each operation is one request (``Req``) and a parser of its answer."""

from __future__ import annotations

import gzip
import io
import tarfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, List, Mapping, Optional, Sequence, Tuple, Union

from ._transport import seg
from .errors import SandscaleError
from .models import Fork, parse_time

Raw = dict[str, Any]


@dataclass
class Req:
    method: str
    path: str
    query: Optional[Raw] = None
    body: Optional[Raw] = None


@dataclass
class FileInfo:
    """One file, directory or link of a sandbox (``files.stat``)."""

    name: str
    path: str
    #: ``file``, ``dir``, ``symlink`` or ``other``.
    type: str
    size: int
    #: Permission bits in octal (``"0644"``); None where the image has no stat(1).
    mode: Optional[str] = None
    modified_at: Optional[datetime] = None
    symlink_target: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw) -> "FileInfo":
        return cls(
            name=str(raw.get("name") or ""),
            path=str(raw.get("path") or ""),
            type=str(raw.get("type") or "other"),
            size=int(raw.get("size_bytes") or 0),
            mode=raw.get("mode") or None,
            modified_at=parse_time(raw.get("modified_at")),
            symlink_target=raw.get("symlink_target") or None,
        )


@dataclass
class ListEntry:
    """One entry of a listing; depth 1 is a direct child of the listed directory."""

    name: str
    path: str
    type: str
    is_dir: bool
    size: int
    depth: int


@dataclass
class FileListing:
    path: str
    depth: int
    entries: List[ListEntry]
    #: True when the server stopped at its 10,000 entries.
    truncated: bool


@dataclass
class WriteEntry:
    """One file of ``files.write_files``."""

    path: str
    data: Union[bytes, str]
    #: Octal permission bits, default 0644.
    mode: Optional[str] = None


@dataclass
class SandboxLifetime:
    """A sandbox's lifetime after ``set_timeout``."""

    id: str
    #: Its time to live counted from its start.
    ttl_seconds: int
    limit_seconds: int
    #: What sets the cap: ``plan`` (the plan's session length) or ``server``.
    bound_by: str
    started_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    max_expires_at: Optional[datetime] = None


@dataclass
class MetricSample:
    raw: Raw
    timestamp: Optional[datetime] = None
    cpu_used_pct: Optional[float] = None
    mem_used_mb: Optional[float] = None
    disk_used_mb: Optional[float] = None
    disk_total_mb: Optional[float] = None


@dataclass
class SandboxMetrics:
    """CPU, memory and disk samples; ``available`` False with the server's reason where none are taken."""

    available: bool
    status: str
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    code: Optional[str] = None
    reason: Optional[str] = None
    samples: List[MetricSample] = field(default_factory=list)


@dataclass
class CommandInfo:
    run_id: str
    status: str
    command: List[str]
    exit_code: Optional[int] = None
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None


@dataclass
class ForkPage:
    data: List[Fork]
    has_more: bool = False
    next_cursor: Optional[str] = None


def _inst(sandbox_id: str, rest: str = "") -> str:
    return f"/api/v1/sandbox/instances/{seg(sandbox_id)}{rest}"


def set_timeout(sandbox_id: str, seconds: int) -> Req:
    return Req("POST", _inst(sandbox_id, "/timeout"), body={"timeout_seconds": seconds})


def parse_lifetime(raw: Raw, sandbox_id: str) -> SandboxLifetime:
    return SandboxLifetime(
        id=str(raw.get("id") or sandbox_id),
        ttl_seconds=int(raw.get("ttl_seconds") or 0),
        limit_seconds=int(raw.get("limit_seconds") or 0),
        bound_by=str(raw.get("bound_by") or ""),
        started_at=parse_time(raw.get("started_at")),
        expires_at=parse_time(raw.get("expires_at")),
        max_expires_at=parse_time(raw.get("max_expires_at")),
    )


def stat(sandbox_id: str, path: str) -> Req:
    return Req("GET", _inst(sandbox_id, "/files/stat"), query={"path": path})


def remove(sandbox_id: str, path: str, recursive: bool) -> Req:
    return Req("DELETE", _inst(sandbox_id, "/files"), query={"path": path, "recursive": "true" if recursive else None})


def rename(sandbox_id: str, src: str, dst: str, overwrite: bool) -> Req:
    return Req("POST", _inst(sandbox_id, "/files/rename"), body={"from": src, "to": dst, "overwrite": overwrite})


def make_dir(sandbox_id: str, path: str) -> Req:
    return Req("POST", _inst(sandbox_id, "/files/mkdir"), body={"path": path})


def list_tree(sandbox_id: str, path: str, depth: int) -> Req:
    return Req("GET", _inst(sandbox_id, "/files"), query={"path": path, "depth": depth})


def parse_listing(raw: Raw, path: str, depth: int) -> FileListing:
    entries = [
        ListEntry(
            name=str(e.get("name") or ""),
            path=str(e.get("path") or ""),
            type=str(e.get("type") or "other"),
            is_dir=e.get("type") == "dir",
            size=int(e.get("size_bytes") or 0),
            depth=int(e.get("depth") or 1),
        )
        for e in raw.get("entries") or []
        if isinstance(e, dict)
    ]
    return FileListing(path=str(raw.get("path") or path), depth=int(raw.get("depth") or depth), entries=entries, truncated=raw.get("truncated") is True)


def metrics(sandbox_id: str) -> Req:
    return Req("GET", _inst(sandbox_id, "/metrics"))


def parse_metrics(raw: Raw) -> SandboxMetrics:
    alloc: Raw = raw["allocation"] if isinstance(raw.get("allocation"), dict) else {}
    samples = [
        MetricSample(
            raw=m,
            timestamp=parse_time(m.get("timestamp")),
            cpu_used_pct=m.get("cpu_used_pct"),
            mem_used_mb=m.get("mem_used_mb"),
            disk_used_mb=m.get("disk_used_mb"),
            disk_total_mb=m.get("disk_total_mb"),
        )
        for m in raw.get("metrics") or []
        if isinstance(m, dict)
    ]
    return SandboxMetrics(
        available=raw.get("available") is True or (bool(samples) and not raw.get("code")),
        status=str(raw.get("status") or ""),
        cpu_count=alloc.get("cpu_count"),
        memory_mb=alloc.get("mem_total_mb"),
        code=raw.get("code") or None,
        reason=raw.get("reason") or None,
        samples=samples,
    )


def list_commands(sandbox_id: str) -> Req:
    return Req("GET", _inst(sandbox_id, "/runs"))


def parse_commands(raw: Raw) -> List[CommandInfo]:
    out = []
    for r in raw.get("data") or []:
        if not isinstance(r, dict):
            continue
        code = r.get("exit_code")
        out.append(
            CommandInfo(
                run_id=str(r.get("id") or ""),
                status=str(r.get("status") or ""),
                command=[str(c) for c in r.get("command") or []],
                exit_code=code if isinstance(code, int) else None,
                started_at=parse_time(r.get("started_at")),
                finished_at=parse_time(r.get("finished_at")),
            )
        )
    return out


def cancel_run(run_id: str) -> Req:
    return Req("DELETE", f"/api/v1/sandbox/runs/{seg(run_id)}")


def get_run(run_id: str) -> Req:
    return Req("GET", f"/api/v1/sandbox/runs/{seg(run_id)}")


def list_forks(sandbox_id: str, limit: Optional[int], cursor: Optional[str]) -> Req:
    return Req("GET", _inst(sandbox_id, "/forks"), query={"limit": limit, "cursor": cursor})


def parse_forks(raw: Raw, region: Optional[str]) -> ForkPage:
    return ForkPage(
        data=[Fork.from_raw(f, region) for f in raw.get("data") or [] if isinstance(f, dict)],
        has_more=raw.get("has_more") is True,
        next_cursor=raw.get("next_cursor") or None,
    )


def start_command(
    sandbox_id: str,
    argv: List[str],
    env: Optional[Mapping[str, str]],
    workdir: Optional[str],
    timeout: int,
    stdin_b64: Optional[str],
) -> Req:
    body: Raw = {"command": argv, "timeout_sec": timeout, "wait": False}
    if env is not None:
        body["env"] = dict(env)
    if workdir is not None:
        body["workdir"] = workdir
    if stdin_b64 is not None:
        body["stdin"] = stdin_b64
    return Req("POST", _inst(sandbox_id, "/exec"), body=body)


def run_id_of(raw: Raw) -> str:
    run_id = str(raw.get("run_id") or raw.get("id") or "")
    if not run_id:
        raise SandscaleError(502, "no_run_id", "the server started the command without naming its run")
    return run_id


def already_finished(e: Exception) -> bool:
    return isinstance(e, SandscaleError) and e.code == "already_finished"


def file_not_found(e: Exception) -> bool:
    return isinstance(e, SandscaleError) and e.code == "file_not_found"


def ended_or_gone(e: Exception) -> bool:
    return isinstance(e, SandscaleError) and e.status in (404, 409)


def entries_of(files: Sequence[Union[WriteEntry, Tuple[str, Union[bytes, str]], Mapping[str, Any]]]) -> List[WriteEntry]:
    out = []
    for f in files:
        if isinstance(f, WriteEntry):
            out.append(f)
        elif isinstance(f, tuple):
            out.append(WriteEntry(path=f[0], data=f[1]))
        else:
            out.append(WriteEntry(path=str(f["path"]), data=f["data"], mode=f.get("mode")))
    return out


def tar_gz(files: Sequence[WriteEntry], directory: str) -> bytes:
    """A gzip tar archive of ``files``, their paths relative to ``directory`` (absolute paths
    must be below it)."""
    base = directory if directory.endswith("/") else directory + "/"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for f in files:
            name = f.path
            if name.startswith("/"):
                if not name.startswith(base):
                    raise SandscaleError(400, "invalid_request", f"{f.path} is not below {directory}; write it with files.write or pass dir")
                name = name[len(base):]
            if not name or any(part in ("", "..") for part in name.split("/")):
                raise SandscaleError(400, "invalid_request", f'{f.path}: name a file below {directory} without ".." or empty segments')
            data = f.data.encode("utf-8") if isinstance(f.data, str) else bytes(f.data)
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = int(f.mode or "0644", 8)
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return gzip.compress(buf.getvalue())


def project(sandbox_id: str, directory: str) -> Req:
    return Req("POST", _inst(sandbox_id, "/project"), query={"dir": directory})


def parse_project(raw: Optional[Raw], count: int) -> Raw:
    raw = raw or {}
    return {"files": int(raw.get("files") or count), "bytes": int(raw.get("bytes") or raw.get("size_bytes") or 0)}


def is_active(status: str) -> bool:
    return status in ("pending", "starting", "running")


def not_active(status: str) -> SandscaleError:
    return SandscaleError(409, "instance_not_active", f"the sandbox has ended ({status}); start a new one")


def batch_body(
    commands: Sequence[Any],
    env: Optional[Mapping[str, str]],
    workdir: Optional[str],
    timeout: int,
    max_parallel: Optional[int],
    fail_fast: bool,
    tail_bytes: Optional[int],
    wait: bool,
) -> Raw:
    """The body of an exec batch: each command a shell line, an argv or a mapping with ``command``
    and optionally ``name``, ``env``, ``workdir``, ``timeout`` and ``stdin``."""
    import base64

    from ._services import shell_command

    cmds: list[Raw] = []
    for c in commands:
        spec: Mapping[str, Any] = c if isinstance(c, Mapping) else {"command": c}
        command = spec.get("command")
        out: Raw = {"command": shell_command(command) if isinstance(command, str) else list(command or [])}
        for key, name in (("name", "name"), ("workdir", "workdir"), ("timeout", "timeout_sec")):
            if spec.get(key) is not None:
                out[name] = spec[key]
        if spec.get("env") is not None:
            out["env"] = dict(spec["env"])
        if spec.get("stdin") is not None:
            data = spec["stdin"]
            out["stdin"] = base64.b64encode(data.encode() if isinstance(data, str) else bytes(data)).decode()
        cmds.append(out)
    body: Raw = {"commands": cmds, "timeout_sec": timeout}
    if env is not None:
        body["env"] = dict(env)
    if workdir is not None:
        body["workdir"] = workdir
    if max_parallel is not None:
        body["max_parallel"] = max_parallel
    if fail_fast:
        body["fail_fast"] = True
    if tail_bytes is not None:
        body["tail_bytes"] = tail_bytes
    if not wait:
        body["wait"] = False
    return body


#: How long a waited batch may take: an hour of commands and the server's margin, plus ours.
BATCH_MAX_SECONDS = 3600.0 + 45.0 + 30.0
