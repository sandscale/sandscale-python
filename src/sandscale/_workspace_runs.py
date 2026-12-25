# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Commands in a workspace: waited, or in the background with views of their output."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .models import Notice, OutputView

Raw = Dict[str, Any]


@dataclass
class WorkspaceExecResult:
    """A waited command's result (``Workspaces.exec``)."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int = 0
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    error: Optional[str] = None
    notices: List[Notice] = field(default_factory=list)

    @classmethod
    def from_raw(cls, raw: Raw) -> "WorkspaceExecResult":
        code = raw.get("exit_code")
        return cls(
            exit_code=code if isinstance(code, int) else -1,
            stdout=str(raw.get("stdout") or ""),
            stderr=str(raw.get("stderr") or ""),
            duration_ms=int(raw.get("duration_ms") or 0),
            stdout_truncated=bool(raw.get("stdout_truncated")),
            stderr_truncated=bool(raw.get("stderr_truncated")),
            timed_out=bool(raw.get("timed_out")),
            error=raw.get("error") or None,
            notices=Notice.list_from_raw(raw.get("notices")),
        )


@dataclass
class WorkspaceRunStart:
    """A background run just started (``Workspaces.exec_background``)."""

    run_id: str
    workspace_id: str
    state: str
    timeout_sec: int = 0

    @classmethod
    def from_raw(cls, raw: Raw) -> "WorkspaceRunStart":
        return cls(run_id=str(raw.get("run_id") or ""), workspace_id=str(raw.get("workspace_id") or ""),
                   state=str(raw.get("state") or ""), timeout_sec=int(raw.get("timeout_sec") or 0))


@dataclass
class WorkspaceRun:
    """A background run: running, exited, timed_out, stopped or lost."""

    run_id: str
    workspace_id: str
    state: str
    exit_code: Optional[int] = None
    started_at: Optional[str] = None
    ended_at: Optional[str] = None
    duration_ms: Optional[int] = None
    timed_out: bool = False
    stdout_bytes: int = 0
    stderr_bytes: int = 0

    @classmethod
    def from_raw(cls, raw: Any) -> "WorkspaceRun":
        r = raw if isinstance(raw, dict) else {}
        code = r.get("exit_code")
        dur = r.get("duration_ms")
        return cls(run_id=str(r.get("run_id") or ""), workspace_id=str(r.get("workspace_id") or ""), state=str(r.get("state") or ""),
                   exit_code=code if isinstance(code, int) else None, started_at=r.get("started_at") or None,
                   ended_at=r.get("ended_at") or None, duration_ms=dur if isinstance(dur, int) else None,
                   timed_out=bool(r.get("timed_out")), stdout_bytes=int(r.get("stdout_bytes") or 0),
                   stderr_bytes=int(r.get("stderr_bytes") or 0))


@dataclass
class WorkspaceRunOutput:
    """A background run's state and a view of its output (``Workspaces.run_output``)."""

    run: WorkspaceRun
    running: bool
    view: Optional[OutputView] = None

    @classmethod
    def from_raw(cls, raw: Raw) -> "WorkspaceRunOutput":
        return cls(run=WorkspaceRun.from_raw(raw.get("run")), running=bool(raw.get("running")), view=OutputView.from_raw(raw.get("view")))


def exec_body(command: Sequence[str], env: Optional[Mapping[str, str]], workdir: Optional[str], timeout: Optional[int],
              stdin: Optional[str], background: bool) -> Raw:
    if isinstance(command, str) or not command:
        raise ValueError("command is an argv list of at least one word")
    body: Raw = {"command": list(command)}
    if env is not None:
        body["env"] = dict(env)
    if workdir is not None:
        body["workdir"] = workdir
    if timeout is not None:
        body["timeout_sec"] = timeout
    if stdin is not None:
        body["stdin"] = stdin
    if background:
        body["wait"] = False
    return body


def view_query(view: Optional[str], options: Mapping[str, Any], wait: Optional[int]) -> Raw:
    names = {"from_line": "from", "to_line": "to"}
    q: Raw = {}
    if view is not None:
        q["view"] = view
        q.update({names.get(k, k): v for k, v in options.items() if v is not None})
    elif any(v is not None for v in options.values()):
        raise ValueError("view options need view (tail, head, range, search or errors)")
    if wait is not None:
        q["wait"] = wait
    return q
