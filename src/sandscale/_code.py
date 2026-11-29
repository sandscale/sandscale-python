# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Code mode: ``Sandscale.execute``, ``Sandscale.tasks``, ``Sandscale.search`` and
``Sandscale.code_policy`` (docs/architecture/sandscale-code-mode-contract.md).

A script runs on the server against the caller's typed API (``sandscale.<namespace>.<fn>(args)``)
as the caller; the SDK only sends it and reads the task back. The server decides every call the
script makes, the operations that wait for a person's approval and every limit."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence

from ._transport import Transport, seg
from .errors import SandscaleError, _when

Raw = Dict[str, Any]

#: The most a request may ask the server to hold an answer (the contract's ``wait_seconds``).
MAX_WAIT_SECONDS = 30

#: A task in one of these states will not change any more.
FINAL_STATES = ("succeeded", "failed")


@dataclass
class ConsoleLine:
    level: str
    text: str


@dataclass
class ApiErrorInfo:
    """The API refusal that ended a script (``error.api_error``): the same code, message and next
    step a direct call would have raised."""

    code: str
    message: str
    status: Optional[int] = None
    next: Any = None
    retry_after_seconds: Optional[float] = None


@dataclass
class TaskError:
    """Why a task failed: ``script_error``, ``syntax_error``, ``time_limit``, ``cpu_limit``,
    ``memory_limit``, ``journal_divergence``, ``approval_rejected``, ``approval_expired``,
    ``worker_lost`` or ``worker_failed``, with the script position when there is one."""

    code: str
    message: str
    line: Optional[int] = None
    column: Optional[int] = None
    api_error: Optional[ApiErrorInfo] = None


@dataclass
class PendingApproval:
    """The call a task waits on a person to approve."""

    request_id: str
    operation: Optional[str] = None
    seq: Optional[int] = None


@dataclass
class Task:
    """One execute run. ``state`` is ``running``, ``awaiting_approval``, ``succeeded`` or ``failed``."""

    task_id: str
    state: str
    run_id: Optional[str] = None
    segments: Optional[int] = None
    script_sha256: Optional[str] = None
    #: The script's return value (any JSON), when it succeeded.
    result: Any = None
    console: List[ConsoleLine] = field(default_factory=list)
    #: True when the server cut the console or the result to its size limit.
    truncated: bool = False
    error: Optional[TaskError] = None
    pending_approval: Optional[PendingApproval] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    #: The answer as the server sent it.
    raw: Raw = field(default_factory=dict, repr=False)

    @property
    def done(self) -> bool:
        return self.state in FINAL_STATES

    @property
    def succeeded(self) -> bool:
        return self.state == "succeeded"

    @classmethod
    def from_raw(cls, raw: Raw) -> "Task":
        err = raw.get("error") if isinstance(raw.get("error"), dict) else None
        pending = raw.get("pending_approval") if isinstance(raw.get("pending_approval"), dict) else None
        return cls(
            task_id=str(raw.get("task_id") or ""),
            state=str(raw.get("state") or ""),
            run_id=raw.get("run_id"),
            segments=_int(raw.get("segments")),
            script_sha256=raw.get("script_sha256"),
            result=raw.get("result"),
            console=_console(raw.get("console")),
            truncated=bool(raw.get("truncated")),
            error=_task_error(err) if err is not None else None,
            pending_approval=(
                PendingApproval(
                    request_id=str(pending.get("request_id") or ""),
                    operation=pending.get("operation"),
                    seq=_int(pending.get("seq")),
                )
                if pending is not None
                else None
            ),
            created_at=_when(raw.get("created_at")),
            updated_at=_when(raw.get("updated_at")),
            finished_at=_when(raw.get("finished_at")),
            raw=raw,
        )


@dataclass
class SearchResult:
    """What a search script returned, with its console."""

    result: Any = None
    console: List[ConsoleLine] = field(default_factory=list)
    truncated: bool = False


@dataclass
class CodePolicy:
    """The operations (or the classes ``destructive`` and ``writes``) a script must ask a person
    about before it calls them."""

    ask_first: List[str] = field(default_factory=list)


class TaskFailedError(SandscaleError):
    """A code mode task ended ``failed``. ``code`` is the task's error code; ``task`` is the whole
    task (console included) and ``details`` the task's ``error`` object, ``api_error`` included."""

    def __init__(self, task: Task) -> None:
        err = task.error
        super().__init__(
            0,
            err.code if err else "task_failed",
            err.message if err else f"task {task.task_id} failed",
            details=task.raw.get("error"),
        )
        self.task = task


class TaskTimeoutError(SandscaleError):
    """The task did not finish within the SDK's ``timeout``. It keeps running on the server;
    ``task`` is the last state read, and ``Sandscale.tasks.wait(task.task_id)`` picks it up."""

    def __init__(self, task: Task, timeout: float) -> None:
        super().__init__(0, "task_timeout", f"task {task.task_id} is still {task.state} after {timeout:g} s")
        self.task = task


def _int(value: Any) -> Optional[int]:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _console(value: Any) -> List[ConsoleLine]:
    if not isinstance(value, list):
        return []
    return [
        ConsoleLine(level=str(c.get("level") or "log"), text=str(c.get("text") or ""))
        for c in value
        if isinstance(c, dict)
    ]


def _task_error(err: Raw) -> TaskError:
    api = err.get("api_error") if isinstance(err.get("api_error"), dict) else None
    retry = api.get("retry_after_seconds") if api is not None else None
    return TaskError(
        code=str(err.get("code") or "task_failed"),
        message=str(err.get("message") or ""),
        line=_int(err.get("line")),
        column=_int(err.get("column")),
        api_error=(
            ApiErrorInfo(
                code=str(api.get("code") or ""),
                message=str(api.get("message") or ""),
                status=_int(api.get("status")),
                next=api.get("next"),
                retry_after_seconds=float(retry) if isinstance(retry, (int, float)) and not isinstance(retry, bool) else None,
            )
            if api is not None
            else None
        ),
    )


def _wait(value: float) -> int:
    return max(0, min(MAX_WAIT_SECONDS, int(value)))


def _request_timeout(wait_seconds: int) -> Optional[float]:
    """A held answer may take ``wait_seconds``: the request's own timeout leaves room for it."""
    return float(wait_seconds) + 30.0 if wait_seconds > 0 else None


class Tasks:
    """``Sandscale.tasks``: read and wait for code mode tasks. Only the person who started a task
    reads it; any other id is ``NotFoundError``."""

    def __init__(self, transport: Transport) -> None:
        self._t = transport

    def get(self, task_id: str, *, wait_seconds: float = 0) -> Task:
        """The task. With ``wait_seconds`` (at most 30) the server holds the answer until the task
        changes or the time passes. Reading a task whose approval a person gave resumes it."""
        wait = _wait(wait_seconds)
        raw = self._t.request(
            "GET",
            f"/api/v1/sandbox/code/tasks/{seg(task_id)}",
            query={"wait_seconds": wait} if wait else None,
            timeout=_request_timeout(wait),
        )
        return Task.from_raw(raw or {})

    def wait(
        self,
        task_id: str,
        *,
        wait_seconds: float = MAX_WAIT_SECONDS,
        poll_interval: float = 1.0,
        timeout: Optional[float] = None,
        wait_for_approval: bool = False,
        raise_on_failure: bool = True,
    ) -> Task:
        """Reads the task until it succeeded or failed. A task awaiting a person's approval is
        returned as it is unless ``wait_for_approval``. Raises :class:`TaskFailedError` for a
        failed task (unless ``raise_on_failure`` is False) and :class:`TaskTimeoutError` when
        ``timeout`` seconds pass first."""
        return self._follow(
            self.get(task_id),
            wait_seconds=wait_seconds,
            poll_interval=poll_interval,
            timeout=timeout,
            wait_for_approval=wait_for_approval,
            raise_on_failure=raise_on_failure,
        )

    def _follow(
        self,
        task: Task,
        *,
        wait_seconds: float,
        poll_interval: float,
        timeout: Optional[float],
        wait_for_approval: bool,
        raise_on_failure: bool,
    ) -> Task:
        deadline = None if timeout is None else time.monotonic() + timeout
        while not task.done:
            if task.state == "awaiting_approval" and not wait_for_approval:
                return task
            wait = _wait(wait_seconds)
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TaskTimeoutError(task, float(timeout or 0))
                wait = min(wait, _wait(left))
            if poll_interval > 0:
                self._t.sleep(poll_interval)
            task = self.get(task.task_id, wait_seconds=wait)
        if task.state == "failed" and raise_on_failure:
            raise TaskFailedError(task)
        return task


class CodePolicyService:
    """``Sandscale.code_policy``: what a script must ask a person about first."""

    def __init__(self, transport: Transport) -> None:
        self._t = transport

    def get(self) -> CodePolicy:
        raw = self._t.request("GET", "/api/v1/sandbox/code/policy") or {}
        return CodePolicy(ask_first=[str(x) for x in raw.get("ask_first") or []])

    def set(self, ask_first: Sequence[str]) -> CodePolicy:
        """Replaces the list: operation names (``sandbox_terminate``) or the classes ``destructive``
        and ``writes``. Needs ``sandboxes:write``."""
        if isinstance(ask_first, str):
            raise TypeError("ask_first is a list of operation names or classes, not one string")
        raw = self._t.request("PUT", "/api/v1/sandbox/code/policy", json_body={"ask_first": list(ask_first)}) or {}
        return CodePolicy(ask_first=[str(x) for x in raw.get("ask_first") or []])


def execute(
    transport: Transport,
    tasks: Tasks,
    code: str,
    *,
    wait_seconds: float = MAX_WAIT_SECONDS,
    poll_interval: float = 1.0,
    timeout: Optional[float] = None,
    wait_for_approval: bool = False,
    raise_on_failure: bool = True,
    idempotency_key: Optional[str] = None,
) -> Task:
    if not isinstance(code, str) or not code.strip():
        raise TypeError("code is the script's text")
    wait = _wait(wait_seconds)
    raw = transport.request(
        "POST",
        "/api/v1/sandbox/code/tasks",
        json_body={"code": code, "wait_seconds": wait},
        timeout=_request_timeout(wait),
        idempotency_key=idempotency_key,
    )
    return tasks._follow(
        Task.from_raw(raw or {}),
        wait_seconds=wait_seconds,
        poll_interval=poll_interval,
        timeout=timeout,
        wait_for_approval=wait_for_approval,
        raise_on_failure=raise_on_failure,
    )


def search(transport: Transport, code: str) -> SearchResult:
    if not isinstance(code, str) or not code.strip():
        raise TypeError("code is the script's text")
    raw = transport.request("POST", "/api/v1/sandbox/code/search", json_body={"code": code}) or {}
    return SearchResult(result=raw.get("result"), console=_console(raw.get("console")), truncated=bool(raw.get("truncated")))
