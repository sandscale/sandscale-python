# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Models of a command run on a build host lease (``BuildHosts.exec``, ``exec_background`` and
``run_output``). The server decides everything: only the lease's holder reaches it."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .admin_models import LeaseRun
from .models import OutputView

Raw = dict[str, Any]


@dataclass
class LeaseExecResult:
    """A command's result on a lease's host, with the run of the lease that records it."""

    run_id: str
    lease_id: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_ms: int = 0
    error: Optional[str] = None
    run: Optional[LeaseRun] = None
    #: False: the command ran but the server could not store its output (output not stored).
    log_stored: Optional[bool] = None
    region: Optional[str] = None
    raw: Raw = field(default_factory=dict)

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "LeaseExecResult":
        code = raw.get("exit_code")
        run = raw.get("run")
        return cls(
            run_id=str(raw.get("run_id") or ""),
            lease_id=str(raw.get("lease_id") or ""),
            exit_code=code if isinstance(code, int) else -1,
            stdout=str(raw.get("stdout") or ""),
            stderr=str(raw.get("stderr") or ""),
            timed_out=raw.get("timed_out") is True,
            duration_ms=int(raw.get("duration_ms") or 0),
            error=raw.get("error") or None,
            run=LeaseRun.from_raw(run, region) if isinstance(run, dict) else None,
            log_stored=False if raw.get("log_stored") is False else None,
            region=region,
            raw=raw,
        )


@dataclass
class LeaseRunOutput:
    """Part of a lease run's log (stdout then stderr, as the server stored it)."""

    run: LeaseRun
    #: The run is still running on the host: its log is stored when it ends.
    running: bool = False
    view: Optional[OutputView] = None
    #: False: the command ran but the server could not store its output; ``note`` says "output not stored".
    log_stored: Optional[bool] = None
    note: Optional[str] = None
    region: Optional[str] = None

    @classmethod
    def from_raw(cls, raw: Raw, region: Optional[str]) -> "LeaseRunOutput":
        run = raw.get("run")
        return cls(
            run=LeaseRun.from_raw(run if isinstance(run, dict) else {}, region),
            running=raw.get("running") is True,
            view=OutputView.from_raw(raw.get("view")),
            log_stored=False if raw.get("log_stored") is False else None,
            note=raw.get("note") or None,
            region=region,
        )
