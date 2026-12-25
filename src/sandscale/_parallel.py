# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Parallel work: many boxes in one call, one command on many boxes, one
wait for many runs and tests split across forked boxes.

Every method composes the per-box routes, called as you: the server decides each box and each run
on its own (a box or a run you may not use is that row's refusal, never the whole call's) and every
limit is the server's. Nothing here decides a permission."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, List, Mapping, Optional, Sequence

from ._transport import Transport, seg
from .errors import SandscaleError

Raw = dict[str, Any]

_ENDED_STATES = {"started", "failed", "cancelled", "expired"}
# How often shard tests' fallback reads its snapshot and batch, and how long it may take in all (s).
_SHARD_PREP_POLL = 2.0
_SHARD_PREP_LIMIT = 900.0
_SHELL = 'command -v bash >/dev/null 2>&1 && exec bash -lc "$1"; exec sh -c "$1"'


@dataclass
class QueuedStart:
    """One start in the start queue."""

    id: str
    state: str
    priority: int = 0
    batch_id: Optional[str] = None
    #: plan_limit, cell_capacity or fair_share while it waits.
    wait_reason: Optional[str] = None
    wait_detail: Optional[str] = None
    #: How many of the organization's waiting starts go first (0: next).
    position: Optional[int] = None
    waited_seconds: int = 0
    sandbox_id: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None

    @property
    def ended(self) -> bool:
        return self.state in _ENDED_STATES

    @classmethod
    def from_raw(cls, raw: Raw) -> "QueuedStart":
        return cls(
            id=str(raw.get("id") or ""),
            state=str(raw.get("state") or ""),
            priority=int(raw.get("priority") or 0),
            batch_id=raw.get("batch_id") or None,
            wait_reason=raw.get("wait_reason") or None,
            wait_detail=raw.get("wait_detail") or None,
            position=raw.get("position") if isinstance(raw.get("position"), int) else None,
            waited_seconds=int(raw.get("waited_seconds") or 0),
            sandbox_id=raw.get("instance_id") or None,
            error_code=raw.get("error_code") or None,
            error_message=raw.get("error_message") or None,
        )


@dataclass
class CreateManyResult:
    batch_id: str
    starts: List[QueuedStart]
    #: Starts per state.
    states: dict[str, int]
    #: The sandboxes started so far.
    sandbox_ids: List[str]

    @property
    def waiting(self) -> bool:
        """Whether a start still waits (call ``batch`` again to follow it)."""
        return any(not s.ended for s in self.starts)


@dataclass
class BoxRun:
    """One command of a fan out or a wait.

    ``status`` is completed, failed or killed once it ended; running while it runs; refused when it
    never started (``error`` is the server's refusal: not found for a box you may not use); and
    unreadable for a run id you may not read."""

    status: str
    finished: bool
    sandbox_id: Optional[str] = None
    run_id: Optional[str] = None
    command: Optional[str] = None
    exit_code: Optional[int] = None
    timed_out: bool = False
    stdout: Optional[str] = None
    stderr: Optional[str] = None
    error: Optional[SandscaleError] = None

    @property
    def passed(self) -> bool:
        return self.finished and self.exit_code == 0 and self.status not in ("refused", "unreadable")


@dataclass
class RunsResult:
    runs: List[BoxRun]
    passed: int = 0
    failed: int = 0
    refused: int = 0
    #: The run ids still running: ``wait_runs`` them.
    running: List[str] = field(default_factory=list)


@dataclass
class Shard:
    index: int
    sandbox_id: str
    tests: List[str]
    run: BoxRun
    #: The run's output read as a test report, when the server could read one.
    results: Optional[Raw] = None


@dataclass
class ShardResult:
    fork_id: str
    shards: List[Shard]

    @property
    def passed(self) -> bool:
        return all(s.run.passed for s in self.shards)


def _summarize(runs: List[BoxRun]) -> RunsResult:
    out = RunsResult(runs=runs)
    for r in runs:
        if not r.finished:
            if r.run_id:
                out.running.append(r.run_id)
        elif r.status in ("refused", "unreadable"):
            out.refused += 1
        elif r.passed:
            out.passed += 1
        else:
            out.failed += 1
    return out


def _invalid(message: str) -> SandscaleError:
    return SandscaleError(400, "invalid_arguments", message)


def _shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def _batch(batch_id: str, raw: Raw) -> CreateManyResult:
    starts = [QueuedStart.from_raw(s) for s in raw.get("starts") or [] if isinstance(s, dict)]
    states: dict[str, int] = {}
    for s in starts:
        states[s.state] = states.get(s.state, 0) + 1
    return CreateManyResult(batch_id=batch_id, starts=starts, states=states, sandbox_ids=[s.sandbox_id for s in starts if s.sandbox_id])


class Parallel:
    """Parallel work over many sandboxes (``client.parallel``)."""

    def __init__(self, t: Transport, sandboxes: Any) -> None:
        self._t = t
        self._sandboxes = sandboxes

    def queued_start(self, entry_id: str, *, region: Optional[str] = None) -> QueuedStart:
        """Reads one queued start (to follow ``sandboxes.create(queue=True)``)."""
        return QueuedStart.from_raw(self._t.request("GET", f"/api/v1/sandbox/queue/{seg(entry_id)}", region=region))

    def create_many(
        self,
        count: int,
        *,
        wait_seconds: float = 0,
        region: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        **create: Any,
    ) -> CreateManyResult:
        """Starts ``count`` sandboxes of one request through the start queue (a batch: what fits
        starts at once, the rest waits for a box to end; decided like one start) and waits up to
        ``wait_seconds``. ``create`` takes the start request's own fields as the server names
        them (``template_id``, ``cpu_count``, ``mem_mb``, ``ttl_seconds``, ``labels``, ...)."""
        if count < 1:
            raise _invalid("count must be at least 1")
        create.pop("queue", None)
        body = {k: v for k, v in create.items() if v is not None}
        body["count"] = count
        raw = self._t.request("POST", "/api/v1/sandbox/batches", region=region, json_body=body, idempotency_key=idempotency_key)
        batch_id = str(raw.get("batch_id") or "")
        res = _batch(batch_id, raw)
        budget, pause = float(wait_seconds), 0.5
        while res.waiting and budget >= pause:
            self._t.sleep(pause)
            budget -= pause
            pause = min(pause * 2, 3.0)
            res = self.batch(batch_id, region=region)
        return res

    def batch(self, batch_id: str, *, region: Optional[str] = None) -> CreateManyResult:
        """Reads a batch's starts (to follow ``create_many``)."""
        return _batch(batch_id, self._t.request("GET", f"/api/v1/sandbox/batches/{seg(batch_id)}", region=region))

    def fan_out(
        self,
        targets: Sequence[tuple[str, str]],
        *,
        workdir: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_seconds: int = 60,
        wait_seconds: float = 0,
        tail_bytes: int = 4096,
        region: Optional[str] = None,
        notify_after_seconds: Optional[int] = None,
    ) -> RunsResult:
        """Starts one command on each box (``(sandbox_id, command)`` pairs) without waiting, then
        waits once for all of them up to ``wait_seconds``. Each start is the box's own exec as
        you: a box you may not use, or that a limit refuses, is that row's refusal and the others
        run. ``notify_after_seconds`` is each command's inbox notice threshold (see ``run``)."""
        if not 1 <= len(targets) <= 64:
            raise _invalid("fan_out takes 1 to 64 boxes")
        runs: List[BoxRun] = []
        for sandbox_id, command in targets:
            body: Raw = {"command": ["sh", "-c", _SHELL, "sh", command], "timeout_sec": timeout_seconds, "wait": False}
            if workdir is not None:
                body["workdir"] = workdir
            if env is not None:
                body["env"] = dict(env)
            if notify_after_seconds is not None:
                body["notify_after_sec"] = notify_after_seconds
            try:
                raw = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/exec", region=region, json_body=body)
                run_id = str(raw.get("run_id") or raw.get("id") or "")
                runs.append(BoxRun(status="running", finished=False, sandbox_id=sandbox_id, run_id=run_id, command=command))
            except SandscaleError as e:
                runs.append(BoxRun(status="refused", finished=True, sandbox_id=sandbox_id, command=command, error=e))
        if wait_seconds > 0:
            self._wait_rows(runs, False, float(wait_seconds), tail_bytes, region)
        return _summarize(runs)

    def fan_out_command(self, sandbox_ids: Sequence[str], command: str, **options: Any) -> RunsResult:
        """Runs one command on every box (``fan_out`` with the same command)."""
        return self.fan_out([(i, command) for i in sandbox_ids], **options)

    def wait_runs(
        self,
        run_ids: Sequence[str],
        *,
        any: bool = False,
        wait_seconds: float = 50,
        tail_bytes: int = 4096,
        region: Optional[str] = None,
    ) -> RunsResult:
        """Waits for many runs at once (all, or the first to end with ``any=True``) and reads the
        end of each one's output. A run id you may not read is its row's refusal."""
        if not 1 <= len(run_ids) <= 64:
            raise _invalid("wait_runs takes 1 to 64 run ids")
        runs = [BoxRun(status="running", finished=False, run_id=r) for r in run_ids]
        self._wait_rows(runs, any, float(wait_seconds), tail_bytes, region)
        return _summarize(runs)

    def shard_tests(
        self,
        sandbox_id: str,
        *,
        shards: int,
        tests: Sequence[str],
        command: str,
        workdir: Optional[str] = None,
        timeout_seconds: int = 600,
        wait_seconds: float = 0,
        keep_boxes: bool = False,
        region: Optional[str] = None,
        notify_after_seconds: Optional[int] = None,
    ) -> ShardResult:
        """Forks the prepared box into ``shards - 1`` copies (your own box only: the server
        refuses a fork of anyone else's), runs each shard's tests on its box and waits for all of
        them. ``command`` runs one shard: ``{tests}`` is its tests, each quoted for the shell, and
        ``{shard}`` its number. Forked boxes are stopped once every shard ended unless
        ``keep_boxes``; the box itself never is."""
        if not 2 <= shards <= 16:
            raise _invalid("shards is 2 to 16")
        if len(tests) < shards or "{tests}" not in command:
            raise _invalid("give at least one test per shard and a command with {tests}")
        boxes = [sandbox_id]
        fork_id = ""
        try:
            fork = self._sandboxes.fork(sandbox_id, shards - 1, region=region)
            fork_id = fork.id
            boxes += [c.id for c in fork.children if c.id and not c.error]
        except SandscaleError as e:
            # The box's host has no room for forks: separate boxes from a snapshot of it.
            if e.code not in ("provisioner_unavailable", "fork_host_memory_busy"):
                raise
            boxes += self._separate_boxes(sandbox_id, shards - 1, region)
        if len(boxes) < shards:
            self._stop_all(boxes[1:], region)
            raise SandscaleError(502, "fork_incomplete", f"{len(boxes) - 1} of {shards - 1} extra boxes started")
        out = [Shard(index=i, sandbox_id=b, tests=[], run=BoxRun(status="running", finished=False)) for i, b in enumerate(boxes)]
        for i, t in enumerate(sorted(tests)):
            out[i % shards].tests.append(t)
        targets = [
            (s.sandbox_id, command.replace("{tests}", " ".join(_shell_quote(t) for t in s.tests)).replace("{shard}", str(s.index)))
            for s in out
        ]
        runs = self.fan_out(targets, workdir=workdir, timeout_seconds=timeout_seconds, wait_seconds=max(wait_seconds, 1), region=region,
                            notify_after_seconds=notify_after_seconds)
        for s in out:
            s.run = runs.runs[s.index]
            if s.run.finished and s.run.run_id:
                try:
                    s.results = self._sandboxes.run_test_results(s.run.run_id, region=region)
                except SandscaleError:
                    s.results = None
        if not keep_boxes and not runs.running:
            self._stop_all(boxes[1:], region)
        return ShardResult(fork_id=fork_id, shards=out)

    def _separate_boxes(self, sandbox_id: str, count: int, region: Optional[str]) -> List[str]:
        """Starts ``count`` boxes from a snapshot of ``sandbox_id``, with its size and network, for
        shards its host has no room to fork (sandscale/technical-issue #26). The snapshot is
        deleted once the boxes started."""
        snap = self._t.request("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/snapshot", region=region,
                               json_body={"label": "shard tests"}, timeout=_SHARD_PREP_LIMIT)
        snap_id = str(snap.get("id") or "")
        if not snap_id:
            raise SandscaleError(502, "snapshot_unreadable", "the snapshot of the prepared box answered no id")
        waited = 0.0
        try:
            while snap.get("status") != "ready":
                status = snap.get("status")
                if status and status != "creating":
                    raise SandscaleError(409, "snapshot_failed", f"the snapshot of the prepared box {status}, so no separate boxes were started")
                if waited > _SHARD_PREP_LIMIT:
                    raise SandscaleError(504, "snapshot_timeout", "the snapshot of the prepared box did not finish in time")
                self._t.sleep(_SHARD_PREP_POLL)
                waited += _SHARD_PREP_POLL
                snap = self._t.request("GET", f"/api/v1/sandbox/snapshots/{seg(snap_id)}", region=region)
            box = self._t.request("GET", f"/api/v1/sandbox/instances/{seg(sandbox_id)}", region=region)
            body: Raw = {"snapshot_id": snap_id, "count": count}
            for k in ("cpu_count", "mem_mb"):
                if isinstance(box.get(k), int) and box[k] > 0:
                    body[k] = box[k]
            if box.get("network") not in (None, "", "none"):
                body["network"] = box["network"]
            batch = self._t.request("POST", "/api/v1/sandbox/batches", region=region, json_body=body, timeout=_SHARD_PREP_LIMIT)
            batch_id = str(batch.get("batch_id") or "")
            while True:
                starts = batch.get("starts") or []
                if not batch_id or not any(e.get("state") in ("queued", "dispatching") for e in starts):
                    return [str(e.get("instance_id") or e.get("sandbox_id")) for e in starts
                            if e.get("state") == "started" and (e.get("instance_id") or e.get("sandbox_id"))]
                if waited > _SHARD_PREP_LIMIT:
                    raise SandscaleError(504, "batch_timeout", "the separate boxes did not start in time")
                self._t.sleep(_SHARD_PREP_POLL)
                waited += _SHARD_PREP_POLL
                batch = self._t.request("GET", f"/api/v1/sandbox/batches/{seg(batch_id)}", region=region)
        finally:
            try:
                self._t.request("DELETE", f"/api/v1/sandbox/snapshots/{seg(snap_id)}", region=region)
            except SandscaleError:
                pass

    def _stop_all(self, ids: Sequence[str], region: Optional[str]) -> None:
        for i in ids:
            try:
                self._sandboxes.stop(i, region=region)
            except SandscaleError:
                pass

    def _wait_rows(self, rows: List[BoxRun], any_end: bool, budget: float, tail: int, region: Optional[str]) -> None:
        pause = 0.5
        while True:
            ended = pending = 0
            for r in rows:
                if r.finished or not r.run_id:
                    continue
                try:
                    st = self._t.request("GET", f"/api/v1/sandbox/runs/{seg(r.run_id)}", region=region)
                except SandscaleError as e:
                    r.status, r.finished, r.error = "unreadable", True, e
                    ended += 1
                    continue
                if not r.sandbox_id:
                    r.sandbox_id = st.get("instance_id") or None
                if not st.get("finished_at") and not st.get("ended_at"):
                    pending += 1
                    continue
                self._read_ended(r, tail, region)
                ended += 1
            if pending == 0 or (any_end and ended > 0) or budget < pause:
                return
            self._t.sleep(pause)
            budget -= pause
            pause = min(pause * 2, 3.0)

    def _read_ended(self, r: BoxRun, tail: int, region: Optional[str]) -> None:
        r.finished = True
        try:
            o = self._t.request("GET", f"/api/v1/sandbox/runs/{seg(r.run_id or '')}/output", region=region, query={"tail_bytes": tail})
        except SandscaleError as e:
            r.status, r.error = "ended", e
            return
        r.status = str(o.get("status") or "completed")
        r.exit_code = o.get("exit_code") if isinstance(o.get("exit_code"), int) else None
        r.timed_out = o.get("timed_out") is True
        r.stdout = o.get("stdout") or ""
        r.stderr = o.get("stderr") or ""
