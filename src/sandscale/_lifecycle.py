# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Waiting on long creates (sandscale/technical-issue #27 and #28), shared by the sync and async SDK.

A start from a snapshot answers ``restoring`` while its /workspace is restored, a snapshot answers
``creating`` while it is taken and a batch from a snapshot answers ``complete`` false while it is
still starting boxes: each with its id, within about 20 seconds. The SDK waits on the id (``wait``
true, the default) and sends an ``Idempotency-Key`` of the call's own, the same on every retry of
it, so a retry never takes a second snapshot or starts more boxes. A command sent to a box still
restoring (409 ``sandbox_restoring``: nothing ran) is asked again after ``retry_after``.
"""

from __future__ import annotations

import secrets
from typing import Any, Optional

from .errors import SandscaleError
from .models import Sandbox, Snapshot, SnapshotBatch

#: The error code of a command sent to a box still restoring its /workspace from a snapshot.
SANDBOX_RESTORING = "sandbox_restoring"
#: The end reason of a box whose /workspace could not be restored from its snapshot.
END_RESTORE_FAILED = "restore_failed"
#: How long a long create, snapshot or batch is waited on by default, in seconds.
LONG_WAIT_DEFAULT = 1800.0
#: How long a command keeps asking a box that is still restoring, in seconds.
RESTORING_RETRY = 600.0


def call_key(kind: str) -> str:
    """A key of one call's own: sent on that call and every retry of it, never on another call."""
    return f"{kind}-{secrets.token_hex(16)}"


def backoff(attempt: int) -> float:
    return min(2.0, 0.5 * 2 ** attempt)


def restored(box: Sandbox) -> Optional[Sandbox]:
    """The box once its restore ended: None while restoring, the box when running; raises when the
    server ended it (its restore failed)."""
    if box.status == "restoring":
        return None
    if box.status == "running":
        return box
    code = "snapshot_restore_failed" if box.end_reason == END_RESTORE_FAILED else "sandbox_ended"
    raise SandscaleError(0, code, f"sandbox {box.id} ended while its /workspace was restored from a snapshot: "
                         f"{box.end_summary or box.status_reason or box.status}")


def still_restoring(box: Sandbox) -> SandscaleError:
    snap = box.restore.snapshot_id if box.restore else ""
    return SandscaleError(0, "timeout", f"sandbox {box.id} is still restoring /workspace from snapshot {snap}; read it again later")


def taken(snap: Snapshot) -> Optional[Snapshot]:
    """The snapshot once taken: None while creating; raises when it failed."""
    if snap.status == "creating":
        return None
    if snap.status == "failed":
        raise SandscaleError(0, "snapshot_failed", f"snapshot {snap.id} failed: {snap.failure or 'no reason given'}")
    return snap


def still_taking(snap: Snapshot) -> SandscaleError:
    return SandscaleError(0, "timeout", f"snapshot {snap.id} is still being taken; read it again later")


def batch_read(read: Any, first: Any) -> Any:
    """A read of a batch (GET /api/v1/sandbox/batches/{id}) as a batch answer: it names no snapshot
    and no counts, which come from its starts."""
    out = dict(read or {})
    out["snapshot_id"] = (first or {}).get("snapshot_id")
    for k in ("complete", "started", "failed", "starting"):
        out.pop(k, None)
    return out


def still_starting(batch: SnapshotBatch) -> SandscaleError:
    return SandscaleError(0, "timeout", f"batch {batch.batch_id} is still starting {batch.starting} sandboxes; read it again later")


def restoring_wait(e: BaseException) -> Optional[float]:
    """How long to wait before asking a restoring box again; None when e is another error."""
    if not isinstance(e, SandscaleError) or e.code != SANDBOX_RESTORING:
        return None
    return min(e.retry_after, 30.0) if e.retry_after and e.retry_after > 0 else 5.0
