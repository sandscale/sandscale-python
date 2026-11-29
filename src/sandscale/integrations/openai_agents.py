# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A Sandscale sandbox client for the OpenAI Agents SDK (``pip install "sandscale[openai-agents]"``).

A ``SandboxAgent`` runs its shell and file tools in a Sandscale sandbox (a Firecracker microVM)::

    from agents import Runner
    from agents.run import RunConfig
    from agents.sandbox import Manifest, SandboxAgent, SandboxRunConfig
    from sandscale.integrations.openai_agents import SandscaleSandboxClient, SandscaleSandboxClientOptions

    agent = SandboxAgent(name="builder", instructions="...", default_manifest=Manifest())
    result = await Runner.run(agent, "Build it", run_config=RunConfig(sandbox=SandboxRunConfig(
        client=SandscaleSandboxClient(),
        options=SandscaleSandboxClientOptions(template="builtin:python", timeout_seconds=1800),
    )))

The workspace root is ``/workspace``. Saved workspaces are tar archives of it (``persist_workspace``);
an exposed port is published as a public preview link (Sandscale Pro and up, on a cell with a preview
domain). Sandbox-local users are not supported: commands run as the sandbox's user.
"""

from __future__ import annotations

import asyncio
import io
import math
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Literal, Optional, TypeVar
from urllib.parse import urlsplit

from .. import Sandscale
from ..errors import RateLimitError, SandscaleError

try:
    from agents.sandbox.errors import (
        ConfigurationError,
        ErrorCode,
        ExecTimeoutError,
        ExecTransportError,
        ExposedPortUnavailableError,
        WorkspaceArchiveReadError,
        WorkspaceArchiveWriteError,
        WorkspaceReadNotFoundError,
    )
    from agents.sandbox.manifest import Manifest
    from agents.sandbox.session import SandboxSession, SandboxSessionState
    from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
    from agents.sandbox.session.manager import Instrumentation
    from agents.sandbox.session.runtime_helpers import RESOLVE_WORKSPACE_PATH_HELPER, RuntimeHelperScript
    from agents.sandbox.session.sandbox_client import BaseSandboxClient, BaseSandboxClientOptions
    from agents.sandbox.snapshot import SnapshotBase, SnapshotSpec, resolve_snapshot
    from agents.sandbox.types import ExecResult, ExposedPortEndpoint, User
    from agents.sandbox.workspace_paths import sandbox_path_str
except ImportError as e:  # pragma: no cover - exercised only without the extra
    raise ImportError(
        'sandscale.integrations.openai_agents needs the OpenAI Agents SDK: pip install "sandscale[openai-agents]"'
    ) from e

#: The sandbox's workspace, the manifest root of every Sandscale session.
WORKSPACE_ROOT = "/workspace"
_DEFAULT_MANIFEST_ROOT = str(Manifest.model_fields["root"].default)
#: The default timeout of one command when the SDK gives none, in seconds.
DEFAULT_EXEC_TIMEOUT = 300

T = TypeVar("T")


def _rate_limited_retry(call: Callable[[], T]) -> T:
    """Runs ``call``, waiting out up to 5 rate limit refusals (429): a refused request never ran, so
    sending it again cannot run it twice."""
    for attempt in range(6):
        try:
            return call()
        except RateLimitError as e:
            if attempt == 5:
                raise
            time.sleep(min(e.retry_after, 30.0) if e.retry_after > 0 else 0.5 * 2**attempt)
    raise AssertionError("unreachable")


def _manifest(manifest: Optional[Manifest]) -> Manifest:
    if manifest is None:
        return Manifest(root=WORKSPACE_ROOT)
    if manifest.root == _DEFAULT_MANIFEST_ROOT:
        return manifest.model_copy(update={"root": WORKSPACE_ROOT})
    return manifest


def _retryable(e: BaseException) -> Optional[bool]:
    if isinstance(e, SandscaleError):
        return e.status in (0, 408, 425, 429, 500, 502, 503, 504)
    return None


class SandscaleSandboxClientOptions(BaseSandboxClientOptions):
    """How a session's sandbox is started: the fields of ``Sandscale().sandboxes.create``."""

    type: Literal["sandscale"] = "sandscale"
    template: Optional[str] = None
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    disk_mb: Optional[int] = None
    timeout_seconds: Optional[int] = None
    network: Optional[str] = None
    env: Optional[dict[str, str]] = None
    region: Optional[str] = None
    exposed_ports: tuple[int, ...] = ()


class SandscaleSandboxSessionState(SandboxSessionState):
    """Serializable state of a Sandscale session: the sandbox it runs in and how to start another."""

    type: Literal["sandscale"] = "sandscale"
    sandbox_id: str = ""
    region: Optional[str] = None
    template: Optional[str] = None
    cpu_count: Optional[int] = None
    memory_mb: Optional[int] = None
    disk_mb: Optional[int] = None
    timeout_seconds: Optional[int] = None
    network: Optional[str] = None
    env: Optional[dict[str, str]] = None


class SandscaleSandboxSession(BaseSandboxSession):
    """A sandbox session backed by one Sandscale sandbox."""

    state: SandscaleSandboxSessionState

    def __init__(self, *, state: SandscaleSandboxSessionState, client: Sandscale) -> None:
        self.state = state
        self._client = client

    # --- backend lifecycle -----------------------------------------------------------------

    async def _ensure_sandbox(self) -> str:
        if not self.state.sandbox_id:
            fields = {
                "template": self.state.template,
                "cpu_count": self.state.cpu_count,
                "memory_mb": self.state.memory_mb,
                "disk_mb": self.state.disk_mb,
                "timeout_seconds": self.state.timeout_seconds,
                "network": self.state.network,
                "env": self.state.env,
                "region": self.state.region,
                "labels": {"openai-agents-session": self.state.session_id.hex},
            }
            # One key per start, so a retried request starts one sandbox and a resume after the
            # sandbox ended starts a new one.
            key = f"openai-agents-{uuid.uuid4().hex}"
            given: dict[str, Any] = {k: v for k, v in fields.items() if v is not None}
            box = await asyncio.to_thread(
                _rate_limited_retry, lambda: self._client.sandboxes.create(idempotency_key=key, **given)
            )
            self.state.sandbox_id, self.state.region = box.id, box.region
            self.state.workspace_root_ready = False
        return self.state.sandbox_id

    async def running(self) -> bool:
        if not self.state.sandbox_id:
            return False
        try:
            box = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.get(self.state.sandbox_id, region=self.state.region))
        except SandscaleError:
            return False
        return box.status == "running"

    async def shutdown(self) -> None:
        """Stops the sandbox (best effort: a sandbox already gone is not an error)."""
        if not self.state.sandbox_id:
            return
        try:
            await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.stop(self.state.sandbox_id, region=self.state.region))
        except SandscaleError as e:
            if e.status not in (404, 409, 410):
                raise

    # --- commands ----------------------------------------------------------------------------

    def supports_pty(self) -> bool:
        return False

    def _reject_user(self, op: Literal["exec", "read", "write"], user: str | User) -> None:
        name = user.name if isinstance(user, User) else user
        raise ConfigurationError(
            message=f"SandscaleSandboxSession does not support sandbox-local users; `{op}` must be called without `user`",
            error_code=ErrorCode.SANDBOX_CONFIG_INVALID,
            op=op,
            context={"backend": "sandscale", "user": name},
        )

    def _prepare_exec_command(self, *command: str | Path, shell: bool | list[str], user: str | User | None) -> list[str]:
        if user is not None:
            self._reject_user("exec", user)
        return super()._prepare_exec_command(*command, shell=shell, user=user)

    async def _exec_internal(self, *command: str | Path, timeout: float | None = None) -> ExecResult:
        argv = [str(part) for part in command]
        if not argv:
            return ExecResult(stdout=b"", stderr=b"", exit_code=0)
        sandbox_id = await self._ensure_sandbox()
        seconds = max(1, math.ceil(timeout)) if timeout else DEFAULT_EXEC_TIMEOUT
        try:
            run = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.run(sandbox_id,
                argv,
                workdir=self.state.manifest.root,
                timeout=seconds,
                region=self.state.region,))
        except SandscaleError as e:
            raise ExecTransportError(
                command=argv, context={"backend": "sandscale", "sandbox_id": sandbox_id}, cause=e, retryable=_retryable(e)
            ) from e
        if run.timed_out:
            raise ExecTimeoutError(command=argv, timeout_s=timeout, context={"backend": "sandscale", "sandbox_id": sandbox_id})
        stderr = run.stderr if not run.error else f"{run.stderr}\n{run.error}" if run.stderr else run.error
        return ExecResult(stdout=run.stdout.encode("utf-8"), stderr=stderr.encode("utf-8"), exit_code=run.exit_code)

    # --- files -------------------------------------------------------------------------------

    async def _validate_path_access(self, path: Path | str, *, for_write: bool = False) -> Path:
        return await self._validate_remote_path_access(path, for_write=for_write)

    def _runtime_helpers(self) -> tuple[RuntimeHelperScript, ...]:
        return (RESOLVE_WORKSPACE_PATH_HELPER,)

    async def read(self, path: Path, *, user: str | User | None = None) -> io.IOBase:
        if user is not None:
            self._reject_user("read", user)
        normalized = await self._validate_path_access(path)
        sandbox_id = await self._ensure_sandbox()
        try:
            data = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.download(sandbox_id, sandbox_path_str(normalized), region=self.state.region))
        except SandscaleError as e:
            if e.status == 404 or e.code in ("not_found", "file_not_found"):
                raise WorkspaceReadNotFoundError(path=normalized) from None
            raise WorkspaceArchiveReadError(path=normalized, cause=e, retryable=_retryable(e)) from e
        return io.BytesIO(data)

    async def write(self, path: Path, data: io.IOBase, *, user: str | User | None = None) -> None:
        if user is not None:
            self._reject_user("write", user)
        normalized = await self._validate_path_access(path, for_write=True)
        payload = data.read()
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        sandbox_id = await self._ensure_sandbox()
        try:
            await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.upload(sandbox_id, sandbox_path_str(normalized), bytes(payload), region=self.state.region))
        except SandscaleError as e:
            raise WorkspaceArchiveWriteError(path=normalized, cause=e, retryable=_retryable(e)) from e

    # --- saved workspaces ----------------------------------------------------------------------

    def _archive_path(self) -> str:
        return f"/tmp/openai-agents-{self.state.session_id.hex}.tar"

    async def persist_workspace(self) -> io.IOBase:
        root = self._workspace_root_path()
        sandbox_id = await self._ensure_sandbox()
        archive = self._archive_path()
        excludes = [f"--exclude=./{p.as_posix()}" for p in sorted(self._persist_workspace_skip_relpaths(), key=lambda p: p.as_posix())]
        result = await self.exec("tar", "cf", archive, "--no-wildcards", *excludes, "-C", root.as_posix(), ".", shell=False)
        if not result.ok():
            raise WorkspaceArchiveReadError(path=root, context={"backend": "sandscale", "stderr": result.stderr[-500:].decode("utf-8", "replace")})
        try:
            data = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.download(sandbox_id, archive, region=self.state.region))
        except SandscaleError as e:
            raise WorkspaceArchiveReadError(path=root, cause=e, retryable=_retryable(e)) from e
        finally:
            await self.exec("rm", "-f", archive, shell=False)
        return io.BytesIO(data)

    async def hydrate_workspace(self, data: io.IOBase) -> None:
        root = self._workspace_root_path()
        raw = data.read()
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        sandbox_id = await self._ensure_sandbox()
        archive = self._archive_path()
        try:
            await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.upload(sandbox_id, archive, bytes(raw), region=self.state.region))
        except SandscaleError as e:
            raise WorkspaceArchiveWriteError(path=root, cause=e, retryable=_retryable(e)) from e
        try:
            await self.mkdir(root, parents=True)
            result = await self.exec("tar", "xf", archive, "-C", root.as_posix(), "--no-same-owner", shell=False)
            if not result.ok():
                raise WorkspaceArchiveWriteError(path=root, context={"backend": "sandscale", "stderr": result.stderr[-500:].decode("utf-8", "replace")})
        finally:
            await self.exec("rm", "-f", archive, shell=False)

    # --- ports ---------------------------------------------------------------------------------

    async def _resolve_exposed_port(self, port: int) -> ExposedPortEndpoint:
        sandbox_id = await self._ensure_sandbox()
        try:
            exposure = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.expose_port(sandbox_id, port, region=self.state.region))
            link = await asyncio.to_thread(_rate_limited_retry, lambda: self._client.sandboxes.create_preview_link(sandbox_id, exposure.id, visibility="public", region=self.state.region))
        except SandscaleError as e:
            raise ExposedPortUnavailableError(
                port=port,
                exposed_ports=self.state.exposed_ports,
                reason="backend_unavailable",
                context={"backend": "sandscale", "sandbox_id": sandbox_id, "code": e.code},
                cause=e,
                retryable=_retryable(e),
            ) from e
        parsed = urlsplit(link.url)
        if not parsed.hostname:
            raise ExposedPortUnavailableError(
                port=port, exposed_ports=self.state.exposed_ports, reason="backend_unavailable", context={"backend": "sandscale"}
            )
        tls = parsed.scheme == "https"
        return ExposedPortEndpoint(host=parsed.hostname, port=parsed.port or (443 if tls else 80), tls=tls)


class SandscaleSandboxClient(BaseSandboxClient[SandscaleSandboxClientOptions]):
    """Starts, resumes and stops Sandscale sandboxes for the OpenAI Agents SDK.

    ``client`` is a ``Sandscale`` client (default: one from ``$SANDSCALE_API_KEY``)."""

    backend_id = "sandscale"

    def __init__(self, client: Optional[Sandscale] = None, *, instrumentation: Optional[Instrumentation] = None) -> None:
        super().__init__()
        self._client = client or Sandscale()
        self._instrumentation = instrumentation if instrumentation is not None else Instrumentation()

    async def create(
        self,
        *,
        snapshot: SnapshotSpec | SnapshotBase | None = None,
        manifest: Manifest | None = None,
        options: SandscaleSandboxClientOptions,
    ) -> SandboxSession:
        resolved = self._validate_manifest_for_create(_manifest(manifest))
        session_id = uuid.uuid4()
        state = SandscaleSandboxSessionState(
            session_id=session_id,
            manifest=resolved,
            snapshot=resolve_snapshot(snapshot, str(session_id)),
            exposed_ports=options.exposed_ports,
            region=options.region,
            template=options.template,
            cpu_count=options.cpu_count,
            memory_mb=options.memory_mb,
            disk_mb=options.disk_mb,
            timeout_seconds=options.timeout_seconds,
            network=options.network,
            env=dict(options.env) if options.env else None,
        )
        inner = SandscaleSandboxSession(state=state, client=self._client)
        await inner._ensure_sandbox()
        return self._wrap_session(inner, instrumentation=self._instrumentation)

    async def delete(self, session: SandboxSession) -> SandboxSession:
        inner = session._inner
        if not isinstance(inner, SandscaleSandboxSession):
            raise TypeError("SandscaleSandboxClient.delete expects a SandscaleSandboxSession")
        await inner.shutdown()
        return session

    async def resume(self, state: SandboxSessionState) -> SandboxSession:
        if not isinstance(state, SandscaleSandboxSessionState):
            raise TypeError("SandscaleSandboxClient.resume expects a SandscaleSandboxSessionState")
        inner = SandscaleSandboxSession(state=state, client=self._client)
        reconnected = await inner.running()
        if not reconnected:
            # The sandbox ended (its time to live, a stop): start a new one; the snapshot restores it.
            state.sandbox_id = ""
            state.workspace_root_ready = False
            await inner._ensure_sandbox()
        inner._set_start_state_preserved(reconnected)
        return self._wrap_session(inner, instrumentation=self._instrumentation)

    def deserialize_session_state(self, payload: dict[str, object]) -> SandboxSessionState:
        return self._deserialize_session_state_payload(payload, SandscaleSandboxSessionState)
