# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""LangChain adapters for Sandscale (``pip install "sandscale[langchain]"``).

``SandscaleSandbox`` is a Deep Agents sandbox backend: Deep Agents' file tools (ls, read, write,
edit, glob, grep) and ``execute`` run in a Sandscale sandbox::

    from deepagents import create_deep_agent
    from sandscale.integrations.langchain import SandscaleSandbox

    with SandscaleSandbox.create(template="builtin:python") as backend:
        agent = create_deep_agent(model="...", backend=backend)

``SandscaleToolkit`` gives any LangChain agent three tools over one sandbox: run a command, write
a file and read a file::

    from sandscale.integrations.langchain import SandscaleToolkit

    with SandscaleToolkit.create(template="builtin:node") as toolkit:
        tools = toolkit.get_tools()
"""

from __future__ import annotations

import posixpath
import time
from typing import Any, Callable, Optional, TypeVar

from .. import Sandscale
from ..errors import RateLimitError, SandscaleError
from ..models import Sandbox

try:
    from deepagents.backends.protocol import ExecuteResponse, FileDownloadResponse, FileUploadResponse
    from deepagents.backends.sandbox import BaseSandbox
except ImportError as e:  # pragma: no cover - exercised only without the extra
    raise ImportError('sandscale.integrations.langchain needs Deep Agents: pip install "sandscale[langchain]"') from e

from langchain_core.tools import BaseTool, BaseToolkit, StructuredTool

#: Commands run below this directory unless they change it; it is the sandbox's workspace.
WORKSPACE = "/workspace"
#: The default timeout of one command, in seconds.
DEFAULT_TIMEOUT = 300
#: The toolkit's tools cut output longer than this for the model (the server bounds a command's
#: output itself; the Deep Agents backend passes it whole, because its file tools read through it).
MAX_OUTPUT = 100_000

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


def _file_error(e: SandscaleError) -> str:
    """The Deep Agents error code of a refused file operation an agent can act on."""
    if e.status == 404 or e.code in ("not_found", "file_not_found"):
        return "file_not_found"
    if e.status == 403:
        return "permission_denied"
    if e.code in ("not_a_file", "is_directory"):
        return "is_directory"
    return "invalid_path"


def _absolute(path: str) -> str:
    return path if path.startswith("/") else posixpath.join(WORKSPACE, path)


class _Box:
    """One sandbox and the client that reaches it; ``owned`` boxes are stopped on close."""

    def __init__(self, client: Sandscale, sandbox_id: str, region: Optional[str], owned: bool, owns_client: bool) -> None:
        self.client, self.sandbox_id, self.region, self.owned, self.owns_client = client, sandbox_id, region, owned, owns_client

    @classmethod
    def start(cls, client: Optional[Sandscale], create: dict[str, Any]) -> "_Box":
        owns_client = client is None
        c = client or Sandscale()
        box: Sandbox = _rate_limited_retry(lambda: c.sandboxes.create(**create))
        return cls(c, box.id, box.region, owned=True, owns_client=owns_client)

    def run(self, command: str, timeout: Optional[int]) -> tuple[str, int, bool]:
        run = _rate_limited_retry(
            lambda: self.client.sandboxes.run(
                self.sandbox_id, command, workdir=WORKSPACE, timeout=timeout or DEFAULT_TIMEOUT, region=self.region
            )
        )
        output = run.stdout
        if run.stderr:
            output = f"{output}\n{run.stderr}" if output else run.stderr
        if run.error:
            output = f"{output}\n{run.error}" if output else run.error
        return output, run.exit_code, False

    def close(self) -> None:
        try:
            if self.owned:
                self.client.sandboxes.stop(self.sandbox_id, region=self.region)
        finally:
            if self.owns_client:
                self.client.close()


class SandscaleSandbox(BaseSandbox):
    """A Deep Agents sandbox backend over one Sandscale sandbox.

    Pass an existing sandbox (``SandscaleSandbox(client, sandbox_id)``, left running on close) or
    start one with ``SandscaleSandbox.create(**create_kwargs)`` (stopped on close; the keyword
    arguments are ``Sandscale().sandboxes.create``'s, for example ``template``, ``network`` and
    ``timeout_seconds``). Paths are absolute, as Deep Agents gives them; a relative one is ``invalid_path``.
    """

    def __init__(self, client: Sandscale, sandbox_id: str, *, region: Optional[str] = None) -> None:
        self._box = _Box(client, sandbox_id, region, owned=False, owns_client=False)

    @classmethod
    def create(cls, *, client: Optional[Sandscale] = None, **create_kwargs: Any) -> "SandscaleSandbox":
        self = cls.__new__(cls)
        self._box = _Box.start(client, create_kwargs)
        return self

    @property
    def id(self) -> str:
        return self._box.sandbox_id

    def execute(self, command: str, *, timeout: Optional[int] = None) -> ExecuteResponse:
        output, exit_code, truncated = self._box.run(command, timeout)
        return ExecuteResponse(output=output, exit_code=exit_code, truncated=truncated)

    def upload_files(self, files: list[tuple[str, bytes]]) -> list[FileUploadResponse]:
        out: list[FileUploadResponse] = []
        for path, content in files:
            if not path.startswith("/"):
                out.append(FileUploadResponse(path=path, error="invalid_path"))
                continue
            try:
                _rate_limited_retry(
                    lambda: self._box.client.sandboxes.upload(self.id, path, content, region=self._box.region)
                )
                out.append(FileUploadResponse(path=path, error=None))
            except SandscaleError as e:
                if e.status >= 500 or e.status == 0:
                    raise
                out.append(FileUploadResponse(path=path, error=_file_error(e)))
        return out

    def download_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        out: list[FileDownloadResponse] = []
        for path in paths:
            if not path.startswith("/"):
                out.append(FileDownloadResponse(path=path, content=None, error="invalid_path"))
                continue
            try:
                data = _rate_limited_retry(
                    lambda: self._box.client.sandboxes.download(self.id, path, region=self._box.region)
                )
                out.append(FileDownloadResponse(path=path, content=data, error=None))
            except SandscaleError as e:
                if e.status >= 500 or e.status == 0:
                    raise
                out.append(FileDownloadResponse(path=path, content=None, error=_file_error(e)))
        return out

    def close(self) -> None:
        """Stops the sandbox if this backend started it."""
        self._box.close()

    def __enter__(self) -> "SandscaleSandbox":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class SandscaleToolkit(BaseToolkit):
    """LangChain tools over one Sandscale sandbox: ``sandscale_run``, ``sandscale_write_file`` and
    ``sandscale_read_file``. Build it on an existing sandbox (``SandscaleToolkit.on(client,
    sandbox_id)``) or start one (``SandscaleToolkit.create(**create_kwargs)``, stopped on close)."""

    model_config = {"arbitrary_types_allowed": True}

    box: Any = None

    @classmethod
    def on(cls, client: Sandscale, sandbox_id: str, *, region: Optional[str] = None) -> "SandscaleToolkit":
        return cls(box=_Box(client, sandbox_id, region, owned=False, owns_client=False))

    @classmethod
    def create(cls, *, client: Optional[Sandscale] = None, **create_kwargs: Any) -> "SandscaleToolkit":
        return cls(box=_Box.start(client, create_kwargs))

    @property
    def sandbox_id(self) -> str:
        return str(self.box.sandbox_id)

    def get_tools(self) -> list[BaseTool]:
        box: _Box = self.box

        def sandscale_run(command: str, timeout_seconds: int = DEFAULT_TIMEOUT) -> str:
            """Run a shell command in the sandbox (working directory /workspace) and return its exit code and output."""
            output, exit_code, _ = box.run(command, timeout_seconds)
            truncated = len(output) > MAX_OUTPUT
            if truncated:
                output = output[:MAX_OUTPUT]
            return f"exit code {exit_code}" + (" (output truncated)" if truncated else "") + (f"\n{output}" if output else "")

        def sandscale_write_file(path: str, content: str) -> str:
            """Write a UTF-8 text file in the sandbox; a relative path is under /workspace."""
            box.client.sandboxes.upload(box.sandbox_id, _absolute(path), content, region=box.region)
            return f"wrote {len(content.encode('utf-8'))} bytes to {_absolute(path)}"

        def sandscale_read_file(path: str) -> str:
            """Read a UTF-8 text file from the sandbox; a relative path is under /workspace."""
            data: bytes = box.client.sandboxes.download(box.sandbox_id, _absolute(path), region=box.region)
            text: str = data.decode("utf-8", errors="replace")
            return text if len(text) <= MAX_OUTPUT else text[:MAX_OUTPUT] + "\n[truncated]"

        return [
            StructuredTool.from_function(sandscale_run),
            StructuredTool.from_function(sandscale_write_file),
            StructuredTool.from_function(sandscale_read_file),
        ]

    def close(self) -> None:
        """Stops the sandbox if this toolkit started it."""
        self.box.close()

    def __enter__(self) -> "SandscaleToolkit":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
