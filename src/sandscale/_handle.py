# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

"""The sandbox handle (``sandboxes.start``, ``sandboxes.connect``): one sandbox with its files,
commands and sessions, and the operations of the server's file, lifetime and fork routes."""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING, Any, BinaryIO, Callable, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

from . import _ops, _upload
from ._transport import seg
from ._ops import (
    CommandInfo,
    FileInfo,
    FileListing,
    ForkPage,
    ListEntry,
    SandboxLifetime,
    SandboxMetrics,
    WriteEntry,
)
from .errors import SandscaleError
from .models import BatchResult, Fork, OutputChunk, RunEnd, RunOutput, RunResult, Sandbox

if TYPE_CHECKING:
    from ._services import Sandboxes
    from ._transport import Transport

Raw = dict[str, Any]
Callback = Callable[[str], None]
_CHUNK = 1 << 20


def _b64(data: Union[bytes, str]) -> str:
    return base64.b64encode(data.encode("utf-8") if isinstance(data, str) else bytes(data)).decode()


def _iter_body(data: Union[bytes, BinaryIO, Iterable[bytes]]) -> Union[bytes, Iterator[bytes]]:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    read = getattr(data, "read", None)
    if read is not None:

        def chunks() -> Iterator[bytes]:
            while True:
                piece = read(_CHUNK)
                if not piece:
                    return
                yield piece

        return chunks()
    return iter(data)


class SandboxOps:
    """The operations of the sandbox handle, on the sandbox service (``sandscale.sandboxes``)."""

    _t: "Transport"

    def _do(self, req: _ops.Req, region: Optional[str], **kw: Any) -> Any:
        return self._t.request(req.method, req.path, region=region, query=req.query, json_body=req.body, **kw)

    def connect(self, sandbox_id: str, *, region: Optional[str] = None) -> "SandboxHandle":
        """A handle on sandbox ``sandbox_id``. A paused sandbox is resumed first; one that ended
        raises 409 ``instance_not_active``."""
        svc: Sandboxes = self  # type: ignore[assignment]
        box = svc.get(sandbox_id, region=region)
        if box.status == "paused":
            svc.resume(sandbox_id, region=region)
            box = svc.get(sandbox_id, region=region)
        if not _ops.is_active(box.status):
            raise _ops.not_active(box.status)
        return SandboxHandle(svc, box)

    def start(self, **create: Any) -> "SandboxHandle":
        """Starts a sandbox (the arguments of ``create``) and returns a handle on it."""
        svc: Sandboxes = self  # type: ignore[assignment]
        return SandboxHandle(svc, svc.create(**create))

    def handle(self, box: Sandbox) -> "SandboxHandle":
        """A handle on a sandbox record already read (``get``, ``list``, ``create``)."""
        return SandboxHandle(self, box)  # type: ignore[arg-type]

    def set_timeout(self, sandbox_id: str, seconds: int, *, region: Optional[str] = None) -> SandboxLifetime:
        """Makes the sandbox end ``seconds`` from now, longer or shorter than before, never past its
        plan's session length counted from its start (``timeout_exceeds_limit`` names the cap and
        what is left). Setting the same lifetime again is harmless, so a retry is safe."""
        raw = self._do(_ops.set_timeout(sandbox_id, seconds), region, idempotency_key=f"timeout-{sandbox_id}-{seconds}-{_rand()}")
        return _ops.parse_lifetime(raw, sandbox_id)

    def stat(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> FileInfo:
        """Describes one path; 404 ``file_not_found`` (a ``NotFoundError``) when nothing is there."""
        return FileInfo.from_raw(self._do(_ops.stat(sandbox_id, path), region))

    def exists(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bool:
        try:
            self.stat(sandbox_id, path, region=region)
            return True
        except Exception as e:
            if _ops.file_not_found(e):
                return False
            raise

    def remove(self, sandbox_id: str, path: str, *, recursive: bool = False, region: Optional[str] = None) -> bool:
        """Removes a file, link or empty directory (with ``recursive``, a directory and its
        content). False when nothing was there, so a retry is safe."""
        return bool((self._do(_ops.remove(sandbox_id, path, recursive), region) or {}).get("removed"))

    def rename(self, sandbox_id: str, src: str, dst: str, *, overwrite: bool = False, region: Optional[str] = None) -> FileInfo:
        """Moves ``src`` to ``dst``, creating the directories above ``dst``; a file at ``dst`` is
        replaced only with ``overwrite``."""
        raw = self._do(_ops.rename(sandbox_id, src, dst, overwrite), region) or {}
        return FileInfo.from_raw(raw.get("entry") or {})

    def make_dir(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> bool:
        """Makes a directory with its parents. False when it was already there."""
        return bool((self._do(_ops.make_dir(sandbox_id, path), region) or {}).get("created"))

    def list_tree(self, sandbox_id: str, path: str, *, depth: int = 1, region: Optional[str] = None) -> FileListing:
        """Lists a directory ``depth`` levels deep (1 to 10); at most 10,000 entries (``truncated``)."""
        return _ops.parse_listing(self._do(_ops.list_tree(sandbox_id, path, depth), region), path, depth)

    def read_stream(self, sandbox_id: str, path: str, *, region: Optional[str] = None) -> Iterator[bytes]:
        """The file's bytes as they arrive (the raw transfer route, up to its bound, 1 GiB by
        default), never the whole file in memory."""
        return self._t.stream_bytes(
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files", region=region, query={"path": path, "raw": 1}
        )

    def write_stream(
        self,
        sandbox_id: str,
        path: str,
        data: Union[bytes, BinaryIO, Iterable[bytes]],
        *,
        mode: Optional[str] = None,
        region: Optional[str] = None,
    ) -> None:
        """Streams a file in from bytes, an open binary file or an iterable of chunks; it appears
        at ``path`` only when every byte arrived."""
        self._t.request_raw(
            "PUT",
            f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files",
            region=region,
            query={"path": path, "mode": mode},
            body=_iter_body(data),
            timeout=1800.0,
        )

    def write_files(
        self, sandbox_id: str, files: Sequence[Any], *, dir: str = "/workspace", region: Optional[str] = None
    ) -> Raw:
        """Writes many files in one request: a gzip tar archive the server unpacks below ``dir``.
        Each file is a ``WriteEntry``, a ``(path, data)`` tuple or a mapping."""
        entries = _ops.entries_of(files)
        req = _ops.project(sandbox_id, dir)
        raw = self._t.request_raw(req.method, req.path, region=region, query=req.query, body=_ops.tar_gz(entries, dir), timeout=600.0)
        return _ops.parse_project(_json(raw), len(entries))

    def upload_link(
        self,
        sandbox_id: str,
        *,
        kind: Optional[str] = None,
        dir: Optional[str] = None,
        path: Optional[str] = None,
        mode: Optional[str] = None,
        max_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> "_upload.UploadLink":
        """A single-use upload link (5 minutes) a local tool fills with one PUT of its
        ``content_type`` and no credential: ``kind="archive"`` (a gzip tar archive unpacked into
        ``dir``, default /workspace/project) or ``kind="file"`` (raw bytes written to ``path``).
        Only a person's own sign-in or an API key gets one."""
        req = _upload.link_request(sandbox_id, kind=kind, dir=dir, path=path, mode=mode, max_bytes=max_bytes)
        return _upload.parse_link(self._do(req, region))

    def fill_upload_link(self, link: "_upload.UploadLink", data: bytes, *, region: Optional[str] = None) -> "_upload.UploadLinkResult":
        """Fills an upload link with one PUT and no credential. 404 means the link was refused:
        ask for a new one."""
        raw = self._t.put_link(_upload.check_link_path(link.path), data, content_type=link.content_type, region=region, timeout=600.0)
        return _upload.parse_result(raw, link)

    def upload_folder(
        self,
        sandbox_id: str,
        local_dir: str,
        *,
        dir: Optional[str] = None,
        max_part_bytes: Optional[int] = None,
        region: Optional[str] = None,
    ) -> "_upload.UploadFolderResult":
        """Uploads a local folder fast: gzip tar archives of at most 64 MiB, each sent to its own
        upload link with no credential, unpacked into ``dir`` (default /workspace/project). ``.git``
        is left out; the server applies the folder's .gitignore files and its secret file rules to
        every part. Files above 32 MiB are left out and listed in ``too_large``."""
        max_part = _upload.check_max_part(max_part_bytes)
        plan = _upload.plan_folder(local_dir)
        out = _upload.UploadFolderResult(too_large=plan.too_large, not_regular=plan.not_regular)
        for part, files, size in _upload.pack_parts(plan, max_part):
            for attempt in range(1, _upload.PART_ATTEMPTS + 1):
                link = self.upload_link(sandbox_id, kind="archive", dir=dir, max_bytes=len(part), region=region)
                try:
                    out.parts.append(self.fill_upload_link(link, part, region=region))
                    break
                except SandscaleError as e:
                    if attempt >= _upload.PART_ATTEMPTS or not _upload.retryable(e):
                        raise
                    self._t.sleep(0.5 * attempt)
            out.files += files
            out.bytes += size
        return out

    def metrics(self, sandbox_id: str, *, region: Optional[str] = None) -> SandboxMetrics:
        return _ops.parse_metrics(self._do(_ops.metrics(sandbox_id), region) or {})

    def start_command(
        self,
        sandbox_id: str,
        command: Union[str, Sequence[str]],
        *,
        env: Optional[Mapping[str, str]] = None,
        workdir: Optional[str] = None,
        timeout: int = 60,
        stdin: Union[bytes, str, None] = None,
        region: Optional[str] = None,
    ) -> "CommandHandle":
        """Starts a command without waiting and returns its handle (``wait``, ``kill``, ``output``)."""
        from ._services import shell_command

        argv = shell_command(command) if isinstance(command, str) else list(command)
        req = _ops.start_command(sandbox_id, argv, env, workdir, timeout, _b64(stdin) if stdin is not None else None)
        run_id = _ops.run_id_of(self._do(req, region) or {})
        return CommandHandle(self, sandbox_id, run_id, self._t.region_of(region))  # type: ignore[arg-type]

    def get_run(self, run_id: str, *, region: Optional[str] = None) -> Raw:
        return self._do(_ops.get_run(run_id), region) or {}

    def list_commands(self, sandbox_id: str, *, region: Optional[str] = None) -> List[CommandInfo]:
        return _ops.parse_commands(self._do(_ops.list_commands(sandbox_id), region) or {})

    def cancel_run(self, run_id: str, *, region: Optional[str] = None) -> bool:
        """Stops a run. False when it had already ended (``already_finished``), so a retry is safe."""
        try:
            self._do(_ops.cancel_run(run_id), region)
            return True
        except Exception as e:
            if _ops.already_finished(e):
                return False
            raise

    def list_forks(
        self, sandbox_id: str, *, limit: Optional[int] = None, cursor: Optional[str] = None, region: Optional[str] = None
    ) -> ForkPage:
        """The forks made from a sandbox, newest first, each with its children."""
        return _ops.parse_forks(self._do(_ops.list_forks(sandbox_id, limit, cursor), region) or {}, self._t.region_of(region))

    def preview_url(
        self, sandbox_id: str, port: int, *, visibility: str = "team", ttl_seconds: Optional[int] = None, region: Optional[str] = None
    ) -> str:
        """A URL on the preview domain for ``port``: exposes it to you (or reuses your exposure) and shares it."""
        svc: Sandboxes = self  # type: ignore[assignment]
        svc.expose_port(sandbox_id, port, region=region)
        return svc.create_preview_link(sandbox_id, port, visibility=visibility, ttl_seconds=ttl_seconds, region=region).url


def _rand() -> str:
    import secrets

    return secrets.token_hex(4)


def _json(content: bytes) -> Optional[Raw]:
    import json

    try:
        value = json.loads(content) if content else None
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


class CommandHandle:
    """A command started without waiting: its output arrives from the run's log stream,
    ``wait()`` returns the result, ``kill()`` stops it."""

    def __init__(self, sandboxes: "Sandboxes", sandbox_id: str, run_id: str, region: Optional[str]) -> None:
        self._s = sandboxes
        self.sandbox_id = sandbox_id
        self.run_id = run_id
        self.region = region
        #: Output received so far, by ``output()`` or ``wait()``.
        self.stdout = ""
        self.stderr = ""
        self._end: Optional[RunEnd] = None
        self._next: Optional[int] = None
        self._result: Optional[RunResult] = None
        from ._services import _LiveOutput

        self._live = _LiveOutput()

    def output(self) -> Iterator[OutputChunk]:
        """Yields the output from where this handle left off, until the command ends."""
        for chunk in self._s.logs(self.sandbox_id, self.run_id, from_chunk=self._next, region=self.region, on_done=self._done):
            self._next = chunk.chunk_index + 1
            if chunk.stream == "stderr":
                self.stderr += chunk.data
            else:
                self.stdout += chunk.data
            self._live.arrived(chunk.data)
            yield chunk

    def _done(self, end: RunEnd) -> None:
        self._end = end
        self._live.ended()

    def wait(self, *, on_stdout: Optional[Callback] = None, on_stderr: Optional[Callback] = None) -> RunResult:
        """Waits for the command to end; called again, it returns the same result."""
        if self._result is not None:
            return self._result
        for chunk in self.output():
            self._live.call(on_stderr if chunk.stream == "stderr" else on_stdout, chunk.data)
        final = self._end.raw if self._end is not None and self._end.exit_code is not None else self._s.get_run(self.run_id, region=self.region)
        from ._services import _run_result

        self._result = _run_result({**final, "run_id": self.run_id}, self.stdout, self.stderr, self._live.streamed)
        return self._result

    def kill(self) -> bool:
        """Stops the command. False when it had already ended (so a retry is safe)."""
        return self._s.cancel_run(self.run_id, region=self.region)

    def view(self, view: str = "tail", **options: Any) -> RunOutput:
        """Part of the output with line numbers (``tail``, ``head``, ``range``, ``search``, ``errors``), also while it runs."""
        return self._s.run_output(self.run_id, view=view, region=self.region, **options)

    def test_results(self, *, format: Optional[str] = None) -> Raw:
        """The finished command's output read as test results (``go test -json`` prints its report)."""
        return self._s.run_test_results(self.run_id, format=format, region=self.region)


class SandboxFiles:
    """The files of one sandbox (``box.files``)."""

    def __init__(self, s: "Sandboxes", sandbox_id: str, region: Optional[str]) -> None:
        self._s, self._id, self._r = s, sandbox_id, region

    def read(self, path: str) -> bytes:
        return self._s.read_file(self._id, path, region=self._r)

    def read_text(self, path: str) -> str:
        return self._s.read_text(self._id, path, region=self._r)

    def read_stream(self, path: str) -> Iterator[bytes]:
        return self._s.read_stream(self._id, path, region=self._r)

    def write(self, path: str, data: Union[bytes, str], *, mode: Optional[str] = None) -> None:
        self._s.write_file(self._id, path, data, mode=mode, region=self._r)

    def write_stream(self, path: str, data: Union[bytes, BinaryIO, Iterable[bytes]], *, mode: Optional[str] = None) -> None:
        self._s.write_stream(self._id, path, data, mode=mode, region=self._r)

    def write_files(self, files: Sequence[Any], *, dir: str = "/workspace") -> Raw:
        return self._s.write_files(self._id, files, dir=dir, region=self._r)

    def upload_link(self, **options: Any) -> "_upload.UploadLink":
        """A single-use upload link a local tool fills with one PUT and no credential."""
        return self._s.upload_link(self._id, region=self._r, **options)

    def upload_folder(self, local_dir: str, **options: Any) -> "_upload.UploadFolderResult":
        """Uploads a local folder through upload links (default into /workspace/project)."""
        return self._s.upload_folder(self._id, local_dir, region=self._r, **options)

    def list(self, path: str, *, depth: int = 1) -> List[ListEntry]:
        return self._s.list_tree(self._id, path, depth=depth, region=self._r).entries

    def stat(self, path: str) -> FileInfo:
        return self._s.stat(self._id, path, region=self._r)

    def exists(self, path: str) -> bool:
        return self._s.exists(self._id, path, region=self._r)

    def remove(self, path: str, *, recursive: bool = False) -> bool:
        return self._s.remove(self._id, path, recursive=recursive, region=self._r)

    def rename(self, src: str, dst: str, *, overwrite: bool = False) -> FileInfo:
        return self._s.rename(self._id, src, dst, overwrite=overwrite, region=self._r)

    def make_dir(self, path: str) -> bool:
        return self._s.make_dir(self._id, path, region=self._r)

    def test_results(self, path: str, *, format: Optional[str] = None) -> Raw:
        """A report file the sandbox wrote (JUnit XML, pytest or Jest/Vitest JSON, go test -json) read as test results."""
        return self._s.test_results(self._id, path, format=format, region=self._r)


class SandboxCommands:
    """The commands of one sandbox (``box.commands``)."""

    def __init__(self, s: "Sandboxes", sandbox_id: str, region: Optional[str]) -> None:
        self._s, self._id, self._r = s, sandbox_id, region

    def run(self, command: Union[str, Sequence[str]], **options: Any) -> RunResult:
        return self._s.run(self._id, command, region=self._r, **options)

    def start(self, command: Union[str, Sequence[str]], **options: Any) -> CommandHandle:
        return self._s.start_command(self._id, command, region=self._r, **options)

    def run_batch(self, commands: Sequence[Any], **options: Any) -> "BatchResult":
        """Runs several commands at once in this sandbox (``Sandboxes.run_batch``)."""
        return self._s.run_batch(self._id, commands, region=self._r, **options)

    def batch(self, batch_id: str, **options: Any) -> "BatchResult":
        return self._s.batch(self._id, batch_id, region=self._r, **options)

    def connect(self, run_id: str) -> CommandHandle:
        return CommandHandle(self._s, self._id, run_id, self._r)

    def list(self) -> List[CommandInfo]:
        return self._s.list_commands(self._id, region=self._r)

    def kill(self, run_id: str) -> bool:
        return self._s.cancel_run(run_id, region=self._r)


class SandboxSessions:
    """The interactive sessions (terminals) of one sandbox (``box.sessions``)."""

    def __init__(self, s: "Sandboxes", sandbox_id: str, region: Optional[str]) -> None:
        self._s, self._id, self._r = s, sandbox_id, region

    def start(self, command: Optional[Union[str, Sequence[str]]] = None, **options: Any) -> Raw:
        return self._s.start_session(self._id, command, region=self._r, **options)

    def send_stdin(self, session_id: str, data: Union[str, bytes], *, eof: bool = False) -> Raw:
        return self._s.send_session_input(self._id, session_id, data, eof=eof, region=self._r)

    def close_stdin(self, session_id: str) -> Raw:
        return self._s.send_session_input(self._id, session_id, "", eof=True, region=self._r)

    def read(self, session_id: str, **options: Any) -> Raw:
        return self._s.read_session(self._id, session_id, region=self._r, **options)

    def resize(self, session_id: str, rows: int, cols: int) -> Raw:
        return self._s.resize_session(self._id, session_id, rows, cols, region=self._r)

    def kill(self, session_id: str) -> None:
        self._s.close_session(self._id, session_id, region=self._r)

    def list(self) -> List[Raw]:
        return self._s.list_sessions(self._id, region=self._r)


class SandboxGit:
    """One sandbox's repository access through the organization's SCM connection (``box.git``)."""

    def __init__(self, s: "Sandboxes", sandbox_id: str, region: Optional[str]) -> None:
        self._s, self._id, self._r = s, sandbox_id, region

    def grant(self, repository: str, *, connection_id: Optional[str] = None) -> Raw:
        """Lets the sandbox reach a repository: the answer's ``clone_url`` works inside it with no token in it."""
        return self._s.git_grant(self._id, repository, connection_id=connection_id, region=self._r)

    def grants(self) -> List[Raw]:
        return self._s.git_grants(self._id, region=self._r)

    def end(self, grant_id: str) -> None:
        self._s.git_end_grant(self._id, grant_id, region=self._r)

    def pull_request(self, grant_id: str, branch: str, title: str, *, body: Optional[str] = None, base: Optional[str] = None) -> Raw:
        """Opens a pull request from a branch the sandbox pushed, through write mode."""
        return self._s.git_pull_request(self._id, grant_id, branch, title, body=body, base=base, region=self._r)

    def publish(self, branch: str, title: str, *, grant_id: Optional[str] = None, repository: Optional[str] = None,
                dir: Optional[str] = None, message: Optional[str] = None, body: Optional[str] = None, base: Optional[str] = None) -> Raw:
        """Commits, pushes and opens a pull request from this sandbox in one call."""
        return self._s.git_publish(self._id, branch, title, grant_id=grant_id, repository=repository, dir=dir, message=message,
                                   body=body, base=base, region=self._r)


class SandboxHandle:
    """One sandbox with its files, commands and sessions::

        box = sandscale.sandboxes.start(template="builtin:python")
        box.files.write("/workspace/a.py", "print(1)")
        result = box.commands.start("python /workspace/a.py").wait()
        box.kill()
    """

    def __init__(self, s: "Sandboxes", info: Sandbox) -> None:
        self._s = s
        self.info = info
        self.files = SandboxFiles(s, info.id, info.region)
        self.commands = SandboxCommands(s, info.id, info.region)
        self.sessions = SandboxSessions(s, info.id, info.region)
        self.git = SandboxGit(s, info.id, info.region)

    @property
    def id(self) -> str:
        return self.info.id

    @property
    def region(self) -> Optional[str]:
        return self.info.region

    def refresh(self) -> Sandbox:
        self.info = self._s.get(self.id, region=self.region)
        return self.info

    def is_running(self) -> bool:
        """True while the sandbox runs (not paused, not ended), as the server says now."""
        return self.refresh().status == "running"

    def kill(self) -> None:
        """Stops the sandbox. Stopping one that already ended is not an error."""
        try:
            self._s.stop(self.id, region=self.region)
        except Exception as e:
            if not _ops.ended_or_gone(e):
                raise

    def set_timeout(self, seconds: int) -> SandboxLifetime:
        return self._s.set_timeout(self.id, seconds, region=self.region)

    def upload_folder(self, local_dir: str, **options: Any) -> "_upload.UploadFolderResult":
        """Uploads a local folder through upload links; as ``files.upload_folder``."""
        return self.files.upload_folder(local_dir, **options)

    def preview_url(self, port: int, **options: Any) -> str:
        return self._s.preview_url(self.id, port, region=self.region, **options)

    def metrics(self) -> SandboxMetrics:
        return self._s.metrics(self.id, region=self.region)

    def pause(self) -> Raw:
        return self._s.pause(self.id, region=self.region)

    def resume(self) -> Raw:
        return self._s.resume(self.id, region=self.region)

    def fork(self, count: int, **options: Any) -> "tuple[Fork, List[SandboxHandle]]":
        """Forks the running sandbox into ``count`` sandboxes: the fork and the children that started, as handles."""
        fork = self._s.fork(self.id, count, region=self.region, **options)
        children = [
            SandboxHandle(self._s, Sandbox(id=c.id, status=c.status, raw={}, region=self.region))
            for c in fork.children
            if c.status == "running"
        ]
        return fork, children

    def list_forks(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> ForkPage:
        return self._s.list_forks(self.id, limit=limit, cursor=cursor, region=self.region)
