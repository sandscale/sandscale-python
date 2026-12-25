# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0

"""Upload links, shared by the sync and async clients: a local folder
sent as gzip tar archives, each part one PUT to a single-use link that carries its own credential.
The API key or sign-in token is never sent with the PUT."""

from __future__ import annotations

import gzip
import os
import re
import tarfile
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator, List, Optional, Tuple

from ._ops import Req
from ._transport import redact_link_token, seg
from .errors import APIConnectionError, SandscaleError
from .models import parse_time

Raw = dict[str, Any]

#: The public route of an upload link with its token; a link answer naming anything else is refused.
_UPLOAD_LINK_ROUTE = re.compile(r"^/api/v1/sandbox/upload-links/[^/?#]+$")
#: The most one archive link takes (the project upload's compressed limit).
MAX_UPLOAD_PART_BYTES = 64 << 20
#: A file above this is left out of an archive by the server (MaxProjectFileBytes): it is reported.
MAX_UPLOAD_FILE_BYTES = 32 << 20
_MAX_PART_FILES = 100_000
_MAX_PART_DATA = 1 << 30
#: Files are compressed in groups of about this much data (one gzip member each).
_GROUP_BYTES = 1 << 20
#: Attempts of one part: a 503 or a failed connection asks for a new link and sends it again.
PART_ATTEMPTS = 3


@dataclass
class UploadLink:
    """An upload link: fill it with one PUT of ``content_type`` to the API origin plus ``path``,
    with no credential. ``path`` carries the token: keep it out of logs."""

    id: str
    path: str
    method: str
    content_type: str
    ttl_seconds: int
    single_use: bool
    sandbox_id: str
    kind: str
    max_bytes: int
    expires_at: Optional[datetime] = None
    dir: Optional[str] = None
    file_path: Optional[str] = None
    mode: Optional[str] = None

    def __repr__(self) -> str:
        return f"UploadLink(id={self.id!r}, kind={self.kind!r}, sandbox_id={self.sandbox_id!r}, path='{redact_link_token(self.path)}')"


@dataclass
class UploadLinkResult:
    """One filled link's answer: the project upload's (archive) or the file upload's (file)."""

    kind: str
    project: Optional[Raw] = None
    file: Optional[Raw] = None


@dataclass
class UploadFolderResult:
    #: Each part's answer, in order.
    parts: List[UploadLinkResult] = field(default_factory=list)
    #: Files and bytes sent (the server may still leave some out: see each part's ``skipped``).
    files: int = 0
    bytes: int = 0
    #: Files above 32 MiB, left out: send them with ``write_stream``.
    too_large: List[str] = field(default_factory=list)
    #: Symbolic links and special files, left out.
    not_regular: List[str] = field(default_factory=list)


def link_request(
    sandbox_id: str,
    *,
    kind: Optional[str] = None,
    dir: Optional[str] = None,
    path: Optional[str] = None,
    mode: Optional[str] = None,
    max_bytes: Optional[int] = None,
) -> Req:
    body: Raw = {}
    for k, v in (("kind", kind), ("dir", dir), ("path", path), ("mode", mode), ("max_bytes", max_bytes)):
        if v is not None:
            body[k] = v
    return Req("POST", f"/api/v1/sandbox/instances/{seg(sandbox_id)}/files/upload-links", body=body)


def check_link_path(path: str) -> str:
    if not _UPLOAD_LINK_ROUTE.match(path):
        raise SandscaleError(502, "invalid_upload_link", "the server answered an upload link this SDK does not recognise")
    return path


def parse_link(raw: Optional[Raw]) -> UploadLink:
    raw = raw or {}
    kind = "file" if raw.get("kind") == "file" else "archive"
    return UploadLink(
        id=str(raw.get("id") or ""),
        path=check_link_path(str(raw.get("path") or "")),
        method=str(raw.get("method") or "PUT"),
        content_type=str(raw.get("content_type") or ("application/octet-stream" if kind == "file" else "application/gzip")),
        ttl_seconds=int(raw.get("ttl_seconds") or 0),
        single_use=raw.get("single_use") is not False,
        sandbox_id=str(raw.get("sandbox_id") or ""),
        kind=kind,
        max_bytes=int(raw.get("max_bytes") or 0),
        expires_at=parse_time(raw.get("expires_at")),
        dir=raw.get("dir") or None,
        file_path=raw.get("file_path") or None,
        mode=raw.get("mode") or None,
    )


def parse_result(raw: Any, link: UploadLink) -> UploadLinkResult:
    raw = raw if isinstance(raw, dict) else {}
    return UploadLinkResult(kind=str(raw.get("kind") or link.kind), project=raw.get("project"), file=raw.get("file"))


def retryable(e: BaseException) -> bool:
    """A part may be sent again with a new link: the link was not spent (503) or no answer came."""
    return isinstance(e, APIConnectionError) or (isinstance(e, SandscaleError) and e.status == 503)


def check_max_part(max_part_bytes: Optional[int]) -> int:
    m = MAX_UPLOAD_PART_BYTES if max_part_bytes is None else int(max_part_bytes)
    if m <= 0 or m > MAX_UPLOAD_PART_BYTES:
        raise SandscaleError(400, "invalid_request", f"max_part_bytes must be between 1 and {MAX_UPLOAD_PART_BYTES}")
    return m


# ---------------------------------------------------------------------------
# Packing
# ---------------------------------------------------------------------------


@dataclass
class _File:
    rel: str
    abs: str
    size: int
    mode: int
    mtime: int


@dataclass
class FolderPlan:
    gitignores: List[_File] = field(default_factory=list)
    files: List[_File] = field(default_factory=list)
    too_large: List[str] = field(default_factory=list)
    not_regular: List[str] = field(default_factory=list)


def plan_folder(local_dir: str) -> FolderPlan:
    """Walks local_dir in path order: regular files only, ``.git`` directories left out."""
    root = os.path.abspath(local_dir)
    if not os.path.isdir(root):
        raise SandscaleError(400, "invalid_request", f"{local_dir} is not a folder")
    plan = FolderPlan()

    def walk(path: str, rel: str) -> None:
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name.encode("utf-8", "surrogateescape"))
        for e in entries:
            child = f"{rel}/{e.name}" if rel else e.name
            if e.is_dir(follow_symlinks=False):
                if e.name != ".git":
                    walk(e.path, child)
                continue
            if not e.is_file(follow_symlinks=False):
                plan.not_regular.append(child)
                continue
            st = e.stat(follow_symlinks=False)
            if st.st_size > MAX_UPLOAD_FILE_BYTES:
                plan.too_large.append(child)
                continue
            f = _File(child, e.path, st.st_size, st.st_mode & 0o777, int(st.st_mtime))
            (plan.gitignores if e.name == ".gitignore" else plan.files).append(f)

    walk(root, "")
    return plan


def _entries(files: List[_File]) -> bytes:
    out = bytearray()
    for f in files:
        with open(f.abs, "rb") as fh:
            data = fh.read()
        info = tarfile.TarInfo(f.rel)
        info.size = len(data)
        info.mode = f.mode
        info.mtime = f.mtime
        out += info.tobuf(format=tarfile.PAX_FORMAT)
        out += data
        out += b"\0" * ((512 - len(data) % 512) % 512)
    return bytes(out)


def _gz(data: bytes) -> bytes:
    return gzip.compress(data, compresslevel=6, mtime=0)


def pack_parts(plan: FolderPlan, max_part: int) -> Iterator[Tuple[bytes, int, int]]:
    """The parts of a folder as (archive, files, bytes): each a gzip of several members (a gzip
    reader reads them as one tar stream), at most max_part bytes. Every part starts with the
    folder's .gitignore files, which the server reads from the archive itself."""
    head = _gz(_entries(plan.gitignores)) if plan.gitignores else b""
    head_files = len(plan.gitignores)
    head_bytes = sum(f.size for f in plan.gitignores)
    end = _gz(b"\0" * 1024)
    members: List[bytes] = []
    size, files, data = len(head), head_files, head_bytes

    def take() -> Tuple[bytes, int, int]:
        nonlocal members, size, files, data
        out = (head + b"".join(members) + end, files, data)
        members, size, files, data = [], len(head), head_files, head_bytes
        return out

    def add(member: bytes, n: int, b: int) -> Iterator[Tuple[bytes, int, int]]:
        nonlocal size, files, data
        if len(head) + len(member) + len(end) > max_part:
            raise SandscaleError(400, "invalid_request", f"a file compresses to more than one part of {max_part} bytes; raise max_part_bytes")
        if members and (size + len(member) + len(end) > max_part or files + n > _MAX_PART_FILES or data + b > _MAX_PART_DATA):
            yield take()
        members.append(member)
        size += len(member)
        files += n
        data += b

    group: List[_File] = []
    group_bytes = 0
    for f in plan.files:
        group.append(f)
        group_bytes += f.size
        if group_bytes >= _GROUP_BYTES or len(group) >= 1000:
            yield from add(_gz(_entries(group)), len(group), group_bytes)
            group, group_bytes = [], 0
    if group:
        yield from add(_gz(_entries(group)), len(group), group_bytes)
    if members or head:
        yield take()
