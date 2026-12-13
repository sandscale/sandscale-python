# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Run any operation of the Sandscale API by its catalogue name: ``Sandscale.call``."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

from ._operations_gen import OPERATIONS
from ._transport import Transport, seg
from .errors import SandscaleError

_BY_NAME: Dict[str, Dict[str, Any]] = {o["name"]: o for o in OPERATIONS}


def operations() -> List[Dict[str, Any]]:
    """The operations ``call`` can run: every JSON operation of the Sandscale API."""
    return list(OPERATIONS)


def call(
    t: Transport,
    operation: str,
    args: Optional[Mapping[str, Any]] = None,
    *,
    region: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    approval_id: Optional[str] = None,
) -> Any:
    """Runs one operation by its catalogue name. The request is built from the generated operation table; the
    server decides everything else, so a call the plan or the permissions do not allow is refused with the
    server's own code."""
    args = dict(args or {})
    op = _BY_NAME.get(operation)
    if op is None:
        raise SandscaleError(400, "unknown_operation", f"there is no operation {operation!r}")
    known = {p["name"] for p in op["params"]}
    unknown = sorted(k for k in args if k not in known)
    if unknown:
        raise SandscaleError(400, "invalid_arguments", f"{operation} has no argument {', '.join(unknown)}")
    path = op["path"]
    query: Dict[str, Any] = dict(op.get("fixed_query") or {})
    body: Optional[Dict[str, Any]] = None
    whole: Any = None
    for p in op["params"]:
        v = args.get(p["name"])
        if p.get("org"):
            v = t.require_org()
        if v is None:
            if p.get("required") and p["in"] != "region":
                raise SandscaleError(400, "invalid_arguments", f"{p['name']} is required")
            continue
        wire = p.get("wire") or p["name"]
        kind = p["in"]
        if kind == "path":
            rest = "{" + p["name"] + "...}" in path
            piece = "/".join(seg(s) for s in str(v).strip("/").split("/")) if rest else seg(str(v))
            path = path.replace("{" + p["name"] + "...}", piece).replace("{" + p["name"] + "}", piece)
        elif kind == "query":
            if isinstance(v, (dict, list)):
                raise SandscaleError(400, "invalid_arguments", f"{p['name']} must be a string, number or boolean")
            query[wire] = v
        elif kind == "query_all":
            for k, qv in dict(v).items():
                if isinstance(qv, (dict, list)):
                    raise SandscaleError(400, "invalid_arguments", f"{p['name']}.{k} must be a string, number or boolean")
                query[k] = qv
        elif kind == "body":
            body = body or {}
            body[wire] = v
        elif kind == "whole":
            whole = v
        elif kind == "region":
            region = str(v)
    if "{" in path:
        raise SandscaleError(400, "invalid_arguments", f"{operation} needs all of its path arguments")
    write = op["method"] not in ("GET", "HEAD")
    payload = whole if whole is not None else body
    if payload is None and write and op["method"] != "DELETE":
        payload = {}
    return t.request(op["method"], path, region=region, query=query, json_body=payload, idempotency_key=idempotency_key, approval_id=approval_id)
