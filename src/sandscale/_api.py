# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The typed Sandscale API: ``Sandscale.api.<namespace>.<function>(**args)``.

Built at import from the generated operation table (``_api_gen.OPERATIONS``, the same functions
a code mode script calls as ``sandscale.<namespace>.<fn>(args)``); there is no code per
operation. Every call goes through the client's transport, so regions, retries and errors behave
like the rest of the SDK. The server decides every call; the SDK only checks the shape of the
arguments and the confirm rule before sending."""

from __future__ import annotations

import keyword
import re
from typing import Any, Dict, Iterator, List, Mapping, Optional
from urllib.parse import quote

from ._api_gen import OPERATIONS
from ._transport import Transport
from .errors import ConfigurationError, SandscaleError

Operation = Dict[str, Any]

_BODY_METHODS = {"POST", "PUT", "PATCH"}
#: Arguments of every typed call that are never sent as a parameter.
_RESERVED = ("confirm", "idempotency_key")
_PATH_HOLE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(\.\.\.)?\}")


class ApiArgumentError(ConfigurationError, TypeError):
    """A typed API call named an argument the operation does not take, left out a required one or
    gave one of the wrong kind. Raised before any request."""


def snake_case(name: str) -> str:
    """``snapshotCreate`` to ``snapshot_create``, ``auditLogs`` to ``audit_logs``."""
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def _segment(value: Any, *, name: str, many: bool) -> str:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ApiArgumentError(f"path argument {name} must be a string or an integer")
    text = str(value)
    parts = text.split("/") if many else [text]
    for part in parts:
        if part in ("", ".", ".."):
            raise ApiArgumentError(f"path argument {name} has an empty, '.' or '..' segment")
    return "/".join(quote(p, safe="") for p in parts)


def _argument_name(op: Operation, given: str) -> Optional[str]:
    """The parameter a keyword names: its own name, or the name with a trailing underscore when the
    name is a Python keyword (``from_`` for ``from``)."""
    names = {p["name"] for p in op["params"]}
    if given in names:
        return given
    if given.endswith("_") and given[:-1] in names and keyword.iskeyword(given[:-1]):
        return given[:-1]
    return None


def build_request(op: Operation, args: Mapping[str, Any], org_id: Optional[str]) -> Dict[str, Any]:
    """The request one call of ``op`` sends: method, path, query, JSON body and region. Raises
    :class:`ApiArgumentError` for an unknown, missing or malformed argument."""
    values: Dict[str, Any] = {}
    for given, value in args.items():
        name = _argument_name(op, given)
        if name is None:
            known = ", ".join(sorted(p["name"] for p in op["params"])) or "none"
            raise ApiArgumentError(f"{op['ns']}.{op['fn']} takes no argument {given!r} (it takes: {known})")
        if name in values:
            raise ApiArgumentError(f"{op['ns']}.{op['fn']} got argument {name!r} twice")
        values[name] = value

    path_values: Dict[str, Any] = {}
    query: Dict[str, Any] = {}
    body: Dict[str, Any] = {}
    whole: Any = None
    has_whole = False
    region: Optional[str] = None
    for p in op["params"]:
        name, where = p["name"], p["in"]
        value = values.get(name)
        if value is None and p.get("from") == "org":
            if not org_id:
                raise ConfigurationError(
                    f"{op['ns']}.{op['fn']} needs an organization: pass {name}, or org_id to the client, or set SANDSCALE_ORG_ID"
                )
            value = org_id
        if value is None:
            if p.get("required") or where == "path":
                raise ApiArgumentError(f"{op['ns']}.{op['fn']} needs argument {name!r}")
            continue
        wire = p.get("wire") or name
        if where == "path":
            path_values[name] = value
        elif where == "query":
            query[wire] = value
        elif where == "query_all":
            if not isinstance(value, Mapping):
                raise ApiArgumentError(f"argument {name} of {op['ns']}.{op['fn']} must be a mapping of query parameters")
            for k, v in value.items():
                query[str(k)] = v
        elif where == "body":
            body[wire] = value
        elif where == "whole":
            whole, has_whole = value, True
        elif where == "region":
            if not isinstance(value, str):
                raise ApiArgumentError("region must be a string")
            region = value
        else:  # pragma: no cover - a generator change the SDK does not know yet
            raise ApiArgumentError(f"{op['ns']}.{op['fn']}: parameter {name} is sent in {where!r}, which this SDK does not know")
    query.update(op.get("fixed_query") or {})

    def fill(m: "re.Match[str]") -> str:
        name, many = m.group(1), bool(m.group(2))
        return _segment(path_values[name], name=name, many=many)

    path = _PATH_HOLE.sub(fill, op["path"])

    json_body: Any = None
    if has_whole:
        if body:
            if not isinstance(whole, Mapping):
                raise ApiArgumentError(f"{op['ns']}.{op['fn']}: the body must be a mapping when body fields are also given")
            json_body = {**whole, **body}
        else:
            json_body = whole
    elif body:
        json_body = body
    if json_body is None and op["method"] in _BODY_METHODS:
        json_body = {}
    return {
        "method": op["method"],
        "path": path,
        "query": {k: _query_value(v) for k, v in query.items()},
        "json_body": json_body,
        "region": region,
    }


def _query_value(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


class ApiFunction:
    """One operation of the typed API, bound to a client."""

    def __init__(self, transport: Transport, op: Operation) -> None:
        self._t = transport
        self.operation: Operation = op
        self.__name__ = op["fn"]
        self.__qualname__ = f"{op['ns']}.{op['fn']}"
        params = ", ".join(
            f"{p['name']}{'' if p.get('required') or (p['in'] == 'path' and p.get('from') != 'org') else '?'} ({p['in']})"
            for p in op["params"]
        ) or "no arguments"
        flags = []
        if op.get("mutates"):
            flags.append("changes something: idempotency_key=... makes it safe to retry")
        if op.get("confirm"):
            flags.append("deletes, ends or changes billing: needs confirm=True")
        self.__doc__ = f"{op['method']} {op['path']} (operation {op['op']}). Arguments: {params}." + (
            " " + "; ".join(flags) + "." if flags else ""
        )

    def __repr__(self) -> str:
        return f"<sandscale api {self.__qualname__}: {self.operation['method']} {self.operation['path']}>"

    def __call__(
        self,
        _args: Optional[Mapping[str, Any]] = None,
        /,
        *,
        confirm: bool = False,
        idempotency_key: Optional[str] = None,
        **kwargs: Any,
    ) -> Any:
        op = self.operation
        args: Dict[str, Any] = dict(_args or {})
        # The arguments may also come as one mapping, the way a script calls them.
        if "confirm" in args:
            confirm = bool(args.pop("confirm")) or confirm
        if "idempotency_key" in args:
            idempotency_key = args.pop("idempotency_key") or idempotency_key
        for k, v in kwargs.items():
            if k in args:
                raise ApiArgumentError(f"{self.__qualname__} got argument {k!r} twice")
            args[k] = v
        if op.get("confirm") and confirm is not True:
            raise SandscaleError(
                0,
                "confirmation_required",
                f"{self.__qualname__} ({op['op']}) deletes, ends or changes billing: call it again with confirm=True",
                details={"operation": op["op"], "next": {"confirm": True}},
            )
        if idempotency_key is not None:
            if not op.get("mutates"):
                raise ApiArgumentError(f"{self.__qualname__} changes nothing: idempotency_key applies to writes only")
            if not isinstance(idempotency_key, str) or not idempotency_key:
                raise ApiArgumentError("idempotency_key must be a non-empty string")
        req = build_request(op, args, self._t.org_id)
        return self._t.request(
            req["method"],
            req["path"],
            region=req["region"],
            query=req["query"] or None,
            json_body=req["json_body"],
            idempotency_key=idempotency_key,
        )


class ApiNamespace:
    """The functions of one namespace; each under its camelCase name and its snake_case name."""

    def __init__(self, name: str, functions: Mapping[str, ApiFunction]) -> None:
        self._name = name
        self._functions: Dict[str, ApiFunction] = {}
        for fn, f in functions.items():
            for alias in {fn, snake_case(fn)}:
                self._functions[alias] = f
                setattr(self, alias, f)

    def __getattr__(self, name: str) -> ApiFunction:
        # Only reached for a name that is not set: say which names exist.
        if name.startswith("__"):
            raise AttributeError(name)
        known = ", ".join(sorted({f.__name__ for f in self._functions.values()}))
        raise AttributeError(f"the typed API has no function {self._name}.{name} (it has: {known})")

    def __iter__(self) -> Iterator[ApiFunction]:
        seen: List[int] = []
        for f in self._functions.values():
            if id(f) not in seen:
                seen.append(id(f))
                yield f

    def __repr__(self) -> str:
        return f"<sandscale api namespace {self._name}>"


class Api:
    """``Sandscale.api``: every operation of the typed API, as ``api.<namespace>.<function>(**args)``.

    Namespaces and functions answer to their camelCase names (``api.auditLogs.auditEventsList``)
    and their snake_case names (``api.audit_logs.audit_events_list``). Arguments are the
    operation's parameter names; a Python keyword takes a trailing underscore (``from_``). An
    operation that deletes, ends or changes billing needs ``confirm=True``; a write takes
    ``idempotency_key``. Path parameters naming the organization are filled from the client's
    ``org_id`` when left out. Answers are the server's JSON, as is."""

    def __init__(self, transport: Transport, operations: Optional[List[Operation]] = None) -> None:
        self._t = transport
        ops = OPERATIONS if operations is None else operations
        by_ns: Dict[str, Dict[str, ApiFunction]] = {}
        self._by_op: Dict[str, ApiFunction] = {}
        for op in ops:
            f = ApiFunction(transport, op)
            by_ns.setdefault(op["ns"], {})[op["fn"]] = f
            self._by_op[op["op"]] = f
        self._namespaces: Dict[str, ApiNamespace] = {}
        for ns, functions in by_ns.items():
            namespace = ApiNamespace(ns, functions)
            for alias in {ns, snake_case(ns)}:
                self._namespaces[alias] = namespace
                setattr(self, alias, namespace)

    def __getattr__(self, name: str) -> ApiNamespace:
        if name.startswith("__"):
            raise AttributeError(name)
        raise AttributeError(f"the typed API has no namespace {name} (it has: {', '.join(self.namespaces())})")

    def namespaces(self) -> List[str]:
        """The namespaces, by their camelCase names."""
        return sorted({n._name for n in self._namespaces.values()})

    def operations(self) -> List[Operation]:
        """The operation table the API is built from."""
        return [f.operation for f in self._by_op.values()]

    def call(self, operation: str, args: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
        """Calls an operation by its operation name (``sandbox_terminate``), as the remote MCP's
        ``sandscale_call`` names it."""
        f = self._by_op.get(operation)
        if f is None:
            raise ApiArgumentError(f"the typed API has no operation {operation!r}")
        return f(args, **kwargs)
