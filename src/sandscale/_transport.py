# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The HTTP transport every service shares: auth, regions, retries and error mapping."""

from __future__ import annotations

import ipaddress
import json
import os
import random
import re
import time
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Union
from urllib.parse import urlsplit

import httpx

from ._version import VERSION
from .errors import (
    APIConnectionError,
    ConfigurationError,
    approval_pending,
    EntitlementError,
    KillSwitchError,
    RegionError,
    SandscaleError,
    parse_error,
)

DEFAULT_BASE_URL = "https://api.sandscale.dev"
#: Sandscale's regional APIs (decision 12); api.sandscale.dev routes to the request's region,
#: US by default.
SANDSCALE_REGION_URLS: Mapping[str, str] = MappingProxyType(
    {"us": "https://api.us.sandscale.dev", "eu": "https://api.eu.sandscale.dev"}
)
_FRONT_DOOR_HOST = "api.sandscale.dev"
#: Regions the front door forwards to: the global plane serves us1 itself, so a call for another
#: region goes to api.sandscale.dev with ``region=<cell id>`` and the global plane sends it on. A
#: regional host does not accept a global API key or sign-in token (regional cells create no API
#: keys; https://sandscale.dev/docs/concepts/regions).
_REGIONAL_COMPUTE_PATHS = (
    re.compile(r"^/api/v1/sandbox/instances(/|$)"),
    # A snapshot is listed, read and deleted in the region of the sandbox it was taken from.
    re.compile(r"^/api/v1/sandbox/snapshots(/|$)"),
    re.compile(r"^/api/v1/orgs/[^/]+/workspaces(/|$)"),
    re.compile(r"^/api/v1/orgs/[^/]+/build/leases(/|$)"),
    re.compile(r"^/api/v1/orgs/[^/]+/build/pools/[^/]+/leases(/|$)"),
)
_FORWARDED_REGION_IDS: Mapping[str, str] = MappingProxyType({"eu": "eu1"})


def _sandscale_region(region: str) -> str:
    """A Sandscale region's name: ``us1`` and ``us`` are the same region."""
    return re.sub(r"\d+$", "", region.lower())
TokenSource = Union[str, Callable[[], str]]

_SAFE_METHODS = {"GET", "HEAD"}
_RETRY_STATUSES = {429, 502, 503, 504}
_REGION_LIST_TTL = 60.0
_MAX_BACKOFF = 8.0
_MAX_RETRY_AFTER = 60.0


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_url(raw: str, source: str) -> str:
    """Validates an API origin: https, or http only to loopback; no credentials, query or fragment."""
    parts = urlsplit(raw)
    if not parts.scheme or not parts.hostname:
        raise ConfigurationError(f"{source} is not an absolute URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConfigurationError(f"{source} must not carry credentials, a query or a fragment")
    if not (parts.scheme == "https" or (parts.scheme == "http" and _is_loopback(parts.hostname))):
        raise ConfigurationError(f"{source} must use https (http only to a loopback host)")
    return raw.rstrip("/")


class Transport:
    """Sends the SDK's requests. Built by :class:`sandscale.Sandscale`."""

    def __init__(
        self,
        *,
        api_key: Optional[str] = None,
        token: Optional[TokenSource] = None,
        base_url: Optional[str] = None,
        org_id: Optional[str] = None,
        region: Optional[str] = None,
        region_urls: Optional[Mapping[str, str]] = None,
        timeout: float = 60.0,
        max_retries: int = 2,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        if api_key is None and token is None:
            api_key = os.environ.get("SANDSCALE_API_KEY") or None
        if api_key is not None and token is not None:
            raise ConfigurationError("give api_key or token, not both")
        credential = api_key if api_key is not None else token
        if credential is None or (isinstance(credential, str) and not credential.strip()):
            raise ConfigurationError("no credential: pass api_key or token, or set SANDSCALE_API_KEY")
        self._credential: TokenSource = credential
        self.base_url = check_url(base_url or os.environ.get("SANDSCALE_BASE_URL") or DEFAULT_BASE_URL, "base_url")
        #: True when the base URL is Sandscale's front door, whose regions are fixed hosts.
        self._sandscale = urlsplit(self.base_url).hostname == _FRONT_DOOR_HOST
        self.org_id = org_id or os.environ.get("SANDSCALE_ORG_ID") or None
        self.region = region
        self._region_urls = {k: check_url(v, f"region_urls[{k!r}]") for k, v in (region_urls or {}).items()}
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        # Redirects are refused so a credential never follows one.
        self._http = http_client or httpx.Client(follow_redirects=False)
        self._regions: Optional[tuple[float, list[dict[str, Any]]]] = None
        #: The API origin of the organization's home region, learned from a ``421 wrong_region``
        #: answer's ``region_url``: calls that
        #: name no region go there from then on. None until such an answer.
        self._home: Optional[str] = None
        #: Overridable for tests.
        self.sleep: Callable[[float], None] = time.sleep

    def close(self) -> None:
        self._http.close()

    def require_org(self) -> str:
        if not self.org_id:
            raise ConfigurationError("this call needs an organization: pass org_id or set SANDSCALE_ORG_ID")
        return self.org_id

    def region_of(self, region: Optional[str]) -> Optional[str]:
        return region if region is not None else self.region

    def forwarded_region(self, region: Optional[str]) -> Optional[str]:
        """The cell id a call names in its ``region`` query when the front door forwards it
        (``eu`` is ``eu1``), else None."""
        if region is None or not self._sandscale or region in self._region_urls:
            return None
        return _FORWARDED_REGION_IDS.get(_sandscale_region(region))

    def _forward_params(self, region: Optional[str], path: str, params: Dict[str, Any]) -> None:
        """Adds ``region=<cell id>`` for a region the front door forwards, and refuses (before any
        request) a route that is served in the US only: objects, templates, policy, webhooks,
        traces, lab hosts, agent tasks and the rest would run there, in the wrong region."""
        forwarded = self.forwarded_region(region)
        if forwarded is None:
            return
        if not any(p.match(path) for p in _REGIONAL_COMPUTE_PATHS):
            raise RegionError(
                0,
                "region_unsupported",
                f"{path} is served in the US only; region {region} applies to sandboxes, their snapshots, workspaces and build leases. "
                "Omit region (or use us) for this call",
            )
        params.setdefault("region", forwarded)

    def origin_for(self, region: Optional[str]) -> str:
        """The API origin of a region. Explicit ``region_urls`` win. On Sandscale (the front door
        api.sandscale.dev) a region is one of Sandscale's regional APIs, ``us`` and ``eu``
        (decision 12; a region id such as ``us1`` names the same), with no lookup. Against
        another base URL (a self-hosted Sandscale) the region is looked up in the server's public
        region list (GET /api/v1/regions): an exact id, or the one live region whose id is the
        name followed by digits."""
        if region is None:
            return self._home or self.base_url
        if region in self._region_urls:
            return self._region_urls[region]
        if self._sandscale:
            url = SANDSCALE_REGION_URLS.get(_sandscale_region(region))
            if url is None:
                raise _unknown_region(region, list(SANDSCALE_REGION_URLS))
            return self.base_url if _sandscale_region(region) in _FORWARDED_REGION_IDS else url
        entries = self._region_list()
        matches = [r for r in entries if r["id"] == region]
        if not matches:
            pattern = re.compile(re.escape(region) + r"\d+")
            matches = [r for r in entries if pattern.fullmatch(r["id"])]
        if not matches:
            raise _unknown_region(region, [r["id"] for r in entries])
        if len(matches) > 1:
            names = ", ".join(r["id"] for r in matches)
            raise RegionError(0, "region_ambiguous", f"region {region} matches {names}; name one")
        entry = matches[0]
        if entry.get("status") != "live" or not entry.get("api_url"):
            raise RegionError(
                0,
                "region_unavailable",
                f"region {entry['id']} is not available now ({entry.get('status') or 'no API URL'})",
                region=entry["id"],
            )
        return check_url(str(entry["api_url"]), f"the API URL of region {entry['id']}")

    def live_regions(self) -> list[str]:
        """The live regions, for calls that list every region. On Sandscale: the Sandscale
        regions the front door's region list reports live (``us1`` is ``us``)."""
        if self._region_urls:
            return list(self._region_urls)
        live = [r["id"] for r in self._region_list() if r.get("status") == "live" and (self._sandscale or r.get("api_url"))]
        if not self._sandscale:
            return live
        out: list[str] = []
        for name in map(_sandscale_region, live):
            if name in SANDSCALE_REGION_URLS and name not in out:
                out.append(name)
        return out

    def _home_origin(self, region_url: Optional[str]) -> Optional[str]:
        """The origin of a ``wrong_region`` answer's ``region_url`` when it may receive this client's
        credential: https, and one of Sandscale's regional APIs (on api.sandscale.dev) or an API URL
        of the server's own region list (elsewhere). None otherwise: the error is then raised."""
        origin = _https_origin(region_url)
        if origin is None:
            return None
        if self._sandscale:
            return origin if origin in SANDSCALE_REGION_URLS.values() else None
        try:
            entries = self._region_list()
        except SandscaleError:
            return None
        return origin if any(_https_origin(r.get("api_url")) == origin for r in entries) else None

    def _region_list(self) -> list[dict[str, Any]]:
        if self._regions is not None and time.monotonic() - self._regions[0] < _REGION_LIST_TTL:
            return self._regions[1]
        # The region list is public: no credential is sent.
        resp = self._send("GET", f"{self.base_url}/api/v1/regions", {"Accept": "application/json"}, None, None)
        if resp.status_code >= 400:
            raise parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)
        body = resp.json()
        entries = [r for r in body.get("regions") or [] if isinstance(r, dict) and isinstance(r.get("id"), str)]
        self._regions = (time.monotonic(), entries)
        return entries

    def _authorization(self) -> str:
        value = self._credential() if callable(self._credential) else self._credential
        if not value or not value.strip():
            raise ConfigurationError("the token function returned an empty token")
        return f"Bearer {value}"

    def request(
        self,
        method: str,
        path: str,
        *,
        region: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
        json_body: Any = None,
        timeout: Optional[float] = None,
        idempotency_key: Optional[str] = None,
        approval_id: Optional[str] = None,
        elevation: Optional[str] = None,
    ) -> Any:
        """Sends one request and returns the parsed JSON (None for an empty body).

        ``idempotency_key`` is sent as ``Idempotency-Key``: the server runs the write once however
        often it is sent, so a write with a key is retried like a read."""
        resp = self._call(
            method, path, region=region, query=query, json_body=json_body, timeout=timeout, idempotency_key=idempotency_key, approval_id=approval_id,
            elevation=elevation,
        )
        return resp.json() if resp.content else None

    def request_bytes(self, method: str, path: str, *, region: Optional[str] = None) -> bytes:
        """Sends one request and returns the response body unparsed (a download)."""
        return self._call(method, path, region=region, query=None, json_body=None, timeout=None).content

    def request_raw(
        self,
        method: str,
        path: str,
        *,
        region: Optional[str] = None,
        query: Optional[Mapping[str, Any]] = None,
        body: Any = None,
        timeout: Optional[float] = None,
        content_type: str = "application/octet-stream",
        accept: str = "application/octet-stream",
    ) -> bytes:
        """Sends raw bytes (``application/octet-stream``) and returns the raw answer: a streamed
        file transfer."""
        return self._call(
            method, path, region=region, query=query, json_body=None, timeout=timeout, raw_body=body,
            accept=accept, content_type=content_type,
        ).content

    def stream_lines(self, path: str, *, region: Optional[str], query: Mapping[str, Any]) -> Iterator[str]:
        """Opens a Server-Sent Events stream and yields its lines."""
        origin = self.origin_for(self.region_of(region))
        params = {k: v for k, v in query.items() if v is not None}
        self._forward_params(self.region_of(region), path, params)
        headers = self._headers("text/event-stream")
        try:
            with self._http.stream(
                "GET", f"{origin}{path}", params=params, headers=headers, timeout=httpx.Timeout(self._timeout, read=None)
            ) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    raise parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)
                yield from resp.iter_lines()
        except httpx.TransportError as e:
            raise APIConnectionError(f"GET {path} failed: {type(e).__name__}") from e

    def stream_bytes(self, path: str, *, region: Optional[str], query: Mapping[str, Any]) -> Iterator[bytes]:
        """Opens a raw download and yields its bytes as they arrive."""
        origin = self.origin_for(self.region_of(region))
        params = {k: v for k, v in query.items() if v is not None}
        self._forward_params(self.region_of(region), path, params)
        headers = self._headers("application/octet-stream")
        try:
            with self._http.stream(
                "GET", f"{origin}{path}", params=params, headers=headers, timeout=httpx.Timeout(self._timeout, read=None)
            ) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    raise parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)
                yield from resp.iter_bytes()
        except httpx.TransportError as e:
            raise APIConnectionError(f"GET {path} failed: {type(e).__name__}") from e

    def link_origin(self, region: Optional[str]) -> str:
        """The origin an upload link is filled at: a forwarded region (eu on api.sandscale.dev) is
        that region's own API host, since the front door forwards a call by its credential and a
        link's PUT carries none."""
        if self.forwarded_region(region) is not None and region is not None:
            return SANDSCALE_REGION_URLS[_sandscale_region(region)]
        return self.origin_for(region)

    @staticmethod
    def link_headers(content_type: str) -> dict[str, str]:
        """The headers of an upload link's PUT: no Authorization, no X-Org-ID."""
        return {"Accept": "application/json", "User-Agent": f"sandscale-sdk-python/{VERSION}", "Content-Type": content_type}

    def put_link(self, path: str, data: bytes, *, content_type: str, region: Optional[str] = None, timeout: Optional[float] = None) -> Any:
        """Fills an upload link with one PUT and no credential (never retried here). The path
        carries the token: it never appears in an error."""
        url = f"{self.link_origin(self.region_of(region))}{path}"
        try:
            resp = self._http.request("PUT", url, headers=self.link_headers(content_type), content=data, timeout=timeout or self._timeout)
        except httpx.TimeoutException:
            raise APIConnectionError(f"PUT {redact_link_token(path)} timed out") from None
        except httpx.TransportError as e:
            raise APIConnectionError(f"PUT {redact_link_token(path)} failed: {type(e).__name__}") from None
        if resp.status_code >= 400:
            raise parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)
        return resp.json() if resp.content else None

    def _headers(self, accept: str) -> dict[str, str]:
        headers = {
            "Authorization": self._authorization(),
            "Accept": accept,
            "User-Agent": f"sandscale-sdk-python/{VERSION}",
        }
        if self.org_id:
            headers["X-Org-ID"] = self.org_id
        return headers

    def _call(
        self,
        method: str,
        path: str,
        *,
        region: Optional[str],
        query: Optional[Mapping[str, Any]],
        json_body: Any,
        timeout: Optional[float],
        idempotency_key: Optional[str] = None,
        elevation: Optional[str] = None,
        raw_body: Any = None,
        approval_id: Optional[str] = None,
        accept: str = "application/json",
        content_type: str = "application/octet-stream",
    ) -> httpx.Response:
        origin = self.origin_for(self.region_of(region))
        url = f"{origin}{path}"
        params = {k: v for k, v in (query or {}).items() if v is not None}
        self._forward_params(self.region_of(region), path, params)
        headers = self._headers(accept)
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if approval_id:
            headers["X-Keystone-Approval"] = approval_id
        if elevation:
            # The person's re-verification of this exact request.
            headers["X-Keystone-Elevation"] = elevation
        content: Any = None
        if json_body is not None:
            headers["Content-Type"] = "application/json"
            content = json.dumps(json_body).encode()
        elif raw_body is not None:
            headers["Content-Type"] = content_type
            content = raw_body
        # A write with an idempotency key is retried like a read: the server runs it once.
        retries = self._max_retries if method in _SAFE_METHODS or idempotency_key else 0
        attempt = 0
        followed = False
        while True:
            error: SandscaleError
            try:
                resp = self._send(method, url, headers, content, timeout, params)
                if resp.status_code == 202:
                    # The agent permission gate held the call for its person: nothing ran.
                    pending = approval_pending(resp.text)
                    if pending is not None:
                        raise pending
                if resp.status_code < 400:
                    return resp
                error = parse_error(resp.status_code, resp.reason_phrase, resp.text, resp.headers)
                # A call that named no region, answered 421 wrong_region with the home region's API:
                # sent there once (a 421 was not processed, so even a write is safe to resend) and
                # remembered. A call that named a region keeps the error: never moved silently.
                if resp.status_code == 421 and error.code == "wrong_region" and self.region_of(region) is None and not followed:
                    home = self._home_origin(error.region_url)
                    if home is not None and home != origin:
                        followed = True
                        self._home = origin = home
                        url = f"{origin}{path}"
                        continue
                if resp.status_code not in _RETRY_STATUSES or not _retryable(error):
                    raise error
            except APIConnectionError as e:
                error = e
            if attempt >= retries:
                raise error
            if error.retry_after > 0:
                wait = min(error.retry_after, _MAX_RETRY_AFTER)
            else:
                wait = random.uniform(0, min(_MAX_BACKOFF, 0.5 * 2**attempt))
            self.sleep(wait)
            attempt += 1

    def _send(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        content: Any,
        timeout: Optional[float],
        params: Optional[Mapping[str, Any]] = None,
    ) -> httpx.Response:
        try:
            return self._http.request(
                method, url, headers=headers, content=content, params=params, timeout=timeout or self._timeout
            )
        except httpx.TimeoutException as e:
            raise APIConnectionError(f"{method} {redact_link_token(urlsplit(url).path)} timed out") from e
        except httpx.TransportError as e:
            raise APIConnectionError(f"{method} {redact_link_token(urlsplit(url).path)} failed: {type(e).__name__}") from e


_LINK_TOKEN = re.compile(r"(/api/v1/sandbox/(?:upload|file)-links/)[^/?]+")


def redact_link_token(path: str) -> str:
    """A path with an upload or download link's token replaced, for messages: the token is a credential."""
    return _LINK_TOKEN.sub(r"\1<token>", path)


def _retryable(error: SandscaleError) -> bool:
    """A kill switch, an entitlement or a region refusal never changes by retrying."""
    return not isinstance(error, (KillSwitchError, EntitlementError, RegionError))


def seg(value: str) -> str:
    """One path segment, escaped."""
    from urllib.parse import quote

    if not value:
        raise ConfigurationError("an id is empty")
    return quote(value, safe="")


def _https_origin(url: Any) -> Optional[str]:
    """``https://host[:port]`` of an https URL without user info; None for anything else."""
    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        return None
    return f"https://{parts.hostname}" + (f":{port}" if port else "")


def _unknown_region(region: str, names: list[str]) -> RegionError:
    """The error for a region that does not exist, naming the regions there are."""
    listed = ", ".join(names) or "none"
    return RegionError(
        0, "unknown_region", f"{region} is not a region: the regions are {listed}. Nothing was done; name one of them, or leave region out."
    )
