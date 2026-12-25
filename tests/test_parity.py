# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The parity surface: sandbox administration, object storage, compute and account services."""

from __future__ import annotations

import hashlib
import hmac
import time
from datetime import datetime, timezone
from typing import Any, Iterator

import pytest

from sandscale import (
    CreatedAccessKey,
    DefaultRetention,
    EntitlementError,
    LifecycleRule,
    LimitExceededError,
    NoncurrentVersionExpiration,
    NotFoundError,
    PermissionDeniedError,
    PrivateService,
    SandboxWakingError,
    ImageUpdatingError,
    Sandscale,
    ServerError,
    ServiceUnavailableError,
    verify_webhook_signature,
)

from .mock_server import MockServer, error_body

ORG = "org-1"


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    yield server
    server.stop()


@pytest.fixture()
def c(api: MockServer) -> Iterator[Sandscale]:
    client = Sandscale(api_key="ssk_test", base_url=api.url, org_id=ORG, region="us", region_urls={"us": api.url})
    client.transport.sleep = lambda _s: None
    yield client
    client.close()


def binary(_req: Any, reply: Any) -> None:
    h = reply._h
    h.send_response(200)
    h.send_header("Content-Type", "application/octet-stream")
    h.send_header("Content-Length", "3")
    h.end_headers()
    h.wfile.write(b"\x00\x01\x02")


def last(api: MockServer) -> Any:
    return api.requests[-1]


# --- sandboxes ------------------------------------------------------------------------------


def test_create_sends_network_image_runtime_environment(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb", "status": "starting"})
    c.sandboxes.create(network="allowlist", image="reg/x@sha256:abc", runtime="firecracker", environment_id="env-1")
    assert last(api).json() == {"network": "allowlist", "image": "reg/x@sha256:abc", "runtime": "firecracker", "environment_id": "env-1"}


def test_ports_and_preview_links(api: MockServer, c: Sandscale) -> None:
    expo = {"id": "e1", "instance_id": "sb", "port": 8080, "protocol": "tcp", "status": "open", "created_by": "u",
            "expires_at": "2026-11-18T01:00:00Z", "connect_path": "/p", "subprotocol": "keystone-port-forward.v1"}
    api.json("POST", "/api/v1/sandbox/instances/{}/ports", 201, expo)
    api.json("GET", "/api/v1/sandbox/instances/{}/ports", 200, {"ports": [expo]})
    api.json("DELETE", "/api/v1/sandbox/instances/{}/ports/{}", 204)
    link = {"id": "l1", "instance_id": "sb", "exposure_id": "e1", "port": 8080, "visibility": "team", "url": "https://x.preview.test/", "status": "active"}
    api.json("POST", "/api/v1/sandbox/instances/{}/ports/{}/preview-links", 201, link)
    api.json("GET", "/api/v1/sandbox/instances/{}/preview-links", 200, {"preview_links": [link]})
    api.json("DELETE", "/api/v1/sandbox/instances/{}/preview-links/{}", 204)

    e = c.sandboxes.expose_port("sb", 8080, ttl_seconds=600)
    assert last(api).json() == {"port": 8080, "ttl_seconds": 600}
    assert (e.id, e.port, e.connect_path, e.region) == ("e1", 8080, "/p", "us")
    assert e.expires_at == datetime(2026, 11, 18, 1, tzinfo=timezone.utc)
    assert [p.id for p in c.sandboxes.list_ports("sb")] == ["e1"]
    c.sandboxes.close_port("sb", 8080)
    assert last(api).path == "/api/v1/sandbox/instances/sb/ports/8080" and last(api).method == "DELETE"
    pl = c.sandboxes.create_preview_link("sb", 8080, visibility="team", ttl_seconds=300)
    assert last(api).path == "/api/v1/sandbox/instances/sb/ports/8080/preview-links"
    assert last(api).json() == {"visibility": "team", "ttl_seconds": 300}
    assert pl.url == "https://x.preview.test/" and pl.visibility == "team"
    assert [x.id for x in c.sandboxes.list_preview_links("sb")] == ["l1"]
    c.sandboxes.revoke_preview_link("sb", "l1")
    assert last(api).path == "/api/v1/sandbox/instances/sb/preview-links/l1"


def test_public_preview(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/instances/{}/preview-links", 200, {"preview_links": [], "visibilities": ["team"],
             "public": {"available": False, "code": "public_preview_desktop_or_terminal", "reason": "desktop", "reserved_ports": [22, 5900]}})
    api.json("GET", "/api/v1/sandbox/policy/public-preview", 200, {"public_links": False, "available": False, "code": "public_preview_off", "reserved_ports": [22]})
    api.json("PUT", "/api/v1/sandbox/policy/public-preview", 200, {"public_links": True, "available": True, "reserved_ports": [22], "updated_at": "2026-12-20T00:00:00Z"})
    st = c.sandboxes.public_preview_status("sb")
    assert (st.available, st.code, st.reserved_ports) == (False, "public_preview_desktop_or_terminal", [22, 5900])
    pol = c.sandboxes.public_preview_policy()
    assert (pol.public_links, pol.available, pol.code) == (False, False, "public_preview_off")
    on = c.sandboxes.set_public_preview(True)
    assert last(api).json() == {"public_links": True}
    assert on.public_links and on.available and on.updated_at is not None


def test_ssh(api: MockServer, c: Sandscale) -> None:
    info = {"host": "h", "user": "sandbox", "known_hosts": "h ssh-ed25519 AAA", "host_key_sha256": "SHA256:x",
            "certificate_path": "/c", "connect_path": "/s", "subprotocol": "keystone-ssh.v1", "cert_ttl_seconds": 600}
    api.json("GET", "/api/v1/sandbox/instances/{}/ssh", 200, info)
    api.json("POST", "/api/v1/sandbox/instances/{}/ssh/certificate", 200, {**info, "certificate": "ssh-ed25519-cert-v01@openssh.com AAA", "serial": "7", "key_id": "u:sb:7", "valid_before": "2026-11-18T00:10:00Z"})
    i = c.sandboxes.ssh_info("sb")
    assert (i.host, i.cert_ttl_seconds, i.host_key_sha256) == ("h", 600, "SHA256:x")
    cert = c.sandboxes.ssh_certificate("sb", "ssh-ed25519 AAAA")
    assert last(api).json() == {"public_key": "ssh-ed25519 AAAA"}
    assert (cert.serial, cert.key_id, cert.known_hosts) == ("7", "u:sb:7", "h ssh-ed25519 AAA")
    assert cert.valid_before is not None


# --- snapshots, templates, policy ---------------------------------------------------------


def test_org_snapshots(api: MockServer, c: Sandscale) -> None:
    snap = {"id": "s1", "instance_id": "sb", "status": "ready", "label": "x", "size_bytes": 5}
    api.json("GET", "/api/v1/sandbox/snapshots", 200, {"snapshots": [snap], "usage": {"count": 1, "bytes": 5}})
    api.json("GET", "/api/v1/sandbox/snapshots/{}", 200, snap)
    api.json("DELETE", "/api/v1/sandbox/snapshots/{}", 204)
    res = c.snapshots.list(limit=10)
    assert last(api).query == {"limit": "10"}
    assert [s.id for s in res.data] == ["s1"] and (res.usage.count, res.usage.bytes) == (1, 5)
    assert c.snapshots.get("s1").size_bytes == 5
    c.snapshots.delete("s1")
    assert last(api).method == "DELETE"


def test_templates(api: MockServer, c: Sandscale) -> None:
    t = {"id": "t1", "name": "py", "version": "0.1.0", "status": "ready", "disk_size_mb": 2048, "mem_size_mb": 512, "cpu_count": 1}
    api.json("POST", "/api/v1/sandbox/templates", 201, t)
    api.json("GET", "/api/v1/sandbox/templates", 200, {"data": [t], "has_more": False})
    api.json("GET", "/api/v1/sandbox/templates/{}", 200, t)
    api.json("DELETE", "/api/v1/sandbox/templates/{}", 204)
    api.json("GET", "/api/v1/sandbox/templates/{}/build-status", 200, {"status": "building", "progress_percent": 50})
    made = c.templates.create(name="py", image="r/x@sha256:1", disk_mb=2048, memory_mb=512, cpu_count=1)
    assert last(api).json() == {"name": "py", "image": "r/x@sha256:1", "disk_size_mb": 2048, "mem_size_mb": 512, "cpu_count": 1}
    assert made.mem_size_mb == 512
    assert [x.id for x in c.templates.list().data] == ["t1"]
    assert c.templates.get("t1").name == "py"
    c.templates.delete("t1")
    st = c.templates.build_status("t1")
    assert (st.status, st.progress_percent) == ("building", 50)


def test_builtin_templates_and_sandbox_template(api: MockServer, c: Sandscale) -> None:
    api.json(
        "GET",
        "/api/v1/sandbox/templates",
        200,
        {"data": [], "has_more": False, "builtin": [
            {"id": "builtin:base", "name": "base", "description": "Python and Node", "startable": True},
            {"id": "builtin:go", "name": "go", "image": "sandscale-go@sha256:1", "description": "Go", "startable": False, "reason": "not here"},
        ]},
    )
    api.json("GET", "/api/v1/sandbox/instances/{}", 200, {"id": "sb-1", "status": "running", "template": "builtin:go", "image": "sandscale-go@sha256:1"})
    got = c.templates.list().data
    assert [(t.id, t.builtin, t.startable, t.status) for t in got] == [
        ("builtin:base", True, True, "ready"), ("builtin:go", True, False, "unavailable")]
    assert (got[1].image, got[1].reason, got[1].description) == ("sandscale-go@sha256:1", "not here", "Go")
    sb = c.sandboxes.get("sb-1")
    assert (sb.template, sb.image) == ("builtin:go", "sandscale-go@sha256:1")


def test_policy(api: MockServer, c: Sandscale) -> None:
    pol = {"max_concurrent": 5, "max_exec_time_sec": 60, "max_mem_mb": 1024, "max_cpu": 2, "max_disk_mb": None,
           "egress_allowlist": ["pypi.org"], "allowed_providers": [], "egress_presets": ["npm"], "hibernation": "default"}
    api.json("GET", "/api/v1/sandbox/policy", 200, pol)
    api.json("PUT", "/api/v1/sandbox/policy", 200, pol)
    got = c.policy.get()
    assert (got.max_exec_time_seconds, got.max_memory_mb, got.max_disk_mb) == (60, 1024, None)
    assert got.egress_allowlist == ["pypi.org"] and got.egress_presets == ["npm"] and got.hibernation == "default"
    c.policy.set(max_exec_time_seconds=120, max_memory_mb=2048, egress_allowlist=["a.test"], egress_presets=[])
    assert last(api).json() == {"max_exec_time_sec": 120, "max_mem_mb": 2048, "egress_allowlist": ["a.test"], "egress_presets": []}
    c.policy.set(hibernation="off")
    assert last(api).json() == {"hibernation": "off"}


# --- private networks ------------------------------------------------------------------------


def test_private_networks(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 201, {"id": "sb", "status": "running"})
    api.json("POST", "/api/v1/sandbox/instances/{}/fork", 200, {"id": "f", "status": "done", "started": 1, "children": []})
    api.json("POST", "/api/v1/sandbox/instances/{}/private-network", 200, {"sandbox_id": "sb", "network_id": "u:me", "scope": "own_boxes", "joined_at": "2026-12-01T00:00:00Z"})
    api.json("DELETE", "/api/v1/sandbox/instances/{}/private-network", 200, {"sandbox_id": "sb"})
    api.json("GET", "/api/v1/sandbox/instances/{}/services", 200, {"sandbox_id": "sb", "services": [], "reaches": [{"names": ["db.me.internal"], "address": "127.77.0.1", "port": 5432, "sandbox_id": "sb2"}]})
    api.json("PUT", "/api/v1/sandbox/instances/{}/services", 200, {"sandbox_id": "sb", "services": [{"name": "api", "port": 8080}], "reaches": []})
    member = {"sandbox_id": "sb", "status": "running", "services": [{"name": "db", "port": 5432}], "bytes_in_today": 2048, "bytes_out_today": 10}
    api.json("GET", "/api/v1/sandbox/private-networks", 200, {"organization_killed": False, "networks": [{"network_id": "u:me", "scope": "own_boxes", "killed": False, "members": [member]}]})
    api.json("GET", "/api/v1/sandbox/private-networks/{}", 200, {"network_id": "u:me", "scope": "own_boxes", "killed": True, "members": []})
    for method in ("POST", "DELETE"):
        api.json(method, "/api/v1/sandbox/private-networks/{}/kill", 200, {})
        api.json(method, "/api/v1/sandbox/private-networks:kill-all", 200, {})
    pol = {"mode": "own_boxes", "wider_peers": False, "projects": {"p1": "off"}, "plan_scope": "own_boxes", "available": True}
    api.json("GET", "/api/v1/sandbox/policy/private-network", 200, pol)
    api.json("PUT", "/api/v1/sandbox/policy/private-network", 200, pol)

    c.sandboxes.create(private_network=True, services=[PrivateService(name="db", port=5432), {"name": "api", "port": 8080}])
    assert last(api).json() == {"private_network": True, "services": [{"name": "db", "port": 5432}, {"name": "api", "port": 8080}]}
    c.sandboxes.fork("sb", 2, private_network=False)
    assert last(api).json() == {"count": 2, "private_network": False}
    m = c.sandboxes.join_private_network("sb")
    assert (m.network_id, m.scope, m.joined_at is not None) == ("u:me", "own_boxes", True)
    assert c.sandboxes.leave_private_network("sb").network_id is None
    reach = c.sandboxes.services("sb").reaches[0]
    assert (reach.names, reach.address, reach.port, reach.sandbox_id) == (["db.me.internal"], "127.77.0.1", 5432, "sb2")
    got = c.sandboxes.set_services("sb", [{"name": "api", "port": 8080}])
    assert last(api).json() == {"services": [{"name": "api", "port": 8080}]} and got.services == [PrivateService(name="api", port=8080)]
    nets = c.private_networks.list()
    assert nets.networks[0].members[0].bytes_in_today == 2048 and nets.networks[0].members[0].services[0].name == "db"
    assert c.private_networks.get("u:me").killed
    c.private_networks.kill("u:me", reason="incident")
    assert last(api).json() == {"reason": "incident"}
    c.private_networks.lift("u:me")
    c.private_networks.kill_all()
    c.private_networks.lift_all()
    assert c.private_networks.get_policy().plan_scope == "own_boxes"
    p = c.private_networks.set_policy("own_boxes", projects={"p1": "off"})
    assert last(api).json() == {"mode": "own_boxes", "wider_peers": False, "projects": {"p1": "off"}} and p.projects == {"p1": "off"}


# --- webhooks --------------------------------------------------------------------------------


NOW = 1_800_000_000.0


def v1(body: bytes, secret: str, t: int = int(NOW)) -> str:
    return "v1=" + hmac.new(secret.encode(), str(t).encode() + b"." + body, hashlib.sha256).hexdigest()


def sign(body: bytes, secret: str) -> str:
    return f"t={int(NOW)},{v1(body, secret)}"


def test_webhooks_and_secret_is_hidden(api: MockServer, c: Sandscale) -> None:
    wh = {"id": "w1", "url": "https://h.test/x", "events": ["run.completed"], "active": True}
    api.json("POST", "/api/v1/sandbox/webhooks", 201, {**wh, "secret": "whsec_supersecret", "secret_shown_once": True})
    api.json("GET", "/api/v1/sandbox/webhooks", 200, {"webhooks": [{**wh, "secret": "********"}]})
    api.json("DELETE", "/api/v1/sandbox/webhooks/{}", 204)
    created = c.webhooks.create(url="https://h.test/x", events=["run.completed"])
    assert last(api).json() == {"url": "https://h.test/x", "events": ["run.completed"]}
    assert created.secret == "whsec_supersecret"
    assert "supersecret" not in repr(created) and "supersecret" not in str(created.raw)
    assert "secret" not in created.raw
    listed = c.webhooks.list()
    assert [w.id for w in listed] == ["w1"] and not hasattr(listed[0], "secret")
    c.webhooks.delete("w1")
    assert last(api).path == "/api/v1/sandbox/webhooks/w1"


def test_verify_webhook_signature() -> None:
    body = b'{"id":"d1","type":"sandbox.created"}'
    good = sign(body, "s3cret")
    assert verify_webhook_signature(good, body, "s3cret", now=NOW)
    assert verify_webhook_signature(good, body.decode(), "s3cret", now=NOW)
    # during a rotation's overlap the header carries a second v1; either secret verifies
    both = f"t={int(NOW)},{v1(body, 'new')},{v1(body, 'old')}"
    assert verify_webhook_signature(both, body, "old", now=NOW) and verify_webhook_signature(both, body, "new", now=NOW)
    assert not verify_webhook_signature(good, body + b" ", "s3cret", now=NOW)  # tampered body
    assert not verify_webhook_signature(good, body, "other", now=NOW)  # wrong secret
    assert not verify_webhook_signature(good, body, "s3cret", now=NOW + 301)  # stale
    assert not verify_webhook_signature(good, body, "s3cret", now=NOW - 301)  # from the future
    assert not verify_webhook_signature(f"t={int(NOW) - 1000},{v1(body, 's3cret')}", body, "s3cret", now=NOW)  # replayed timestamp
    assert not verify_webhook_signature("sha256=abcd", body, "s3cret", now=NOW)  # the old format
    assert not verify_webhook_signature(f"t={int(NOW)},v1=zz", body, "s3cret", now=NOW)
    assert not verify_webhook_signature(v1(body, "s3cret"), body, "s3cret", now=NOW)  # no timestamp
    assert not verify_webhook_signature("", body, "s3cret", now=NOW)
    assert not verify_webhook_signature(None, body, "s3cret", now=NOW)
    assert not verify_webhook_signature(good, body, "", now=NOW)


def test_rotate_test_deliveries_redeliver_and_event_types(api: MockServer, c: Sandscale) -> None:
    wh = {"id": "w1", "url": "https://h.test/x", "events": ["sandbox.created"], "active": True}
    d = {"id": "d1", "webhook_id": "w1", "event_id": "e1", "event_type": "sandbox.created", "status": "delivered", "attempts": 1, "max_attempts": 8, "response_status": 200}
    api.json("GET", "/api/v1/sandbox/webhooks/{}", 200, {**wh, "secret_version": 1, "lease_lead_seconds": 900})
    api.json("POST", "/api/v1/sandbox/webhooks/{}/rotate-secret", 200, {**wh, "secret_version": 2, "secret": "whsec_two", "secret_shown_once": True})
    api.json("POST", "/api/v1/sandbox/webhooks/{}/test", 202, {**d, "status": "pending"})
    api.json("GET", "/api/v1/sandbox/webhooks/{}/deliveries", 200, {"deliveries": [d], "next_before": "2026-11-18T00:00:00Z"})
    api.json("POST", "/api/v1/sandbox/webhooks/{}/deliveries/{}/redeliver", 202, {**d, "id": "d2", "redelivery_of": "d1", "status": "pending"})
    api.json("GET", "/api/v1/sandbox/webhooks/event-types", 200, {"event_types": [{"type": "sandbox.created"}]})
    got = c.webhooks.get("w1")
    assert got.secret_version == 1 and got.lease_lead_seconds == 900
    rotated = c.webhooks.rotate_secret("w1", overlap_seconds=60)
    assert last(api).json() == {"overlap_seconds": 60}
    assert rotated.secret == "whsec_two" and "whsec_two" not in repr(rotated) and rotated.secret_version == 2
    assert c.webhooks.test("w1").status == "pending"
    items, nxt = c.webhooks.list_deliveries("w1", limit=5)
    assert items[0].event_type == "sandbox.created" and items[0].response_status == 200 and nxt == "2026-11-18T00:00:00Z"
    assert c.webhooks.redeliver("w1", "d1").redelivery_of == "d1"
    assert len(c.webhooks.event_types()) == 1


def test_verify_is_on_the_service(c: Sandscale) -> None:
    body = b"{}"
    assert c.webhooks.verify(sign(body, "k"), body, "k", now=NOW)


# --- traces ----------------------------------------------------------------------------------


TID = "4bf92f3577b34da6a3ce929d0e0e4736"


def test_run_batch(api: MockServer, c: Sandscale) -> None:
    res = {
        "batch_id": "b1", "instance_id": "sb", "finished": True, "parallel": 2, "total": 2, "succeeded": 1, "failed": 1,
        "not_started": 0, "running": 0, "queued": 0,
        "results": [
            {"index": 0, "name": "a", "run_id": "r0", "status": "completed", "finished": True, "exit_code": 0, "stdout": "ok", "stderr": ""},
            {"index": 1, "run_id": "r1", "status": "failed", "finished": True, "exit_code": 1, "stdout": "", "stderr": "boom", "stderr_truncated": True},
        ],
        "notices": [{"id": "n", "kind": "batch_output_tail", "severity": "info", "message": "tail"}],
    }
    api.json("POST", "/api/v1/sandbox/instances/{}/exec/batch", 200, res)
    b = c.sandboxes.run_batch("sb", [{"name": "a", "command": ["go", "test", "./a"]}, "go test ./b"], max_parallel=2, fail_fast=True, tail_bytes=64, timeout=120)
    sent = last(api).json()
    assert (sent["max_parallel"], sent["fail_fast"], sent["tail_bytes"], sent["timeout_sec"]) == (2, True, 64, 120)
    assert sent["commands"][0] == {"name": "a", "command": ["go", "test", "./a"]}
    assert sent["commands"][1]["command"][-1] == "go test ./b"
    assert "wait" not in sent
    assert (b.batch_id, b.failed, b.results[0].exit_code, b.results[1].stderr, b.results[1].stderr_truncated) == ("b1", 1, 0, "boom", True)
    assert b.notices[0].kind == "batch_output_tail"

    api.json("GET", "/api/v1/sandbox/instances/{}/exec/batch/{}", 200, {"batch_id": "b1", "finished": False, "results": [{"index": 0, "run_id": "r0", "status": "queued"}]})
    b = c.sandboxes.batch("sb", "b1", wait=20, tail_bytes=10)
    assert last(api).query["wait"] == "20" and last(api).query["tail_bytes"] == "10"
    assert not b.finished and b.results[0].exit_code is None


def test_sandbox_activity(api: MockServer, c: Sandscale) -> None:
    api.json(
        "GET",
        "/api/v1/sandbox/activity",
        200,
        {"from": "2025-11-24", "to": "2026-11-23", "total": 5, "days": [{"date": "2026-11-20", "count": 2}, {"date": "2026-11-23", "count": 3}]},
    )
    a = c.sandboxes.activity(days=30)
    assert last(api).query["days"] == "30"
    assert (a.from_, a.to, a.total) == ("2025-11-24", "2026-11-23", 5)
    assert [(d.date, d.count) for d in a.days] == [("2026-11-20", 2), ("2026-11-23", 3)]


COMPUTE_ACTIVITY = {
    "from": "2026-12-01",
    "to": "2026-12-24",
    "scope": "organization",
    "scopes": ["me", "organization"],
    "kinds": [{"kind": "sandbox_command", "group": "sandboxes", "label": "sandbox commands"}],
    "groups": [
        {
            "id": "all",
            "label": "All",
            "total": 5,
            "vcpu_hours": 1.5,
            "headline": "5 compute actions in the last 24 days, by everyone",
            "busiest": {"date": "2026-12-20", "count": 3, "text": "3 actions on Dec 20"},
            "days": [{"date": "2026-12-20", "count": 3, "kinds": {"sandbox_command": 3}, "vcpu_hours": 1.25, "summary": "3 sandbox commands, 1.3 vCPU-hours"}],
        },
        {"id": "workspaces", "label": "Workspaces", "total": 0, "vcpu_hours": 0, "headline": "none", "days": []},
    ],
}


def test_sandbox_compute_activity(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/compute-activity", 200, COMPUTE_ACTIVITY)
    a = c.sandboxes.compute_activity(days=24, scope="organization")
    q = last(api).query
    assert q["days"] == "24" and q["scope"] == "organization"
    assert (a.from_, a.to, a.scope, a.scopes) == ("2026-12-01", "2026-12-24", "organization", ["me", "organization"])
    assert [(k.kind, k.group, k.label) for k in a.kinds] == [("sandbox_command", "sandboxes", "sandbox commands")]
    g = a.groups[0]
    assert (g.id, g.total, g.vcpu_hours, g.busiest) == ("all", 5, 1.5, {"date": "2026-12-20", "count": 3, "text": "3 actions on Dec 20"})
    d = g.days[0]
    assert (d.date, d.count, d.kinds, d.vcpu_hours, d.summary) == ("2026-12-20", 3, {"sandbox_command": 3}, 1.25, "3 sandbox commands, 1.3 vCPU-hours")
    assert a.groups[1].busiest is None and a.groups[1].days == []


def test_sandbox_compute_activity_defaults_leave_the_query_out(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/compute-activity", 200, {**COMPUTE_ACTIVITY, "scope": "me", "scopes": ["me"]})
    a = c.sandboxes.compute_activity()
    assert "days" not in last(api).query and "scope" not in last(api).query
    assert a.scope == "me"


def test_sandbox_compute_activity_organization_refused_for_a_member(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/compute-activity", 403, error_body("forbidden", "The organization's compute activity is for its Owners and Administrators."))
    with pytest.raises(PermissionDeniedError) as e:
        c.sandboxes.compute_activity(scope="organization")
    assert e.value.code == "forbidden" and e.value.status == 403


def test_sandbox_network_hosts(api: MockServer, c: Sandscale) -> None:
    api.json(
        "POST",
        "/api/v1/sandbox/instances/{}/network/hosts",
        200,
        {"added": ["huggingface.co"], "already_in_force": ["registry.npmjs.org"], "applied": True,
         "refused": [{"host": "10.0.0.1", "code": "host_invalid", "reason": "an IP address"}]},
    )
    r = c.sandboxes.add_hosts("sb", ["huggingface.co", "registry.npmjs.org", "10.0.0.1"])
    assert api.requests[0].json() == {"hosts": ["huggingface.co", "registry.npmjs.org", "10.0.0.1"]}
    assert r["added"] == ["huggingface.co"] and r["refused"][0]["code"] == "host_invalid"
    api.json("GET", "/api/v1/sandbox/instances/{}/network", 200, {"sandbox_id": "sb", "mode": "allowlist", "added": []})
    assert c.sandboxes.network("sb")["mode"] == "allowlist"
    api.json("DELETE", "/api/v1/sandbox/instances/{}/network/hosts/{}", 204)
    c.sandboxes.remove_host("sb", "huggingface.co")
    assert last(api).path == "/api/v1/sandbox/instances/sb/network/hosts/huggingface.co"


def test_traces(api: MockServer, c: Sandscale) -> None:
    summary = {"trace_id": TID, "start_time": "2026-11-18T00:00:00Z", "end_time": "2026-11-18T00:00:02Z", "duration_ms": 2000,
               "spans": 2, "errors": 0, "sandboxes": ["sb"], "vcpu_hours": 0.5, "usd": 0.01, "status": "ok"}
    span = {"trace_id": TID, "span_id": "s1", "kind": "command", "name": "ls", "status": "ok", "duration_ms": 5, "audit_entry_id": "a1",
            "command": {"run_id": "r", "argv": ["ls"], "exit_code": 0, "output_bytes": 3}, "files": [{"path": "/workspace/a", "sha256": "ab", "size_bytes": 1}],
            "box": {"sandbox_id": "sb", "vcpu": 1, "memory_mb": 512}, "cost": {"vcpu_hours": 0.1, "usd": 0.002}, "dlp_rules": ["k"]}
    api.json("GET", "/api/v1/sandbox/traces", 200, {"data": [summary], "has_more": False})
    api.json("GET", "/api/v1/sandbox/traces/{}", 200, {**summary, "span_list": [span], "hidden_spans": 1, "events": [{"id": "e", "source": "s", "type": "t", "severity": "info"}]})
    export = {"enabled": True, "protocol": "otlp_http", "endpoint": "https://otel.test", "header_names": ["DD-API-KEY"], "state": "active", "exported_spans": 9}
    api.json("GET", "/api/v1/sandbox/trace-export", 200, export)
    api.json("PUT", "/api/v1/sandbox/trace-export", 200, export)
    api.json("DELETE", "/api/v1/sandbox/trace-export", 204)
    api.json("POST", "/api/v1/sandbox/trace-export/test", 200, {"ok": False, "error": "endpoint_rejected"})
    res = c.traces.list(sandbox_id="sb", from_=datetime(2026, 11, 17, tzinfo=timezone.utc), limit=5)
    assert last(api).query["sandbox_id"] == "sb" and last(api).query["limit"] == "5" and last(api).query["from"].startswith("2026-11-17")
    assert res.data[0].trace_id == TID and res.data[0].vcpu_hours == 0.5
    tr = c.traces.get(TID)
    assert tr.hidden_spans == 1 and tr.span_list[0].command is not None and tr.span_list[0].command.argv == ["ls"]
    assert tr.span_list[0].cost.usd == 0.002 and tr.span_list[0].box.vcpu == 1 and tr.span_list[0].files[0].sha256 == "ab" and tr.events[0].source == "s"
    ex = c.traces.get_export()
    assert ex.header_names == ["DD-API-KEY"] and ex.exported_spans == 9
    c.traces.set_export(protocol="otlp_http", endpoint="https://otel.test", headers={"DD-API-KEY": "k"}, enabled=True)
    assert last(api).json() == {"protocol": "otlp_http", "endpoint": "https://otel.test", "headers": {"DD-API-KEY": "k"}, "enabled": True}
    c.traces.delete_export()
    test = c.traces.test_export()
    assert test.ok is False and test.error == "endpoint_rejected"


# --- objects ---------------------------------------------------------------------------------


BUCKET = {"Name": "b1", "Region": "us1", "Versioning": "Enabled", "ObjectLock": False, "Encryption": "sse", "Tags": {"a": "b"},
          "HasPolicy": False, "CreatedAt": "2026-11-18T00:00:00Z", "Endpoints": {"PathStyle": "https://o.test/b1", "SigningRegion": "us1"}}


def test_buckets(api: MockServer, c: Sandscale) -> None:
    for action in ("CreateBucket", "DescribeBucket", "UpdateBucket"):
        api.json("POST", f"/api/v1/svc/objects/{action}", 200, BUCKET)
    api.json("POST", "/api/v1/svc/objects/ListBuckets", 200, {"Buckets": [BUCKET], "NextToken": "n"})
    api.json("POST", "/api/v1/svc/objects/DeleteBucket", 200, {})
    b = c.objects.create_bucket("b1", versioning="Enabled", object_lock=True, default_retention=DefaultRetention("GOVERNANCE", 7), tags={"a": "b"}, client_token="tok")
    assert last(api).path == "/api/v1/svc/objects/CreateBucket"
    assert last(api).json() == {"Name": "b1", "Versioning": "Enabled", "ObjectLock": True, "DefaultRetention": {"Mode": "GOVERNANCE", "Days": 7}, "Tags": {"a": "b"}, "ClientToken": "tok"}
    assert (b.name, b.versioning, b.tags, b.endpoints.path_style, b.endpoints.signing_region) == ("b1", "Enabled", {"a": "b"}, "https://o.test/b1", "us1")
    lst = c.objects.list_buckets(max_results=5)
    assert last(api).json() == {"MaxResults": 5} and lst.next_token == "n" and lst.buckets[0].name == "b1"
    assert c.objects.get_bucket("b1").name == "b1" and last(api).json() == {"Name": "b1"}
    c.objects.update_bucket("b1", presign=True, clear_default_retention=True)
    assert last(api).json() == {"Name": "b1", "ClearDefaultRetention": True, "Presign": True}
    c.objects.delete_bucket("b1")
    assert last(api).path == "/api/v1/svc/objects/DeleteBucket"


def test_lifecycle_and_policy(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/svc/objects/PutBucketLifecycle", 200, {})
    api.json("POST", "/api/v1/svc/objects/GetBucketLifecycle", 200, {"Rules": [{"ID": "r", "Status": "Enabled", "Prefix": "tmp/", "Expiration": {"Days": 3}}]})
    api.json("POST", "/api/v1/svc/objects/DeleteBucketLifecycle", 200, {})
    api.json("POST", "/api/v1/svc/objects/PutBucketPolicy", 200, {})
    api.json("POST", "/api/v1/svc/objects/GetBucketPolicy", 200, {"Policy": "{}"})
    api.json("POST", "/api/v1/svc/objects/DeleteBucketPolicy", 200, {})
    c.objects.put_lifecycle("b1", [LifecycleRule(id="r", prefix="tmp/", expiration_days=3, noncurrent_version_expiration=NoncurrentVersionExpiration(1), abort_incomplete_multipart_upload_days=2)])
    assert last(api).json() == {"Name": "b1", "Rules": [{"ID": "r", "Status": "Enabled", "Prefix": "tmp/", "Expiration": {"Days": 3},
                                                          "NoncurrentVersionExpiration": {"NoncurrentDays": 1}, "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 2}}]}
    rules = c.objects.get_lifecycle("b1")
    assert rules[0].expiration_days == 3 and rules[0].prefix == "tmp/"
    c.objects.delete_lifecycle("b1")
    c.objects.put_policy("b1", {"Version": "1"})
    assert last(api).json() == {"Name": "b1", "Policy": '{"Version": "1"}'}
    c.objects.put_policy("b1", "{}")
    assert last(api).json()["Policy"] == "{}"
    assert c.objects.get_policy("b1") == "{}"
    c.objects.delete_policy("b1")
    assert last(api).path == "/api/v1/svc/objects/DeleteBucketPolicy"


def test_access_keys_secret_returned_once_and_never_in_repr(api: MockServer, c: Sandscale) -> None:
    key = {"AccessKeyId": "AK1", "Principal": "p", "Description": "ci", "Status": "Active", "Permissions": ["read"], "Buckets": ["b1"], "Prefixes": [], "CIDRs": []}
    api.json("POST", "/api/v1/svc/objects/CreateAccessKey", 200, {"AccessKey": key, "SecretAccessKey": "SECRET-VALUE-123", "Ready": True})
    api.json("POST", "/api/v1/svc/objects/ListAccessKeys", 200, {"AccessKeys": [key], "CanManageAll": True})
    api.json("POST", "/api/v1/svc/objects/UpdateAccessKey", 200, {})
    api.json("POST", "/api/v1/svc/objects/DeleteAccessKey", 200, {})
    created = c.objects.create_access_key(description="ci", expires_in_days=30, permissions=["read"], buckets=["b1"])
    assert last(api).json() == {"Description": "ci", "ExpiresInDays": 30, "Permissions": ["read"], "Buckets": ["b1"]}
    assert isinstance(created, CreatedAccessKey) and created.secret_access_key == "SECRET-VALUE-123"
    assert "SECRET-VALUE" not in repr(created) and "SECRET-VALUE" not in str(created.access_key.raw)
    assert created.access_key.access_key_id == "AK1" and created.ready is True
    keys = c.objects.list_access_keys(all=True)
    assert last(api).json() == {"All": True} and keys[0].buckets == ["b1"]
    c.objects.update_access_key("AK1", "Inactive")
    assert last(api).json() == {"AccessKeyId": "AK1", "Status": "Inactive"}
    c.objects.delete_access_key("AK1")
    assert last(api).json() == {"AccessKeyId": "AK1"}


def test_objects_limits(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/svc/objects/DescribeObjectsLimits", 200, {"Enabled": True, "Region": "us1", "Quotas": [{"QuotaCode": "q", "Name": "n", "Value": 5, "Used": 1}], "Features": {"presign": {"Available": False, "Reason": "plan"}}})
    lim = c.objects.limits()
    assert lim.enabled and lim.quotas[0]["used"] == 1 and lim.features["presign"] == {"available": False, "reason": "plan"}


# --- workspaces ------------------------------------------------------------------------------


def test_workspace_lifecycle(api: MockServer, c: Sandscale) -> None:
    ws = {"id": "w1", "name": "dev", "status": "stopped"}
    build = {"id": "b1", "workspace_id": "w1", "state": "pending"}
    api.json("POST", "/api/v1/orgs/{}/workspaces", 201, {"workspace": ws, "build": build})
    api.json("PATCH", "/api/v1/orgs/{}/workspaces/{}", 200, {**ws, "name": "dev2"})
    api.json("DELETE", "/api/v1/orgs/{}/workspaces/{}", 204)
    api.json("POST", "/api/v1/orgs/{}/workspaces/{}/rebuild", 202, build)
    w, b = c.workspaces.create(name="dev", template_id="t", parameters={"a": "b"}, repository="github.com/o/r")
    assert last(api).path == f"/api/v1/orgs/{ORG}/workspaces"
    assert last(api).json() == {"name": "dev", "template_id": "t", "parameters": {"a": "b"}, "repository": "github.com/o/r"}
    assert (w.id, b.id) == ("w1", "b1")
    up = c.workspaces.update("w1", name="dev2", idle_timeout_seconds=600)
    assert last(api).method == "PATCH" and last(api).json() == {"name": "dev2", "idle_timeout_seconds": 600} and up.name == "dev2"
    c.workspaces.rebuild("w1", template_version_id="v2")
    assert last(api).json() == {"template_version_id": "v2"}
    c.workspaces.delete("w1")
    assert last(api).method == "DELETE" and last(api).path.endswith("/workspaces/w1")


def test_workspace_exec_and_background_runs(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/orgs/{}/workspaces/{}/exec", 200, {"exit_code": 0, "stdout": "ok\n", "stderr": "", "duration_ms": 4})
    r = c.workspaces.exec("w1", ["true"])
    assert last(api).json() == {"command": ["true"]} and r.exit_code == 0 and r.stdout == "ok\n"
    api.json("POST", "/api/v1/orgs/{}/workspaces/{}/exec", 202, {"run_id": "r1", "workspace_id": "w1", "state": "running", "timeout_sec": 1800})
    st = c.workspaces.exec_background("w1", ["make"], timeout=1800)
    assert last(api).json() == {"command": ["make"], "timeout_sec": 1800, "wait": False} and st.run_id == "r1" and st.state == "running"
    api.json("GET", "/api/v1/orgs/{}/workspaces/{}/runs/{}/output", 200, {
        "running": False, "run": {"run_id": "r1", "state": "exited", "exit_code": 2},
        "view": {"kind": "errors", "stream": "both", "lines": [{"stream": "stdout", "n": 3, "text": "main.go:1: x", "match": True}],
                 "total_lines": {"stdout": 3, "stderr": 0}, "match_count": 1, "truncated": False}})
    out = c.workspaces.run_output("w1", "r1", view="errors", max_matches=5, wait=20)
    assert last(api).query == {"view": "errors", "max_matches": "5", "wait": "20"} and last(api).path.endswith("/runs/r1/output")
    assert out.run.state == "exited" and out.run.exit_code == 2 and not out.running and out.view is not None and out.view.match_count == 1
    api.json("POST", "/api/v1/orgs/{}/workspaces/{}/runs/{}/stop", 200, {"run_id": "r1", "stopped": False, "already_ended": True})
    assert c.workspaces.stop_run("w1", "r1") is False
    with pytest.raises(ValueError):
        c.workspaces.exec_background("w1", [])
    with pytest.raises(ValueError):
        c.workspaces.run_output("w1", "r1", lines=5)


def test_workspace_open_backups_apps(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/orgs/{}/workspaces/{}/open", 200, {"ide": "vscode", "kind": "deeplink", "url": "vscode://x", "ssh_host": "h", "folder": "/home", "requires": ["config-ssh"]})
    backup = {"id": "bk1", "workspace_id": "w1", "type": "snapshot", "status": "completed", "size": 10, "checksum": "ab"}
    api.json("GET", "/api/v1/orgs/{}/workspaces/{}/backups", 200, {"backups": [backup], "count": 1})
    api.json("POST", "/api/v1/orgs/{}/workspaces/{}/backups", 201, backup)
    api.json("POST", "/api/v1/orgs/{}/backups/{}/verify", 200, {"backup_id": "bk1", "valid": True, "checksum_match": True, "verified_at": "2026-11-18T00:00:00Z"})
    app = {"slug": "web", "display_name": "Web", "port": 3000, "share": "owner", "effective_share": "owner", "can_open": True, "share_levels": ["owner", "org"]}
    api.json("GET", "/api/v1/orgs/{}/workspaces/{}/apps", 200, {"apps": [app], "policy": {}})
    api.json("PATCH", "/api/v1/orgs/{}/workspaces/{}/apps/{}/share", 200, {"slug": "web", "share": "org", "effective_share": "members"})
    link = c.workspaces.open_link("w1", "vscode")
    assert last(api).query == {"ide": "vscode"} and link.url == "vscode://x" and link.requires == ["config-ssh"]
    assert [b.id for b in c.workspaces.list_backups("w1", limit=5)] == ["bk1"] and last(api).query == {"limit": "5"}
    assert c.workspaces.create_backup("w1").checksum == "ab"
    v = c.workspaces.verify_backup("bk1")
    assert v.valid and v.checksum_match and v.verified_at is not None
    apps = c.workspaces.list_apps("w1")
    assert apps[0].slug == "web" and apps[0].can_open and apps[0].share_levels == ["owner", "org"]
    out = c.workspaces.share_app("w1", "web", "org")
    assert last(api).method == "PATCH" and last(api).json() == {"share": "org"} and (out.slug, out.share, out.effective_share) == ("web", "org", "members")


# --- build hosts, lab hosts, agent cloud -----------------------------------------------------


def test_build_host_lease_operations(api: MockServer, c: Sandscale) -> None:
    lease = {"id": "l1", "pool_id": "p", "state": "active"}
    api.json("POST", "/api/v1/orgs/{}/build/leases/{}/renew", 200, lease)
    api.json("POST", "/api/v1/orgs/{}/build/leases/{}/kill", 200, {**lease, "state": "ended"})
    run = {"id": "r1", "lease_id": "l1", "argv": ["make"], "command": "make", "state": "completed", "exit_code": 0, "duration_ms": 5}
    api.json("GET", "/api/v1/orgs/{}/build/leases/{}/runs", 200, {"runs": [run]})
    api.json("GET", "/api/v1/orgs/{}/build/leases/{}/runs/{}", 200, run)
    art = {"id": "a1", "lease_id": "l1", "name": "out.tgz", "size_bytes": 3, "sha256": "ab"}
    api.json("GET", "/api/v1/orgs/{}/build/leases/{}/artifacts", 200, {"artifacts": [art]})
    api.json("GET", "/api/v1/orgs/{}/build/leases/{}/artifacts/{}", 200, art)
    api.on("GET", "/api/v1/orgs/{}/build/leases/{}/artifacts/{}/content", binary)
    api.json("DELETE", "/api/v1/orgs/{}/build/leases/{}/artifacts/{}", 204)
    caches = {"caches": [{"name": "npm", "scope": "pool", "max_bytes": 100, "used_bytes": 7, "entries": [{"id": "c1", "cache": "npm", "key": "k", "scope": "pool", "size_bytes": 7, "sha256": "ab"}]}]}
    api.json("GET", "/api/v1/orgs/{}/build/leases/{}/caches", 200, caches)
    api.json("GET", "/api/v1/orgs/{}/build/pools/{}/caches", 200, caches)
    api.json("DELETE", "/api/v1/orgs/{}/build/pools/{}/caches/{}", 204)
    assert c.build_hosts.renew("l1", 3600).id == "l1" and last(api).json() == {"ttl_seconds": 3600}
    assert c.build_hosts.kill("l1", reason="abuse").state == "ended" and last(api).json() == {"reason": "abuse"}
    assert c.build_hosts.list_runs("l1")[0].exit_code == 0
    assert c.build_hosts.get_run("l1", "r1").argv == ["make"]
    assert c.build_hosts.list_artifacts("l1")[0].name == "out.tgz"
    assert c.build_hosts.get_artifact("l1", "a1").size_bytes == 3
    assert c.build_hosts.download_artifact("l1", "a1") == b"\x00\x01\x02"
    c.build_hosts.delete_artifact("l1", "a1")
    assert last(api).method == "DELETE"
    cv = c.build_hosts.list_caches("l1")[0]
    assert (cv.name, cv.scope, cv.max_bytes, cv.used_bytes) == ("npm", "pool", 100, 7) and cv.entries[0].cache == "npm"
    assert c.build_hosts.list_pool_caches("p")[0].entries[0].key == "k"
    c.build_hosts.purge_pool_cache("p", "npm")
    assert last(api).path == f"/api/v1/orgs/{ORG}/build/pools/p/caches/npm"


def test_build_host_lease_exec_and_output(api: MockServer, c: Sandscale) -> None:
    def exec_(req, reply) -> None:  # type: ignore[no-untyped-def]
        if req.json().get("wait") is False:
            reply.json(202, {"run_id": "r2", "lease_id": "l1", "state": "started", "background": True, "run": {"id": "r2", "lease_id": "l1", "state": "started"}})
        else:
            reply.json(200, {"run_id": "r1", "lease_id": "l1", "exit_code": 2, "stdout": "ok\n", "stderr": "FAIL\n", "duration_ms": 9, "run": {"id": "r1", "state": "finished", "exit_code": 2}})

    api.on("POST", "/api/v1/orgs/{}/build/leases/{}/exec", exec_)
    api.json(
        "GET",
        "/api/v1/orgs/{}/build/leases/{}/runs/{}/output",
        200,
        {"run": {"id": "r2", "state": "finished", "exit_code": 1}, "running": False, "log_stored": False, "note": "output not stored (log_scrub_unavailable)", "view": {"kind": "errors", "stream": "log", "lines": [{"stream": "log", "n": 3, "text": "FAIL pkg/b"}]}},
    )
    res = c.build_hosts.exec("l1", ["go", "test", "./..."], cwd="src", timeout_sec=60)
    assert (res.run_id, res.exit_code, res.stdout, res.stderr) == ("r1", 2, "ok\n", "FAIL\n") and res.run is not None and res.run.state == "finished"
    assert last(api).json() == {"command": ["go", "test", "./..."], "cwd": "src", "timeout_sec": 60}
    run = c.build_hosts.exec_background("l1", ["make"])
    assert (run.id, run.state) == ("r2", "started") and last(api).json() == {"command": ["make"], "wait": False}
    out = c.build_hosts.run_output("l1", "r2", view="errors")
    assert last(api).query == {"view": "errors"}
    assert not out.running and out.run.exit_code == 1 and out.view is not None and out.view.lines[0].text == "FAIL pkg/b"
    assert out.log_stored is False and out.note == "output not stored (log_scrub_unavailable)"
    with pytest.raises(ValueError):
        c.build_hosts.exec("l1", [])


def test_build_host_lease_exec_outlasts_the_client_request_timeout(api: MockServer) -> None:
    """A waited lease exec lasts as long as its command (the server's default is 60 s, the client's own request timeout too)."""

    def slow(_req, reply) -> None:  # type: ignore[no-untyped-def]
        time.sleep(0.5)
        reply.json(200, {"run_id": "r1", "lease_id": "l1", "exit_code": 0, "stdout": "done\n"})

    api.on("POST", "/api/v1/orgs/{}/build/leases/{}/exec", slow)
    client = Sandscale(api_key="ssk_test", base_url=api.url, org_id=ORG, region="us", region_urls={"us": api.url}, timeout=0.1)
    try:
        assert client.build_hosts.exec("l1", ["make"]).stdout == "done\n"
        assert client.build_hosts.exec("l1", ["make"], timeout_sec=5).stdout == "done\n"
    finally:
        client.close()


def test_lab_hosts(api: MockServer, c: Sandscale) -> None:
    host = {"id": "h1", "name": "mac", "status": "online", "labels": {"os": "mac"}, "pool_ids": ["p"], "max_leases": 2, "disabled": False, "active_leases": 1}
    api.json("GET", "/api/v1/orgs/{}/build/lab-hosts", 200, {"lab_hosts": [host]})
    api.json("GET", "/api/v1/orgs/{}/build/lab-hosts/{}", 200, host)
    api.json("POST", "/api/v1/orgs/{}/build/lab-hosts/{}/revoke", 200, {**host, "status": "revoked"})
    assert c.lab_hosts.list().data[0].labels == {"os": "mac"}
    assert c.lab_hosts.get("h1").max_leases == 2
    assert c.lab_hosts.revoke("h1", reason="lost").status == "revoked" and last(api).json() == {"reason": "lost"}


def test_agent_cloud_tasks(api: MockServer, c: Sandscale) -> None:
    task = {"id": "t1", "lead_grant_id": "g", "state": "queued", "engine": "claude_code", "repository": "r"}
    api.json("POST", "/api/v1/orgs/{}/build/leads/{}/tasks", 201, task)
    api.json("GET", "/api/v1/orgs/{}/build/leads/{}/tasks", 200, {"tasks": [task]})
    api.json("GET", "/api/v1/orgs/{}/build/leads/{}/tasks/{}", 200, task)
    api.json("POST", "/api/v1/orgs/{}/build/leads/{}/tasks/{}/stop", 200, {**task, "state": "cancelled"})
    t = c.agent_cloud.create_task(repository="r", brief="fix the bug", engine="claude_code", target="pool", pool_id="p", max_runtime_seconds=600)
    assert last(api).path == f"/api/v1/orgs/{ORG}/build/leads/current/tasks"
    assert last(api).json() == {"repository": "r", "brief": "fix the bug", "engine": "claude_code", "target": "pool", "pool_id": "p", "max_runtime_seconds": 600}
    assert t.state == "queued"
    assert c.agent_cloud.list_tasks(state="open", grant_id="g1").data[0].id == "t1"
    assert last(api).query == {"state": "open"} and "/leads/g1/tasks" in last(api).path
    assert c.agent_cloud.get_task("t1").engine == "claude_code"
    assert c.agent_cloud.cancel_task("t1").state == "cancelled" and last(api).path.endswith("/leads/current/tasks/t1/stop")


# --- account ---------------------------------------------------------------------------------


def test_billing_usage_regions(api: MockServer, c: Sandscale) -> None:
    offer = {"plan": "pro", "name": "Pro", "monthly_minor": 2500, "included_vcpu_hours": 1500, "overage_allowed": True, "features": ["workspaces"]}
    state = {"plan": "pro", "interval": "month", "paid_seats": 1, "overage_enabled": False, "cancel_at_period_end": False, "pending_plan": "free"}
    api.json("GET", "/api/v1/orgs/{}/sandscale/billing", 200, {"state": state, "offer": offer, "balance": {"month": "2026-11", "resets_at": "2026-12-18T09:30:00Z", "period_start": "2026-11-18T09:30:00Z", "period_end": "2026-12-18T09:30:00Z", "period_kind": "billing_period", "allowance_prorated": True, "used_vcpu_hours": "1.5"}, "plans": [offer]})
    api.json("POST", "/api/v1/orgs/{}/sandscale/billing/plan", 200, {"state": {**state, "plan": "team"}, "offer": offer})
    api.json("PUT", "/api/v1/orgs/{}/sandscale/billing/overage", 200, {"state": {**state, "overage_enabled": True}, "offer": offer})
    api.json("DELETE", "/api/v1/orgs/{}/sandscale/billing/plan/pending", 200, {"state": {**state, "pending_plan": None}})
    api.json("POST", "/api/v1/orgs/{}/sandscale/billing/checkout", 201, {"id": "cs", "url": "https://pay.test/cs", "plan": "pro", "interval": "month", "seats": 1})
    api.json("GET", "/api/v1/sandscale/usage", 200, {"month": "2026-11", "vcpu_seconds_used": 10, "vcpu_seconds_left": 90, "running_boxes": 2, "running_by_region": {"us1": 2}, "code_mode": {"runs": 7, "vcpu_seconds": 12}})
    api.json("GET", "/api/v1/regions", 200, {"regions": [{"id": "us1", "status": "live", "api_url": "https://api.us.sandscale.dev"}]})
    b = c.account.billing()
    assert last(api).path == f"/api/v1/orgs/{ORG}/sandscale/billing"
    assert (b.state.plan, b.state.pending_plan, b.offer.monthly_minor, b.balance.used_vcpu_hours, len(b.plans)) == ("pro", "free", 2500, "1.5", 1)
    assert (b.balance.month, b.balance.period_kind, b.balance.allowance_prorated) == ("2026-11", "billing_period", True)
    assert b.balance.period_start is not None and (b.balance.period_start.month, b.balance.period_start.day) == (11, 18)
    assert b.balance.period_end is not None and (b.balance.period_end.month, b.balance.period_end.day) == (12, 18)
    assert b.balance.resets_at == b.balance.period_end
    assert c.account.change_plan(plan="team", interval="month", seats=3).plan == "team"
    assert last(api).json() == {"plan": "team", "interval": "month", "seats": 3}
    assert c.account.set_overage(True).overage_enabled is True and last(api).json() == {"enabled": True}
    assert c.account.cancel_pending_plan_change().pending_plan is None
    co = c.account.checkout(plan="pro", interval="month")
    assert co.url == "https://pay.test/cs" and last(api).json() == {"plan": "pro", "interval": "month"}
    u = c.account.usage()
    assert (u.vcpu_seconds_used, u.running_by_region) == (10, {"us1": 2})
    assert u.code_mode is not None and (u.code_mode.runs, u.code_mode.vcpu_seconds) == (7, 12)
    assert c.account.regions()[0].id == "us1"


def test_api_keys_secret_never_in_repr(api: MockServer, c: Sandscale) -> None:
    view = {"id": "k1", "name": "ci", "key_prefix": "ssk_ab", "scopes": ["sandbox"], "expires_at": "2026-12-01T00:00:00Z", "state": "active", "created_at": "2026-11-18T00:00:00Z"}
    api.json("GET", "/api/v1/account/api-keys", 200, {"api_keys": [view], "limits": {"max_days": 90, "max_active": 5}})
    api.json("POST", "/api/v1/account/api-keys", 201, {**view, "key": "ssk_FULLSECRETVALUE"})
    api.json("POST", "/api/v1/account/api-keys/{}/rotate", 200, {**view, "id": "k2", "key": "ssk_ROTATEDSECRET", "rotated_from": "k1", "previous_expires_at": "2026-11-18T00:01:00Z"})
    api.json("DELETE", "/api/v1/account/api-keys/{}", 204)
    lst = c.account.list_api_keys()
    assert lst.api_keys[0].key_prefix == "ssk_ab" and (lst.limits.max_days, lst.limits.max_active) == (90, 5)
    made = c.account.create_api_key(name="ci", scopes=["sandbox"], expires_at=datetime(2026, 12, 1, tzinfo=timezone.utc))
    assert last(api).json() == {"name": "ci", "scopes": ["sandbox"], "expires_at": "2026-12-01T00:00:00+00:00"}
    assert made.key == "ssk_FULLSECRETVALUE" and "FULLSECRET" not in repr(made) and "FULLSECRET" not in str(made.raw)
    rot = c.account.rotate_api_key("k1", overlap_seconds=60)
    assert last(api).json() == {"overlap_seconds": 60} and rot.rotated_from == "k1" and "ROTATEDSECRET" not in repr(rot)
    assert rot.previous_expires_at is not None
    c.account.delete_api_key("k1")
    assert last(api).method == "DELETE" and last(api).path == "/api/v1/account/api-keys/k1"


# --- errors ----------------------------------------------------------------------------------


def test_sandbox_waking_is_a_retryable_typed_error(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/exec", 503, error_body("sandbox_waking", "resuming"), {"Retry-After": "2"})
    with pytest.raises(SandboxWakingError) as e:
        c.sandboxes.run("sb", ["true"])
    assert isinstance(e.value, ServiceUnavailableError) and isinstance(e.value, ServerError)
    assert e.value.retryable and e.value.retry_after == 2.0 and e.value.code == "sandbox_waking"
    assert len(api.requests) == 1  # a command is never retried by the SDK


def test_safe_calls_retry_sandbox_waking(api: MockServer, c: Sandscale) -> None:
    replies = iter([(503, error_body("sandbox_waking", "resuming")), (200, {"id": "sb", "status": "running"})])

    def handler(_r: Any, reply: Any) -> None:
        status, body = next(replies)
        reply.json(status, body, {"Retry-After": "1"} if status == 503 else None)

    api.on("GET", "/api/v1/sandbox/instances/{}", handler)
    assert c.sandboxes.get("sb").status == "running" and len(api.requests) == 2


@pytest.mark.parametrize("code", ["feature_not_in_plan", "network_not_in_plan", "lease_not_in_plan", "public_preview_not_in_plan", "overage_not_in_plan"])
def test_not_in_plan_is_entitlement(api: MockServer, c: Sandscale, code: str) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 403, error_body(code, "upgrade"))
    with pytest.raises(EntitlementError) as e:
        c.sandboxes.create()
    assert e.value.code == code


def test_feature_not_in_plan_carries_the_plan_the_server_named(api: MockServer, c: Sandscale) -> None:
    api.json(
        "POST",
        "/api/v1/sandbox/instances",
        403,
        {"error": {"code": "feature_not_in_plan", "message": "Workspaces are on the Pro plan.", "feature": "sandscale.workspaces", "feature_title": "Workspaces", "gives": "Long-lived environments.", "plan": "pro", "plan_name": "Pro"}},
    )
    with pytest.raises(EntitlementError) as e:
        c.sandboxes.create()
    r = e.value.plan_refusal
    assert (r.feature, r.feature_title, r.gives, r.plan, r.plan_name) == ("sandscale.workspaces", "Workspaces", "Long-lived environments.", "pro", "Pro")
    # Build Hosts carries the same fields in details.
    from sandscale.errors import parse_error

    body = '{"error": {"code": "feature_not_in_plan", "message": "m", "details": {"field": "backend", "feature": "sandscale.byoc", "plan": "enterprise", "plan_name": "Enterprise"}}}'
    err = parse_error(403, "Forbidden", body, {})
    assert isinstance(err, EntitlementError) and err.plan_refusal.plan == "enterprise" and err.plan_refusal.feature == "sandscale.byoc"
    # An answer that names nothing leaves it empty.
    api.json("POST", "/api/v1/sandbox/instances", 403, error_body("network_not_in_plan", "upgrade"))
    with pytest.raises(EntitlementError) as e2:
        c.sandboxes.create()
    assert e2.value.plan_refusal.plan is None


def test_402_limit_codes_expose_plan_limit_and_value(api: MockServer, c: Sandscale) -> None:
    from sandscale.errors import parse_error, LimitExceededError

    body = '{"error": {"code": "lease_vcpu_limit", "message": "m", "details": {"plan": "free", "max_vcpus": 2, "vcpus": 4}}}'
    err = parse_error(402, "Payment Required", body, {})
    assert isinstance(err, LimitExceededError)
    assert err.limit_info.plan == "free" and err.limit_info.max == 2


def test_entitlement_unavailable_is_retryable_unavailable(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 503, error_body("entitlement_unavailable", "stale"))
    with pytest.raises(ServiceUnavailableError) as e:
        c.sandboxes.create()
    assert not isinstance(e.value, EntitlementError) and e.value.retryable


def test_any_503_and_person_required(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/sandbox/traces", 503, error_body("dlp_unavailable", "x"))
    with pytest.raises(ServiceUnavailableError):
        c.traces.list()
    api.json("POST", "/api/v1/orgs/{}/build/leads/{}/tasks", 403, error_body("person_required", "use a person token"))
    with pytest.raises(PermissionDeniedError):
        c.agent_cloud.create_task(repository="r", brief="b", engine="codex")
    api.json("GET", "/api/v1/sandbox/templates/{}", 404, error_body("template_not_found", "no"))
    with pytest.raises(NotFoundError):
        c.templates.get("x")


def test_plain_500_is_not_retryable() -> None:
    from sandscale.errors import error_for

    e = error_for(500, "internal", "x")
    assert isinstance(e, ServerError) and not isinstance(e, ServiceUnavailableError) and not e.retryable


# --- keep_awake and prepare ------------------------------------------------------------------


def test_grow_disk(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/disk", 200, {"id": "sb", "disk_mb": 40960, "previous_disk_mb": 10240, "extra_disk_mb": 30720})
    assert c.sandboxes.grow_disk("sb", 40960)["extra_disk_mb"] == 30720
    assert last(api).json() == {"disk_mb": 40960}


def test_keep_awake_retries_a_waking_sandbox(api: MockServer, c: Sandscale) -> None:
    waits: list[float] = []
    c.transport.sleep = waits.append
    replies = iter([(503, error_body("sandbox_waking", "resuming")), (200, {"id": "sb", "keep_awake": True, "ttl_seconds": 60})])

    def handler(_r: Any, reply: Any) -> None:
        status, body = next(replies)
        reply.json(status, body, {"Retry-After": "2"} if status == 503 else None)

    api.on("POST", "/api/v1/sandbox/instances/{}/keep-awake", handler)
    assert c.sandboxes.keep_awake("sb", 60, reason="waiting")["keep_awake"] is True
    assert len(api.requests) == 2 and waits == [2.0]
    assert last(api).json() == {"ttl_seconds": 60, "reason": "waiting"}


def test_keep_awake_raises_waking_after_its_retries(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/keep-awake", 503, error_body("sandbox_waking", "resuming"), {"Retry-After": "1"})
    with pytest.raises(SandboxWakingError):
        c.sandboxes.keep_awake("sb", 60)
    assert len(api.requests) == 4


def test_prepare_never_raises_for_a_waking_sandbox(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances/{}/prepare", 503, error_body("sandbox_waking", "resuming"))
    c.sandboxes.prepare("sb")
    assert len(api.requests) == 1


def test_usage_fair_use_fields_and_identity(api: MockServer, c: Sandscale) -> None:
    api.json(
        "GET",
        "/api/v1/sandscale/usage",
        200,
        {
            "month": "2026-11", "vcpu_seconds_used": 10, "vcpu_seconds_left": 90, "running_boxes": 0, "running_by_region": {},
            "limits": {"plan": "free", "max_boxes": 2, "vcpu_seconds": 540000, "gpus": False, "fair_use": True, "daily_vcpu_seconds": 54000, "ramp_days": 7, "ramp_max_boxes": 1, "ramp_daily_vcpu_seconds": 18000, "trust_github_min_age_days": 90},
            "daily": {"window_seconds": 86400, "used_vcpu_seconds": 54000, "limit_vcpu_seconds": 54000, "left_vcpu_seconds": 0, "at_cap": True, "retry_at": "2026-11-19T10:01:00Z"},
            "period": {"starts_at": "2026-10-31T12:00:00Z", "resets_at": "2026-11-30T12:00:00Z", "used_vcpu_seconds": 10, "limit_vcpu_seconds": 540000, "left_vcpu_seconds": 539990},
            "ramp": {"active": True, "ends_at": "2026-11-25T00:00:00Z", "max_boxes": 1, "daily_vcpu_seconds": 18000, "trust_signals": [], "lift_with": ["github_account"], "github_min_age_days": 90},
            "free": {"claim": "held"},
        },
    )
    api.json("GET", "/api/v1/sandscale/identity", 200, {"github_linked": True, "github_account_old_enough": False, "card_verified": False, "card_refusal": "account_exists"})
    api.json("POST", "/api/v1/sandscale/identity/github/start", 200, {"authorize_url": "https://github.com/login/oauth/authorize?x=1", "state": "s1", "expires_at": "2026-11-18T00:10:00Z"})
    api.json("POST", "/api/v1/sandscale/identity/github/complete", 200, {"github_linked": True, "github_account_old_enough": True, "card_verified": False, "card_refusal": ""})
    u = c.account.usage()
    assert u.limits is not None and (u.limits.fair_use, u.limits.daily_vcpu_seconds, u.limits.ramp_max_boxes) == (True, 54000, 1)
    assert u.daily is not None and (u.daily.at_cap, u.daily.left_vcpu_seconds) == (True, 0) and u.daily.retry_at is not None
    assert u.period is not None and u.period.left_vcpu_seconds == 539990 and u.period.resets_at is not None
    assert u.ramp is not None and u.ramp.active and u.ramp.lift_with == ["github_account"] and u.ramp.github_min_age_days == 90
    assert u.free_claim == "held"
    i = c.account.identity()
    assert (i.github_linked, i.github_account_old_enough, i.card_refusal) == (True, False, "account_exists")
    assert c.account.github_start().state == "s1"
    done = c.account.github_complete("code", "s1")
    assert done.github_account_old_enough and last(api).json() == {"code": "code", "state": "s1"} and done.card_refusal is None


def test_plan_offer_lease_and_vault_fields(api: MockServer, c: Sandscale) -> None:
    offer = {"plan": "free", "name": "Free", "max_lease_hours": 1, "max_concurrent_leases": 1, "max_vcpu_per_lease": 2, "lease_network": "registry", "max_lab_hosts": -1, "lab_hosts_per_seat": True, "max_vault_stores": 1, "max_vault_secrets": -1}
    api.json("GET", "/api/v1/orgs/{}/sandscale/billing", 200, {"state": {"plan": "free"}, "offer": offer, "balance": {}, "plans": [offer]})
    o = c.account.billing().offer
    assert (o.max_lease_hours, o.max_concurrent_leases, o.max_vcpu_per_lease, o.lease_network) == (1, 1, 2, "registry")
    assert (o.max_lab_hosts, o.lab_hosts_per_seat, o.max_vault_stores, o.max_vault_secrets) == (-1, True, 1, -1)


@pytest.mark.parametrize(
    "code,details",
    [
        ("lease_duration_limit", {"field": "duration_seconds", "max_seconds": 3600, "plan": "free", "max_lease_hours": 1}),
        ("lease_vcpu_limit", {"plan": "free", "max_vcpus": 2, "vcpus": 4}),
        ("lease_concurrent_limit", {"plan": "free", "max_concurrent_leases": 1, "open_leases": 1}),
        ("lab_host_limit", {"plan": "free", "max_lab_hosts": 1, "lab_hosts": 1}),
        ("vault_secret_limit", None),
        ("vault_store_limit", None),
    ],
)
def test_lease_and_vault_limits_are_limit_errors(api: MockServer, c: Sandscale, code: str, details: Any) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 402, error_body(code, "Upgrade the plan", **({"details": details} if details else {})))
    with pytest.raises(LimitExceededError) as e:
        c.sandboxes.create()
    assert not isinstance(e.value, EntitlementError) and e.value.code == code and e.value.status == 402
    assert not getattr(e.value, "retryable", False)
    if details:
        assert e.value.details == details
    assert len(api.requests) == 1


def test_holiday_boost(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/orgs/{}/sandscale/billing/holiday-boost", 200, {"open": True, "claimed": True, "can_claim": False, "reason": "boost_person_claimed",
        "offer": {"plan": "pro", "extra_hours": 3000, "multiplier": 3}, "claim": {"plan": "pro", "extra_hours": 3000, "used_hours": 10.5, "left_hours": 2989.5, "active": True}})
    st = c.account.holiday_boost()
    assert last(api).path == f"/api/v1/orgs/{ORG}/sandscale/billing/holiday-boost"
    assert (st["open"], st["can_claim"], st["reason"], st["offer"]["multiplier"], st["claim"]["left_hours"]) == (True, False, "boost_person_claimed", 3, 2989.5)


def test_open_source_program(api: MockServer, c: Sandscale) -> None:
    api.json("GET", "/api/v1/orgs/{}/sandscale/billing/open-source-program", 200, {"applications": [{"id": "a1", "repository": "acme/widget", "status": "pending"}],
        "program": None, "guide": [{"key": "repo_age", "text": "The repository is 12 months old or more."}], "benefit_months": 6, "notice_days": 14,
        "can_apply": False, "apply_refusal": "application_pending", "renewal": False})
    st = c.account.open_source_program()
    assert last(api).path == f"/api/v1/orgs/{ORG}/sandscale/billing/open-source-program"
    assert (st["can_apply"], st["apply_refusal"], st["applications"][0]["status"], st["benefit_months"]) == (False, "application_pending", "pending", 6)


def test_image_updating_is_a_retryable_typed_error_retried_on_create_only_with_its_key(api: MockServer, c: Sandscale) -> None:
    api.json("POST", "/api/v1/sandbox/instances", 503, error_body("image_updating", "Sandscale is updating the builtin:node image"), {"Retry-After": "30"})
    with pytest.raises(ImageUpdatingError) as e:
        c.sandboxes.create()
    assert isinstance(e.value, ServiceUnavailableError)
    assert e.value.retryable and e.value.retry_after == 30.0 and e.value.code == "image_updating"
    # Nothing was started (technical-issue #40) and every start carries one Idempotency-Key of its
    # own (technical-issue #28): the SDK asks again with the same key, never starting a second box.
    keys = [r.headers.get("idempotency-key") for r in api.requests]
    assert len(keys) > 1 and len(set(keys)) == 1 and keys[0]
