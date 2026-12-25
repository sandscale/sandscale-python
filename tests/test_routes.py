# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The routes this SDK calls. The test fails when the server stops mounting one of them (checked
only where SANDSCALE_ROUTE_INVENTORY names the server's route inventory files, colon separated;
the source repository sets it), or when the SDK calls a route not listed here."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterator

import pytest

from sandscale import Sandscale

from .mock_server import MockServer, Recorded, Reply

ROUTES = [
    "GET /api/v1/regions",
    "POST /api/v1/sandbox/code/tasks",
    "GET /api/v1/sandbox/code/tasks/{}",
    "POST /api/v1/sandbox/code/search",
    "GET /api/v1/sandbox/code/policy",
    "PUT /api/v1/sandbox/code/policy",
    "POST /api/v1/sandbox/instances",
    "GET /api/v1/sandbox/instances",
    "GET /api/v1/sandbox/activity",
    "GET /api/v1/sandbox/compute-activity",
    "GET /api/v1/sandbox/instances/{}/network",
    "POST /api/v1/sandbox/instances/{}/network/hosts",
    "DELETE /api/v1/sandbox/instances/{}/network/hosts/{}",
    "GET /api/v1/sandbox/instances/{}",
    "DELETE /api/v1/sandbox/instances/{}",
    "POST /api/v1/sandbox/instances/{}/pause",
    "POST /api/v1/sandbox/instances/{}/resume",
    "POST /api/v1/sandbox/instances/{}/keep-awake",
    "POST /api/v1/sandbox/instances/{}/prepare",
    "POST /api/v1/sandbox/instances/{}/snapshot",
    "GET /api/v1/sandbox/instances/{}/snapshots",
    "POST /api/v1/sandbox/instances/{}/fork",
    "POST /api/v1/sandbox/instances/{}/private-network",
    "DELETE /api/v1/sandbox/instances/{}/private-network",
    "GET /api/v1/sandbox/instances/{}/services",
    "PUT /api/v1/sandbox/instances/{}/services",
    "GET /api/v1/sandbox/private-networks",
    "GET /api/v1/sandbox/private-networks/{}",
    "POST /api/v1/sandbox/private-networks/{}/kill",
    "DELETE /api/v1/sandbox/private-networks/{}/kill",
    "POST /api/v1/sandbox/private-networks:kill-all",
    "DELETE /api/v1/sandbox/private-networks:kill-all",
    "GET /api/v1/sandbox/policy/private-network",
    "PUT /api/v1/sandbox/policy/private-network",
    "GET /api/v1/sandbox/forks/{}",
    "POST /api/v1/sandbox/instances/{}/exec",
    "POST /api/v1/sandbox/instances/{}/exec/batch",
    "GET /api/v1/sandbox/instances/{}/exec/batch/{}",
    "GET /api/v1/sandbox/runs/{}",
    "GET /api/v1/sandbox/instances/{}/logs",
    "PUT /api/v1/sandbox/instances/{}/files",
    "GET /api/v1/sandbox/instances/{}/files",
    "POST /api/v1/sandbox/instances/{}/timeout",
    "GET /api/v1/sandbox/instances/{}/files/stat",
    "DELETE /api/v1/sandbox/instances/{}/files",
    "POST /api/v1/sandbox/instances/{}/files/rename",
    "POST /api/v1/sandbox/instances/{}/files/mkdir",
    "POST /api/v1/sandbox/instances/{}/project",
    "GET /api/v1/sandbox/instances/{}/forks",
    "GET /api/v1/sandbox/instances/{}/metrics",
    "GET /api/v1/sandbox/instances/{}/runs",
    "DELETE /api/v1/sandbox/runs/{}",
    "POST /api/v1/sandbox/volumes",
    "GET /api/v1/sandbox/volumes",
    "GET /api/v1/sandbox/integrations/discord/connections",
    "GET /api/v1/sandbox/integrations/discord/guilds/{}/channels",
    "POST /api/v1/sandbox/integrations/discord/messages",
    "GET /api/v1/sandbox/volumes/{}",
    "DELETE /api/v1/sandbox/volumes/{}",
    "POST /api/v1/sandbox/instances/{}/volumes",
    "GET /api/v1/sandbox/instances/{}/volumes",
    "POST /api/v1/sandbox/instances/{}/volumes/{}/commit",
    "DELETE /api/v1/sandbox/instances/{}/volumes/{}",
    "POST /api/v1/sandbox/instances/{}/caches/restore",
    "POST /api/v1/sandbox/instances/{}/caches/save",
    "GET /api/v1/sandbox/caches",
    "DELETE /api/v1/sandbox/caches/{}",
    "GET /api/v1/orgs/{}/workspaces",
    "GET /api/v1/orgs/{}/workspaces/{}",
    "POST /api/v1/orgs/{}/workspaces/{}/start",
    "POST /api/v1/orgs/{}/workspaces/{}/stop",
    "GET /api/v1/orgs/{}/workspaces/{}/connect",
    "GET /api/v1/orgs/{}/build/pools",
    "POST /api/v1/orgs/{}/build/pools/{}/leases",
    "GET /api/v1/orgs/{}/build/leases",
    "GET /api/v1/orgs/{}/build/leases/{}",
    "POST /api/v1/orgs/{}/build/leases/{}/release",
    "POST /api/v1/orgs/{}/build/leases/{}/ssh/certificate",
    "POST /api/v1/sandbox/instances/{}/ports",
    "GET /api/v1/sandbox/instances/{}/ports",
    "DELETE /api/v1/sandbox/instances/{}/ports/{}",
    "POST /api/v1/sandbox/instances/{}/ports/{}/preview-links",
    "GET /api/v1/sandbox/instances/{}/preview-links",
    "DELETE /api/v1/sandbox/instances/{}/preview-links/{}",
    "GET /api/v1/sandbox/instances/{}/ssh",
    "POST /api/v1/sandbox/instances/{}/ssh/certificate",
    "GET /api/v1/sandbox/snapshots",
    "GET /api/v1/sandbox/snapshots/{}",
    "DELETE /api/v1/sandbox/snapshots/{}",
    "POST /api/v1/sandbox/templates",
    "GET /api/v1/sandbox/templates",
    "GET /api/v1/sandbox/templates/{}",
    "DELETE /api/v1/sandbox/templates/{}",
    "GET /api/v1/sandbox/templates/{}/build-status",
    "GET /api/v1/sandbox/policy",
    "PUT /api/v1/sandbox/policy",
    "GET /api/v1/sandbox/webhooks",
    "POST /api/v1/sandbox/webhooks",
    "GET /api/v1/sandbox/webhooks/{}",
    "GET /api/v1/sandbox/webhooks/event-types",
    "DELETE /api/v1/sandbox/webhooks/{}",
    "POST /api/v1/sandbox/webhooks/{}/rotate-secret",
    "POST /api/v1/sandbox/webhooks/{}/test",
    "GET /api/v1/sandbox/webhooks/{}/deliveries",
    "POST /api/v1/sandbox/webhooks/{}/deliveries/{}/redeliver",
    "GET /api/v1/sandbox/traces",
    "GET /api/v1/sandbox/traces/{}",
    "GET /api/v1/sandbox/trace-export",
    "PUT /api/v1/sandbox/trace-export",
    "DELETE /api/v1/sandbox/trace-export",
    "POST /api/v1/sandbox/trace-export/test",
    "POST /api/v1/svc/objects/CreateBucket",
    "POST /api/v1/svc/objects/ListBuckets",
    "POST /api/v1/svc/objects/DescribeBucket",
    "POST /api/v1/svc/objects/UpdateBucket",
    "POST /api/v1/svc/objects/DeleteBucket",
    "POST /api/v1/svc/objects/PutBucketLifecycle",
    "POST /api/v1/svc/objects/GetBucketLifecycle",
    "POST /api/v1/svc/objects/DeleteBucketLifecycle",
    "POST /api/v1/svc/objects/PutBucketPolicy",
    "POST /api/v1/svc/objects/GetBucketPolicy",
    "POST /api/v1/svc/objects/DeleteBucketPolicy",
    "POST /api/v1/svc/objects/CreateAccessKey",
    "POST /api/v1/svc/objects/ListAccessKeys",
    "POST /api/v1/svc/objects/UpdateAccessKey",
    "POST /api/v1/svc/objects/DeleteAccessKey",
    "POST /api/v1/svc/objects/DescribeObjectsLimits",
    "POST /api/v1/orgs/{}/workspaces",
    "PATCH /api/v1/orgs/{}/workspaces/{}",
    "DELETE /api/v1/orgs/{}/workspaces/{}",
    "POST /api/v1/orgs/{}/workspaces/{}/rebuild",
    "GET /api/v1/orgs/{}/workspaces/{}/open",
    "GET /api/v1/orgs/{}/workspaces/{}/backups",
    "POST /api/v1/orgs/{}/workspaces/{}/backups",
    "POST /api/v1/orgs/{}/backups/{}/verify",
    "GET /api/v1/orgs/{}/workspaces/{}/apps",
    "PATCH /api/v1/orgs/{}/workspaces/{}/apps/{}/share",
    "POST /api/v1/orgs/{}/build/leases/{}/renew",
    "POST /api/v1/orgs/{}/build/leases/{}/kill",
    "GET /api/v1/orgs/{}/build/leases/{}/runs",
    "GET /api/v1/orgs/{}/build/leases/{}/runs/{}",
    "GET /api/v1/orgs/{}/build/leases/{}/artifacts",
    "GET /api/v1/orgs/{}/build/leases/{}/artifacts/{}",
    "GET /api/v1/orgs/{}/build/leases/{}/artifacts/{}/content",
    "DELETE /api/v1/orgs/{}/build/leases/{}/artifacts/{}",
    "GET /api/v1/orgs/{}/build/leases/{}/caches",
    "GET /api/v1/orgs/{}/build/pools/{}/caches",
    "DELETE /api/v1/orgs/{}/build/pools/{}/caches/{}",
    "GET /api/v1/orgs/{}/build/lab-hosts",
    "GET /api/v1/orgs/{}/build/lab-hosts/{}",
    "POST /api/v1/orgs/{}/build/lab-hosts/{}/revoke",
    "POST /api/v1/orgs/{}/build/leads/{}/tasks",
    "GET /api/v1/orgs/{}/build/leads/{}/tasks",
    "GET /api/v1/orgs/{}/build/leads/{}/tasks/{}",
    "POST /api/v1/orgs/{}/build/leads/{}/tasks/{}/stop",
    "GET /api/v1/orgs/{}/sandscale/billing",
    "GET /api/v1/orgs/{}/sandscale/billing/open-source-program",
    "GET /api/v1/orgs/{}/sandscale/billing/holiday-boost",
    "POST /api/v1/orgs/{}/sandscale/billing/plan",
    "PUT /api/v1/orgs/{}/sandscale/billing/overage",
    "DELETE /api/v1/orgs/{}/sandscale/billing/plan/pending",
    "POST /api/v1/orgs/{}/sandscale/billing/checkout",
    "GET /api/v1/sandscale/usage",
    "GET /api/v1/sandscale/identity",
    "POST /api/v1/sandscale/identity/github/start",
    "POST /api/v1/sandscale/identity/github/complete",
    "GET /api/v1/account/api-keys",
    "POST /api/v1/account/api-keys",
    "POST /api/v1/account/api-keys/{}/rotate",
    "DELETE /api/v1/account/api-keys/{}",
    "GET /api/v1/network/overview",
    "GET /api/v1/network/effective",
    "POST /api/v1/network/check",
    "GET /api/v1/network/presets",
    "GET /api/v1/network/boxes/{}/{}",
    "POST /api/v1/network/boxes/{}/{}/check",
    "GET /api/v1/network/agent-hosts",
    "GET /api/v1/network/traffic",
    "GET /api/v1/network/people",
    "GET /api/v1/me/network-defaults",
    "PUT /api/v1/me/network-defaults/{}",
    "DELETE /api/v1/me/network-defaults/{}",
    "GET /api/v1/network/settings",
    "PUT /api/v1/network/settings/org",
    "DELETE /api/v1/network/settings/org",
    "PUT /api/v1/network/settings/services/{}",
    "DELETE /api/v1/network/settings/services/{}",
    "PUT /api/v1/network/settings/projects/{}",
    "DELETE /api/v1/network/settings/projects/{}",
    "PUT /api/v1/network/settings/teams/{}",
    "DELETE /api/v1/network/settings/teams/{}",
    "PUT /api/v1/network/settings/people/{}",
    "DELETE /api/v1/network/settings/people/{}",
    "PUT /api/v1/orgs/{}/workspaces/{}/network",
]

INVENTORY = [Path(p) for p in os.environ.get("SANDSCALE_ROUTE_INVENTORY", "").split(":") if p]
_MOUNTED = re.compile(r"^(?:\S+ )?((?:GET|POST|PUT|PATCH|DELETE) /\S*)")


@pytest.mark.skipif(
    not INVENTORY or not all(p.exists() for p in INVENTORY),
    reason="SANDSCALE_ROUTE_INVENTORY names no route inventory",
)
def test_server_mounts_every_route() -> None:
    mounted: set[str] = set()
    for path in INVENTORY:
        for line in path.read_text().splitlines():
            m = _MOUNTED.match(line)
            if m:
                mounted.add(re.sub(r"\{[^}/]*\}", "{}", m.group(1)))
    missing = [r for r in ROUTES if r not in mounted]
    assert missing == [], f"routes the SDK calls that the server no longer mounts: {missing}"


@pytest.fixture()
def api() -> Iterator[MockServer]:
    server = MockServer()
    lease = {"id": "l", "pool_id": "p", "state": "active", "workspace_id": "w"}
    volume = {"id": "v", "name": "deps", "status": "ready", "version": 1, "size_bytes": 0, "max_bytes": 1, "readers": 0}
    for route in ROUTES:
        method, pattern = route.split(" ")

        def handler(_req: Recorded, reply: Reply, route: str = route, method: str = method) -> None:
            if route.startswith(("POST /api/v1/sandbox/code/tasks", "GET /api/v1/sandbox/code/tasks")):
                reply.json(200, {"task_id": "t", "state": "succeeded", "result": 1, "console": []})
                return
            if route == "POST /api/v1/sandbox/code/search":
                reply.json(200, {"result": [], "console": [], "truncated": False})
                return
            if route.endswith("/code/policy"):
                reply.json(200, {"ask_first": []})
                return
            if method == "DELETE" and ("/volumes" in route or "/caches" in route):
                reply.json(204)
            elif method == "GET" and route.endswith(("/volumes", "/caches")):
                reply.json(200, {"data": []})
            elif "/caches/" in route:
                reply.json(200, {"key": "k", "ecosystem": "npm", "path": "/root/.npm", "hit": False, "saved": False, "exists": False, "size_bytes": 0})
            elif route == "POST /api/v1/sandbox/instances/{}/volumes":
                reply.json(201, {"id": "a", "volume_id": "v", "instance_id": "x", "mode": "rw", "mount_path": "/data", "base_version": 0})
            elif "/volumes" in route:
                reply.json(201 if route == "POST /api/v1/sandbox/volumes" else 200, volume)
            elif route == "GET /api/v1/regions":
                reply.json(200, {"regions": [{"id": "us1", "status": "live", "api_url": server.url}]})
            elif route.endswith("/logs"):
                reply.sse([("done", {})])
            elif route.endswith("/exec"):
                reply.json(202, {"run_id": "r", "status": "queued"})
            elif route == "GET /api/v1/sandbox/runs/{}":
                reply.json(200, {"id": "r", "status": "succeeded", "exit_code": 0})
            elif route.endswith("/fork") or "/forks/" in route:
                reply.json(201 if route.endswith("/fork") else 200, {"id": "f", "parent_id": "x", "status": "done",
                           "requested": 1, "started": 1, "children": [{"id": "c", "status": "running"}]})
            elif route.endswith("/snapshots"):
                reply.json(200, {"snapshots": []})
            elif route.endswith("/instances") and method == "GET":
                reply.json(200, {"data": []})
            elif route.endswith("/files") and method == "GET":
                reply.json(200, {"type": "file", "content": ""})
            elif route.endswith("/pools"):
                reply.json(200, {"pools": []})
            elif route.endswith("/leases") and method == "GET":
                reply.json(200, {"leases": []})
            elif "/build/" in route:
                reply.json(200, lease)
            elif method == "DELETE":
                reply.json(204)
            elif "/svc/objects/" in route:
                reply.json(200, {})
            elif route.endswith("/content"):
                reply.json(200, {})
            elif route.endswith("/preview-links") and method == "GET":
                reply.json(200, {"preview_links": []})
            elif route.endswith("/ports") and method == "GET":
                reply.json(200, {"ports": []})
            elif route.endswith("/webhooks") and method == "GET":
                reply.json(200, {"webhooks": []})
            elif route.endswith("/templates") and method == "GET":
                reply.json(200, {"data": []})
            elif route.endswith("/snapshots") and False:
                reply.json(200, {})
            else:
                reply.json(200, {"id": "x", "status": "running"})

        server.on(method, pattern, handler)
    yield server
    server.stop()


def test_sdk_calls_exactly_the_listed_routes(api: MockServer) -> None:
    c = Sandscale(api_key="k", base_url=api.url, org_id="o")
    s = c.sandboxes
    s.create(region="us")
    s.list()
    s.activity()
    s.compute_activity()
    s.network("x")
    s.add_hosts("x", ["huggingface.co"])
    s.remove_host("x", "huggingface.co")
    s.get("x")
    s.stop("x")
    s.pause("x")
    s.resume("x")
    s.keep_awake("x", 60, reason="dev server")
    s.prepare("x")
    s.snapshot("x")
    s.list_snapshots("x")
    fork = s.fork("x", 1, vault_env=[{"name": "A", "path": "secret/data/a", "field": "v"}])
    assert fork.children[0].id == "c"
    s.fork("x", 1, for_user="bob@example.com", copy_acknowledged=True)
    s.get_fork("f")
    s.join_private_network("x")
    s.leave_private_network("x")
    s.services("x")
    s.set_services("x", [{"name": "db", "port": 5432}])
    c.private_networks.list()
    c.private_networks.get("u:me")
    c.private_networks.kill("u:me")
    c.private_networks.lift("u:me")
    c.private_networks.kill_all()
    c.private_networks.lift_all()
    c.private_networks.get_policy()
    c.private_networks.set_policy("off")
    s.run("x", ["true"])
    s.run_batch("x", [["true"]])
    s.batch("x", "y")
    s.run("x", ["true"], on_stdout=lambda _d: None)
    list(s.logs("x", "r"))
    s.write_file("x", "/workspace/a", "a")
    s.read_file("x", "/workspace/a")
    s.attach_volume("x", "v", "/data")
    s.list_attachments("x")
    s.commit_volume("x", "v")
    s.detach_volume("x", "v", commit=False)
    s.restore_cache("x", ecosystem="npm", lockfile="/workspace/package-lock.json")
    s.save_cache("x", ecosystem="npm", lockfile="/workspace/package-lock.json")
    c.volumes.create("deps", max_bytes=1)
    c.volumes.list()
    c.volumes.get("v")
    c.volumes.delete("v")
    c.caches.list()
    c.caches.delete("c")
    w = c.workspaces
    w.list()
    w.get("w")
    w.start("w")
    w.stop("w")
    w.connect_info("w")
    b = c.build_hosts
    b.list_pools()
    b.list()
    b.start("p")
    b.get("l")
    b.stop("l")
    b.connect_info("l")
    b.ssh_certificate("l", "ssh-ed25519 AAAA")
    s.expose_port("x", 8080)
    s.list_ports("x")
    s.close_port("x", 8080)
    s.create_preview_link("x", 8080, visibility="team")
    s.list_preview_links("x")
    s.revoke_preview_link("x", "k")
    s.ssh_info("x")
    s.ssh_certificate("x", "ssh-ed25519 AAAA")
    c.snapshots.list()
    c.snapshots.get("s")
    c.snapshots.delete("s")
    c.templates.create(name="tt", image="r/x@sha256:1")
    c.templates.list()
    c.templates.get("t")
    c.templates.delete("t")
    c.templates.build_status("t")
    c.policy.get()
    c.policy.set(max_cpu=1)
    c.webhooks.list()
    c.webhooks.create(url="https://h.test/x", events=["sandbox.created"])
    c.webhooks.event_types()
    c.webhooks.get("w")
    c.webhooks.delete("w")
    c.webhooks.rotate_secret("w")
    c.webhooks.test("w")
    c.webhooks.list_deliveries("w")
    c.webhooks.redeliver("w", "d")
    c.execute("return 1")
    c.tasks.get("t")
    c.search('return api.find("box")')
    c.code_policy.get()
    c.code_policy.set([])
    c.traces.list()
    c.traces.get("a" * 32)
    c.traces.get_export()
    c.traces.set_export(protocol="otlp_http", endpoint="https://o.test")
    c.traces.delete_export()
    c.traces.test_export()
    o = c.objects
    o.create_bucket("b")
    o.list_buckets()
    o.get_bucket("b")
    o.update_bucket("b", presign=True)
    o.delete_bucket("b")
    o.put_lifecycle("b", [])
    o.get_lifecycle("b")
    o.delete_lifecycle("b")
    o.put_policy("b", "{}")
    o.get_policy("b")
    o.delete_policy("b")
    o.create_access_key()
    o.list_access_keys()
    o.update_access_key("k", "Inactive")
    o.delete_access_key("k")
    o.limits()
    w.create(name="n", template_id="t")
    w.update("w", name="m")
    w.delete("w")
    w.rebuild("w")
    w.open_link("w", "vscode")
    w.list_backups("w")
    w.create_backup("w")
    w.verify_backup("bk")
    w.list_apps("w")
    w.share_app("w", "web", "org")
    b.renew("l", 60)
    b.kill("l")
    b.list_runs("l")
    b.get_run("l", "r")
    b.list_artifacts("l")
    b.get_artifact("l", "a")
    b.download_artifact("l", "a")
    b.delete_artifact("l", "a")
    b.list_caches("l")
    b.list_pool_caches("p")
    b.purge_pool_cache("p", "npm")
    c.lab_hosts.list()
    c.lab_hosts.get("h")
    c.lab_hosts.revoke("h")
    c.agent_cloud.create_task(repository="r", brief="b", engine="codex")
    c.agent_cloud.list_tasks()
    c.agent_cloud.get_task("t")
    c.agent_cloud.cancel_task("t")
    a = c.account
    a.billing()
    a.open_source_program()
    a.holiday_boost()
    a.change_plan(plan="pro")
    a.set_overage(True)
    a.cancel_pending_plan_change()
    a.checkout(plan="pro", interval="month")
    a.usage()
    a.identity()
    a.github_start()
    a.github_complete("c", "s")
    a.regions()
    a.list_api_keys()
    a.create_api_key(name="n", expires_at="2027-01-01T00:00:00Z")
    a.rotate_api_key("k")
    a.delete_api_key("k")
    s.set_timeout("x", 60)
    s.stat("x", "/workspace/a")
    s.remove("x", "/workspace/a", recursive=True)
    s.rename("x", "/workspace/a", "/workspace/b")
    s.make_dir("x", "/workspace/d")
    s.list_tree("x", "/workspace", depth=2)
    s.write_files("x", [("a.txt", "a")])
    s.list_forks("x")
    s.metrics("x")
    s.list_commands("x")
    s.cancel_run("r")
    s.start_command("x", ["true"]).wait()
    n = c.network
    n.overview()
    n.effective(service="workspaces")
    n.check("pypi.org", 443)
    n.presets()
    n.box("sandbox", "x")
    n.box_check("workspace", "w", "pypi.org")
    n.agent_hosts(box_kind="sandbox", box_id="x")
    n.traffic(group_by="host")
    n.people()
    n.defaults.get()
    n.defaults.set("sandboxes", "none")
    n.defaults.clear("sandboxes")
    n.settings.get()
    n.settings.set("org", "allowlist")
    n.settings.clear("org")
    for level, scope in (("service", "workstations"), ("project", "p"), ("team", "t"), ("person", "u")):
        n.settings.set(level, "none", scope=scope)
        n.settings.clear(level, scope=scope)
    n.open_workspace("w")
    s.discord_connections()
    s.discord_channels("1200000000000000001")
    s.post_discord_message("1200000000000000001", "1300000000000000001", "done")
    called = {re.sub(r"/orgs/[^/]+", "/orgs/{}", r.route) for r in api.requests}
    assert sorted(called) == sorted(ROUTES)
