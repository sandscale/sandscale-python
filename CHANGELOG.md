<!-- Copyright 2026 Neural Inverse -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

## 1.2.0 - 2026-12-26

New methods; nothing existing changed shape. Compute activity needs Sandscale server 67.13.29c
or later.

- Compute activity per UTC day with the vCPU-hours each day used (`sandboxes.compute_activity`,
  `scope` `me` or `organization`).
- Network: the network service (`network`), private networks (`private_networks`, and
  `sandboxes.join_private_network` / `leave_private_network`), the network of a sandbox and its
  refused hosts (`sandboxes.network`, `add_hosts`, `remove_host`) and the organization egress
  policy (`egress`).
- Parallel work: many boxes at once (`sandboxes.create_many`) and `parallel` for fan out, wait and
  test shards.
- Bytes: downloads, event streams and uploads (`blobs`).
- Sandbox services (`sandboxes.services`, `set_services`), opening a sandbox (`open`), waiting for a
  restore (`wait_restored`), publishing through git (`git_publish`) and the repositories a source
  connection offers (`source_available_repositories`).
- Public preview status and policy (`public_preview_status`, `public_preview_policy`,
  `set_public_preview`).
- Issue trackers and Discord from a sandbox (`issue_trackers`, `link_issue`, `issue_links`,
  `unlink_issue`, `discord_connections`, `discord_channels`, `post_discord_message`).
- Build hosts: run commands on a lease host in the background and read their output.
- Workstations: a wake answers `waking` instead of timing out (`wake`).

## 1.1.0 - 2026-12-13

New methods; nothing existing changed shape.

- A sandbox handle: `sandboxes.start` and `connect` return a handle with `files`, `commands` and
  `sessions`, `is_running`, `kill`, `set_timeout`, `preview_url`, `metrics`, `fork` and `list_forks`.
  File operations: `read`, `read_stream`, `write`, `write_stream`, `write_files`, `list`, `stat`,
  `exists`, `remove`, `rename`, `make_dir`. `commands.start` returns a `CommandHandle` (`wait`,
  `kill`, `output`, `view`). `AsyncSandscale` offers the same names awaited.
- Interactive sessions on a PTY or pipes with standard input open (`sessions`), and browser
  tickets for the live view of a session (`session_ticket`).
- Several commands at once in one sandbox: `commands.run_batch` and `commands.batch`.
- Output views of a run: tail, head, range, search and errors, with numbered lines.
- Test results as data from a finished run or a report file (`test_results`).
- Templates built from a Dockerfile: `templates.build`, `build_status`, `build_logs`, `wait_for_build`.
- Git through the source connection of the organization: `box.git.grant`, `grants`, `end`,
  `pull_request`.
- Clone a repository into a sandbox through a source connection (`sandboxes.git_clone`).
- Remote Desktop into a workstation (`workstations.remote_desktop`).
- A monthly spend cap per connected AI agent (`agent_permissions.connector_spend_cap`, `set_connector_spend_cap`,
  `remove_connector_spend_cap`).
- Sandbox activity per day (`sandboxes.activity`).
- Fork a running sandbox into several, and fork one for a teammate.
  Fork for a teammate requires Sandscale server 67.12.
- Notices on run results (session ending, timeouts, memory, disk, egress refusals, spend caps).
- Grow the disk of a running sandbox (`grow_disk`), team preview links (`create_preview_link`),
  workstations, agent approvals and connectors (`agent_permissions`), workstation limits in the
  capabilities answer, and `ready` on new object storage access keys.
- Regions: `client.regions()`; a `421 wrong_region` is followed once and remembered; an unknown
  region names the regions there are.

## 1.0.0 - 2026-11-29

First public release of sandscale under the Apache-2.0 licence: sandboxes (create, run with live
output, logs, files, pause, resume, snapshot, stop, list), ports, preview links and SSH,
organization snapshots, templates and sandbox policy, webhooks with a signature verifier,
run traces and OTLP export, object storage, workspaces, build hosts, lab hosts, Agent Cloud
tasks and the account (plan, usage, regions, API keys), with typed errors for every coded API
error, a region per client and per call, and retries of safe calls only.
