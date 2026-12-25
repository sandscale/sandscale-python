# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The built-in sandbox templates every Sandscale organization can start.

``base`` is the default image: Python 3 with pip, Node.js with npm, git, curl, a C compiler, jq and
unzip. ``python`` and ``node`` are that same image; ``go`` adds the Go toolchain; ``go_postgres`` is
``go`` plus PostgreSQL 17 running on 127.0.0.1:5432 at boot (``TEST_DATABASE_URL`` set; a test database,
not durable); ``minimal`` is bare Alpine (a shell and busybox). ``browser`` is headless Chromium with
Playwright and needs at least 1024 MB (``memory_mb``); ``desktop`` is a Linux desktop with Chromium and
needs at least 2048 MB. Both start at 2 vCPU and 2048 MB when no size is given, and a smaller
``memory_mb`` is refused with ``template_needs_more_memory``. Use them as ``sandscale.sandboxes.create(template=BUILTIN_TEMPLATES["go"])``.
"""

from __future__ import annotations

BUILTIN_TEMPLATES = {
    "base": "builtin:base",
    "python": "builtin:python",
    "node": "builtin:node",
    "go": "builtin:go",
    "go_postgres": "builtin:go-postgres",
    "docker": "builtin:docker",
    "java": "builtin:java",
    "rust": "builtin:rust",
    "ruby": "builtin:ruby",
    "php": "builtin:php",
    "dotnet": "builtin:dotnet",
    "datascience": "builtin:datascience",
    "postgres": "builtin:postgres",
    "redis": "builtin:redis",
    "mysql": "builtin:mysql",
    "minimal": "builtin:minimal",
    "browser": "builtin:browser",
    "desktop": "builtin:desktop",
}
