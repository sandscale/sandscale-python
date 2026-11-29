# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""The built-in sandbox templates every Sandscale organization can start.

``base`` is the default image: Python 3 with pip, Node.js with npm, git, curl, a C compiler, jq and
unzip. ``python`` and ``node`` are that same image; ``go`` adds the Go toolchain; ``go_postgres`` is
``go`` plus PostgreSQL 17 running on 127.0.0.1:5432 at boot (``TEST_DATABASE_URL`` set; a test database,
not durable); ``minimal`` is bare Alpine (a shell and busybox). Use them as ``sandscale.sandboxes.create(template=BUILTIN_TEMPLATES["go"])``.
"""

from __future__ import annotations

BUILTIN_TEMPLATES = {
    "base": "builtin:base",
    "python": "builtin:python",
    "node": "builtin:node",
    "go": "builtin:go",
    "go_postgres": "builtin:go-postgres",
    "minimal": "builtin:minimal",
}
