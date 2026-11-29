# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""Adapters that let agent frameworks run their code in Sandscale sandboxes.

- ``sandscale.integrations.langchain``: a LangChain Deep Agents sandbox backend
  (``SandscaleSandbox``) and a LangChain toolkit (``SandscaleToolkit``). Install
  ``sandscale[langchain]``.
- ``sandscale.integrations.openai_agents``: a sandbox client for the OpenAI Agents SDK's
  ``SandboxAgent`` (``SandscaleSandboxClient``). Install ``sandscale[openai-agents]``.

Each adapter only calls the Sandscale SDK: the server decides plans, limits and policy as for
any other caller, and the API key never enters the sandbox.
"""
