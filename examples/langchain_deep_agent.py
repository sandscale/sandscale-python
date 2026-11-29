# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""A LangChain Deep Agent whose file tools and shell run in a Sandscale sandbox.

    pip install "sandscale[langchain]" langchain-anthropic
    export SANDSCALE_API_KEY=... ANTHROPIC_API_KEY=...
    python examples/langchain_deep_agent.py
"""

from deepagents import create_deep_agent

from sandscale.integrations.langchain import SandscaleSandbox

with SandscaleSandbox.create(template="builtin:python", timeout_seconds=900) as backend:
    agent = create_deep_agent(model="anthropic:claude-sonnet-4-6", backend=backend)
    result = agent.invoke({"messages": [{"role": "user", "content": "Write fib.py printing the first 20 Fibonacci numbers, run it and show the output."}]})
    print(result["messages"][-1].content)
