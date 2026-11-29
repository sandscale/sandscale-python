# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
"""An OpenAI Agents SDK SandboxAgent that works in a Sandscale sandbox.

    pip install "sandscale[openai-agents]"
    export SANDSCALE_API_KEY=... OPENAI_API_KEY=...
    python examples/openai_agents_sandbox.py
"""

import asyncio

from agents import Runner
from agents.run import RunConfig
from agents.sandbox import Manifest, SandboxAgent, SandboxRunConfig

from sandscale.integrations.openai_agents import SandscaleSandboxClient, SandscaleSandboxClientOptions


async def main() -> None:
    agent = SandboxAgent(
        name="builder",
        instructions="Work in the workspace. Write the code, run it and report what it printed.",
        default_manifest=Manifest(),
    )
    config = RunConfig(
        sandbox=SandboxRunConfig(
            client=SandscaleSandboxClient(),
            options=SandscaleSandboxClientOptions(template="builtin:python", timeout_seconds=900),
        )
    )
    result = await Runner.run(agent, "Write primes.py printing the primes below 50 and run it.", run_config=config)
    print(result.final_output)


asyncio.run(main())
