"""Hermes Entropy Shield — Offline Shannon entropy, deobfuscation, and JWT auditor plugin."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .schemas import (
    ENTROPY_ANALYZE_SCHEMA,
    ENTROPY_DEOBFUSCATE_SCHEMA,
    ENTROPY_INSPECT_JWT_SCHEMA,
    ENTROPY_SHIELD_STATS_SCHEMA,
)
from .tools import (
    TOOLSET_NAME,
    bind_runtime,
    handle_entropy_analyze,
    handle_entropy_command,
    handle_entropy_deobfuscate,
    handle_entropy_inspect_jwt,
    handle_entropy_shield_stats,
    on_transform_tool_result,
    unbind_runtime,
)

__version__ = "1.1.0"
SKILL_NAME = "entropy-shield"
SKILL_DESCRIPTION = (
    "Offline Shannon entropy profiling, bounded multi-layer deobfuscation "
    "(url/base64/hex/unicode/html), and RFC 7519 JWT security auditing."
)


def register(ctx: Any) -> None:
    """Register Entropy Shield tools, hook, slash command, and skill with Hermes."""
    bind_runtime(ctx)

    ctx.register_tool(
        name="entropy_analyze",
        toolset=TOOLSET_NAME,
        schema=ENTROPY_ANALYZE_SCHEMA,
        handler=handle_entropy_analyze,
        description=ENTROPY_ANALYZE_SCHEMA["description"],
    )
    ctx.register_tool(
        name="entropy_deobfuscate",
        toolset=TOOLSET_NAME,
        schema=ENTROPY_DEOBFUSCATE_SCHEMA,
        handler=handle_entropy_deobfuscate,
        description=ENTROPY_DEOBFUSCATE_SCHEMA["description"],
    )
    ctx.register_tool(
        name="entropy_inspect_jwt",
        toolset=TOOLSET_NAME,
        schema=ENTROPY_INSPECT_JWT_SCHEMA,
        handler=handle_entropy_inspect_jwt,
        description=ENTROPY_INSPECT_JWT_SCHEMA["description"],
    )
    ctx.register_tool(
        name="entropy_shield_stats",
        toolset=TOOLSET_NAME,
        schema=ENTROPY_SHIELD_STATS_SCHEMA,
        handler=handle_entropy_shield_stats,
        description=ENTROPY_SHIELD_STATS_SCHEMA["description"],
    )

    ctx.register_hook("transform_tool_result", on_transform_tool_result)

    register_command = getattr(ctx, "register_command", None)
    if callable(register_command):
        register_command(
            "entropy",
            handle_entropy_command,
            description="Offline Shannon entropy profiler, safe deobfuscator, and RFC 7519/7515 JWT auditor",
            args_hint="[analyze <text> | decode <text> | jwt <token> | stats | mode | help]",
        )

    register_skill = getattr(ctx, "register_skill", None)
    skill_path = Path(__file__).resolve().parent / "skills" / SKILL_NAME / "SKILL.md"
    if callable(register_skill) and skill_path.is_file():
        register_skill(
            SKILL_NAME,
            skill_path,
            description=SKILL_DESCRIPTION,
        )

    on_unload = getattr(ctx, "on_unload", None)
    if callable(on_unload):
        on_unload(unbind_runtime)
