"""Strix as an MCP server: the MCP client's own model drives the pentest.

Instead of Strix calling an LLM, an MCP client (e.g. Claude Code) acts as the
agent and calls Strix's tools: sandbox shell, Caido proxy, vulnerability
reporting, and the skill library. No ``STRIX_LLM`` / ``LLM_API_KEY`` is used.

Run with ``strix-mcp`` (stdio transport) and register it in the client, e.g.::

    claude mcp add strix -- uv run --directory /path/to/strix strix-mcp

One scan is active per server process. Artifacts land in
``./strix_runs/<run-name>/`` relative to the server's working directory
(override with ``STRIX_MCP_RUNS_CWD``).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import os
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import mcp.types as mcp_types
from agents import RunContextWrapper, function_tool
from agents.tool import FunctionTool, invoke_function_tool
from agents.tool_context import ToolContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from strix.config import load_settings
from strix.core.paths import runtime_state_dir
from strix.interface.utils import (
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    dedupe_local_targets,
    generate_run_name,
    infer_target_type,
    rewrite_localhost_targets,
)
from strix.report.state import ReportState, get_global_report_state, set_global_report_state
from strix.runtime import session_manager
from strix.skills import get_available_skills, load_skills, validate_requested_skills
from strix.tools.notes.tools import hydrate_notes_from_disk
from strix.tools.proxy.tools import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
from strix.tools.reporting.tool import (
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)


logger = logging.getLogger("strix.mcp_server")

SERVER_NAME = "strix"
_AGENT_ID = "mcp-client"
_MAX_OUTPUT_CHARS = 30_000
_DEFAULT_EXEC_TIMEOUT_S = 120
_MAX_EXEC_TIMEOUT_S = 1800
_HOST_GATEWAY_HOSTNAME = "host.docker.internal"

SERVER_INSTRUCTIONS = """\
Strix pentest toolkit. You are the pentest agent; these tools give you a Kali-like
Docker sandbox with security tooling, an intercepting HTTP proxy (Caido), a
skill library with testing methodology, and structured vulnerability reporting.

Workflow:
1. start_scan(targets=[...]) — only targets the user is authorized to test.
   Local directories are mounted at /workspace/<name>; git repos are cloned.
2. list_skills / load_skill — pull methodology for the tech and vuln classes
   at hand (e.g. "sql_injection", "xss", "idor", "nextjs").
3. sandbox_exec — run recon and exploitation tools inside the sandbox
   (nmap, ffuf, sqlmap, nuclei, katana, httpx, python3, agent-browser, ...).
   All HTTP(S) from the sandbox goes through Caido; inspect it with
   list_requests / view_request and replay with repeat_request.
4. create_vulnerability_report — only for validated findings with a working
   PoC and evidence. Low-confidence guesses are not findings.
5. finish_scan — writes the final report and stops the sandbox.
"""


@dataclass
class _ScanSession:
    run_name: str
    targets_info: list[dict[str, Any]]
    local_sources: list[dict[str, Any]]
    bundle: dict[str, Any]
    report_state: ReportState
    context: dict[str, Any] = field(default_factory=dict)


_SCAN: _ScanSession | None = None
_SCAN_LOCK = asyncio.Lock()


def _truncate(text: str, limit: int = _MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    head = limit * 2 // 3
    tail = limit - head
    omitted = len(text) - limit
    return f"{text[:head]}\n\n... [{omitted} chars omitted] ...\n\n{text[-tail:]}"


def _require_scan() -> _ScanSession:
    if _SCAN is None:
        raise RuntimeError("No active scan. Call start_scan first.")
    return _SCAN


def _resolve_image() -> str:
    image = load_settings().runtime.image
    if not image:
        raise RuntimeError("strix_image is not configured. Set it in ~/.strix/cli-config.json.")
    return image


def _build_targets(targets: list[str], run_name: str) -> list[dict[str, Any]]:
    targets_info: list[dict[str, Any]] = []
    for target in targets:
        target_type, details = infer_target_type(target)
        if target_type == "api_spec":
            raise ValueError(
                f"API spec targets are not supported over MCP yet: {target}. "
                "Pass the directory containing the spec instead."
            )
        targets_info.append(
            {"type": target_type, "details": dict(details), "original": target.strip()}
        )

    targets_info = dedupe_local_targets(targets_info)
    assign_workspace_subdirs(targets_info)
    rewrite_localhost_targets(targets_info, _HOST_GATEWAY_HOSTNAME)

    for info in targets_info:
        if info["type"] == "repository":
            details = info["details"]
            details["cloned_repo_path"] = clone_repository(
                details["target_repo"], run_name, details.get("workspace_subdir")
            )
    return targets_info


def _describe_targets(targets_info: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for info in targets_info:
        details = info["details"]
        subdir = details.get("workspace_subdir")
        if subdir:
            lines.append(f"- {info['original']} ({info['type']}) -> /workspace/{subdir}")
        else:
            value = details.get("target_url") or details.get("target_ip") or info["original"]
            lines.append(f"- {value} ({info['type']})")
    return lines


# --------------------------------------------------------------------------- #
# Native MCP tools (defined as SDK function tools so one bridge serves all).
# --------------------------------------------------------------------------- #


@function_tool(timeout=900)
async def start_scan(
    ctx: RunContextWrapper,
    targets: list[str],
    run_name: str | None = None,
    instruction: str | None = None,
    proxy: bool = True,
) -> str:
    """Start a pentest: create the run directory and bring up the Docker sandbox.

    Only scan targets the user is authorized to test.

    Args:
        targets: URLs, domains, IPs, git repo URLs, or local directories.
        run_name: Optional run name (directory under ./strix_runs/).
        instruction: Optional scope notes / instructions saved with the run.
        proxy: Route sandbox HTTP(S) through the Caido proxy (default true).
    """
    del ctx
    global _SCAN  # noqa: PLW0603
    async with _SCAN_LOCK:
        if _SCAN is not None:
            return (
                f"A scan is already active ({_SCAN.run_name}). "
                "Call finish_scan or stop_scan before starting another."
            )
        if not targets:
            return "start_scan: at least one target is required."

        probe = [{"type": "web_application", "details": {}, "original": t} for t in targets]
        name = (run_name or "").strip() or generate_run_name(probe)
        targets_info = await asyncio.to_thread(_build_targets, targets, name)
        local_sources = collect_local_sources(targets_info)

        report_state = ReportState(name)
        report_state.hydrate_from_run_dir()
        report_state.set_scan_config(
            {
                "scan_id": name,
                "targets": targets_info,
                "user_instructions": instruction or "",
                "run_name": name,
                "scan_mode": "mcp",
                "non_interactive": False,
                "local_sources": local_sources,
            }
        )
        report_state.save_run_data()
        set_global_report_state(report_state)

        state_dir = runtime_state_dir(report_state.get_run_dir())
        state_dir.mkdir(parents=True, exist_ok=True)
        hydrate_notes_from_disk(state_dir)

        try:
            bundle = await session_manager.create_or_reuse(
                name,
                image=_resolve_image(),
                local_sources=local_sources,
                proxy=proxy,
            )
        except BaseException:
            report_state.cleanup(status="failed")
            set_global_report_state(None)
            raise

        _SCAN = _ScanSession(
            run_name=name,
            targets_info=targets_info,
            local_sources=local_sources,
            bundle=bundle,
            report_state=report_state,
            context={"caido_client": bundle.get("caido_client"), "agent_id": _AGENT_ID},
        )

    run_dir = report_state.get_run_dir()
    lines = [
        f"Scan '{name}' started. Sandbox is up.",
        f"Artifacts: {run_dir}",
        "Targets:",
        *_describe_targets(targets_info),
        "",
        "Proxy: " + ("Caido intercepting sandbox HTTP(S)" if proxy else "disabled"),
        "Next: load_skill for methodology, then sandbox_exec for recon.",
    ]
    return "\n".join(lines)


@function_tool(timeout=_MAX_EXEC_TIMEOUT_S + 30)
async def sandbox_exec(
    ctx: RunContextWrapper,
    command: str,
    timeout_seconds: int = _DEFAULT_EXEC_TIMEOUT_S,
    workdir: str | None = None,
) -> str:
    """Run a shell command inside the scan's Docker sandbox (sh -lc).

    The sandbox has security tooling (nmap, ffuf, sqlmap, nuclei, katana, httpx,
    python3, agent-browser, ...). Sources are under /workspace. HTTP(S) traffic
    is routed through the Caido proxy automatically. Output is truncated to
    ~30k chars; redirect large output to a file and grep/head it.

    Args:
        command: Shell command line to run.
        timeout_seconds: Wall-clock limit (default 120, max 1800).
        workdir: Optional working directory (default /workspace).
    """
    del ctx
    scan = _require_scan()
    timeout = max(1, min(int(timeout_seconds), _MAX_EXEC_TIMEOUT_S))
    cwd = workdir or "/workspace"
    script = f"cd {json.dumps(cwd)} && {command}"
    session = scan.bundle["session"]
    try:
        result = await session.exec(script, timeout=timeout)
    except TimeoutError:
        return f"Command timed out after {timeout}s. Run long jobs in the background (nohup ... &)."
    stdout = result.stdout.decode("utf-8", errors="replace")
    stderr = result.stderr.decode("utf-8", errors="replace")
    parts = [f"exit_code: {result.exit_code}"]
    if stdout:
        parts.append(f"stdout:\n{stdout}")
    if stderr:
        parts.append(f"stderr:\n{stderr}")
    return _truncate("\n".join(parts))


@function_tool(timeout=60)
async def sandbox_write_file(ctx: RunContextWrapper, path: str, content: str) -> str:
    """Write a text file inside the sandbox (e.g. an exploit script or wordlist).

    Args:
        path: Absolute path inside the sandbox, e.g. /workspace/poc.py.
        content: File contents.
    """
    del ctx
    scan = _require_scan()
    if not path.startswith("/"):
        return "sandbox_write_file: path must be absolute."
    session = scan.bundle["session"]
    parent = str(Path(path).parent)
    await session.exec("mkdir", "-p", parent, timeout=30)
    await session.write(Path(path), io.BytesIO(content.encode("utf-8")))
    return f"Wrote {len(content)} chars to {path}"


@function_tool(timeout=10)
async def list_skills(ctx: RunContextWrapper) -> str:
    """List the Strix skill library (testing methodology packs) by category."""
    del ctx
    grouped = get_available_skills()
    lines: list[str] = []
    for category in sorted(grouped):
        lines.append(f"## {category}")
        for skill in sorted(grouped[category], key=lambda s: s["name"]):
            desc = skill.get("description") or ""
            lines.append(f"- {skill['name']}: {desc}" if desc else f"- {skill['name']}")
    return "\n".join(lines) or "No skills found."


@function_tool(timeout=10)
async def load_skill(ctx: RunContextWrapper, skills: list[str]) -> str:
    """Load the markdown body of up to 5 skills (methodology, payloads, tool usage).

    Args:
        skills: Skill names from list_skills, e.g. ["sql_injection", "nextjs"].
    """
    del ctx
    requested = list(skills or [])
    err = validate_requested_skills(requested)
    if err:
        return f"load_skill: {err}"
    contents = load_skills(requested, supports_images=True, coverage_tools=False)
    if not contents:
        return "load_skill: no content loaded for requested skills."
    return "\n\n---\n\n".join(f"## Skill: {n}\n\n{b}" for n, b in contents.items())


@function_tool(timeout=10)
async def scan_status(ctx: RunContextWrapper) -> str:
    """Show the active scan, its targets, and reported findings so far."""
    del ctx
    if _SCAN is None:
        return "No active scan."
    scan = _SCAN
    reports = scan.report_state.get_existing_vulnerabilities()
    lines = [
        f"Run: {scan.run_name}",
        f"Artifacts: {scan.report_state.get_run_dir()}",
        "Targets:",
        *_describe_targets(scan.targets_info),
        f"Findings: {len(reports)}",
    ]
    lines.extend(f"- {r.get('id')} [{r.get('severity')}] {r.get('title')}" for r in reports)
    return "\n".join(lines)


async def _teardown(status: str | None) -> str:
    global _SCAN  # noqa: PLW0603
    scan = _SCAN
    if scan is None:
        return ""
    _SCAN = None
    with contextlib.suppress(Exception):
        await session_manager.cleanup(scan.run_name)
    if status is not None:
        scan.report_state.cleanup(status=status)
    set_global_report_state(None)
    return str(scan.report_state.get_run_dir())


@function_tool(timeout=300)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
) -> str:
    """Finalize the scan: write penetration_test_report.md and stop the sandbox.

    Args:
        executive_summary: Non-technical summary of the engagement and risk.
        methodology: What was tested and how (scope, tools, coverage gaps).
        technical_analysis: Technical narrative of findings and attack chains.
        recommendations: Prioritized remediation guidance.
    """
    del ctx
    scan = _require_scan()
    scan.report_state.update_scan_final_fields(
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
    )
    count = len(scan.report_state.get_existing_vulnerabilities())
    run_dir = await _teardown(status=None)
    return (
        f"Scan finished with {count} finding(s). Artifacts in {run_dir}: "
        "penetration_test_report.md, vulnerabilities/, vulnerabilities.json, "
        "findings.sarif, run.json."
    )


@function_tool(timeout=120)
async def stop_scan(ctx: RunContextWrapper) -> str:
    """Abort the active scan without a final report and stop the sandbox."""
    del ctx
    if _SCAN is None:
        return "No active scan."
    run_dir = await _teardown(status="stopped")
    return f"Scan stopped. Partial artifacts in {run_dir}."


def _bridged_strix_tools() -> list[FunctionTool]:
    return [
        list_requests,
        view_request,
        repeat_request,
        list_sitemap,
        view_sitemap_entry,
        scope_rules,
        create_vulnerability_report,
        update_vulnerability_report,
        delete_vulnerability_report,
        list_reports,
        get_report,
    ]


_NATIVE_TOOLS: list[FunctionTool] = [
    start_scan,
    sandbox_exec,
    sandbox_write_file,
    list_skills,
    load_skill,
    scan_status,
    finish_scan,
    stop_scan,
]
_SCANLESS_TOOLS = {"start_scan", "list_skills", "load_skill", "scan_status", "stop_scan"}


# --------------------------------------------------------------------------- #
# SDK FunctionTool -> MCP bridge
# --------------------------------------------------------------------------- #


def _is_nullable(schema: dict[str, Any]) -> bool:
    if schema.get("type") == "null":
        return True
    if isinstance(schema.get("type"), list) and "null" in schema["type"]:
        return True
    return any(isinstance(opt, dict) and _is_nullable(opt) for opt in schema.get("anyOf", []))


def mcp_input_schema(tool: FunctionTool) -> dict[str, Any]:
    """Return the tool's JSON schema with nullable params made optional.

    Strict-mode SDK schemas list every parameter as required (optional ones as
    ``T | null``). MCP clients treat ``required`` literally, so nullable and
    defaulted params are dropped from it; the SDK's pydantic model fills them.
    """
    schema: dict[str, Any] = json.loads(json.dumps(tool.params_json_schema))
    props: dict[str, Any] = schema.get("properties") or {}
    required = [
        name
        for name in schema.get("required") or []
        if name in props and not _is_nullable(props[name]) and "default" not in props[name]
    ]
    schema["required"] = required
    return schema


def _fill_nullable_args(tool: FunctionTool, args: dict[str, Any]) -> dict[str, Any]:
    if not tool.strict_json_schema:
        return args
    props: dict[str, Any] = tool.params_json_schema.get("properties") or {}
    filled = dict(args)
    for name in tool.params_json_schema.get("required") or []:
        if name not in filled and name in props and _is_nullable(props[name]):
            filled[name] = None
    return filled


async def call_bridged_tool(tool: FunctionTool, arguments: dict[str, Any]) -> str:
    if tool.name not in _SCANLESS_TOOLS and _SCAN is None:
        return f"{tool.name}: no active scan. Call start_scan first."
    context = dict(_SCAN.context) if _SCAN is not None else {"agent_id": _AGENT_ID}
    raw = json.dumps(_fill_nullable_args(tool, arguments or {}))
    tool_ctx: ToolContext[Any] = ToolContext(
        context=context,
        tool_name=tool.name,
        tool_call_id=f"mcp-{uuid.uuid4().hex[:12]}",
        tool_arguments=raw,
    )
    try:
        result = await invoke_function_tool(function_tool=tool, context=tool_ctx, arguments=raw)
    except Exception as exc:
        logger.exception("Tool %s failed", tool.name)
        return f"{tool.name} failed: {type(exc).__name__}: {exc}"
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, default=str, indent=2)
    except (TypeError, ValueError):
        return str(result)


def all_tools() -> dict[str, FunctionTool]:
    return {tool.name: tool for tool in [*_NATIVE_TOOLS, *_bridged_strix_tools()]}


def build_server() -> Server:
    tools = all_tools()
    server: Server = Server(SERVER_NAME, instructions=SERVER_INSTRUCTIONS)

    @server.list_tools()  # type: ignore[no-untyped-call,untyped-decorator]
    async def _list_tools() -> list[mcp_types.Tool]:
        return [
            mcp_types.Tool(
                name=tool.name,
                description=tool.description,
                inputSchema=mcp_input_schema(tool),
            )
            for tool in tools.values()
        ]

    @server.call_tool()  # type: ignore[untyped-decorator]
    async def _call_tool(name: str, arguments: dict[str, Any]) -> list[mcp_types.TextContent]:
        tool = tools.get(name)
        if tool is None:
            raise ValueError(f"Unknown tool: {name}")
        text = await call_bridged_tool(tool, arguments)
        return [mcp_types.TextContent(type="text", text=text)]

    return server


def _configure_logging() -> None:
    # stdout carries the MCP protocol; every log line must go to stderr.
    level = os.environ.get("STRIX_MCP_LOG_LEVEL", "WARNING").upper()
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, level, logging.WARNING),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


async def _serve() -> None:
    server = build_server()
    try:
        async with stdio_server() as (read_stream, write_stream):
            await server.run(read_stream, write_stream, server.create_initialization_options())
    finally:
        if _SCAN is not None:
            await _teardown(status="interrupted")
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.cleanup()


def main() -> None:
    _configure_logging()
    runs_cwd = os.environ.get("STRIX_MCP_RUNS_CWD")
    if runs_cwd:
        os.chdir(Path(runs_cwd).expanduser())
    asyncio.run(_serve())


if __name__ == "__main__":
    main()
