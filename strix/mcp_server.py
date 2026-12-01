"""Strix as an MCP server: the MCP client's own model drives the pentest.

Instead of Strix calling an LLM, an MCP client (e.g. Claude Code) acts as the
agent and calls Strix's tools: sandbox shell, Caido proxy, vulnerability
reporting, and the skill library. No ``STRIX_LLM`` / ``LLM_API_KEY`` is used.

To stay close to the CLI, the server also exposes the real agent's working
tools (todos, notes, coverage, threat model, test objects, dependency reports),
an agent graph (``register_agent`` / ``agent_finish`` / ``view_agent_graph``)
that the client fills with its own subagents, and ``get_agent_prompt``, which
renders the CLI's actual system prompt (scan mode, whitebox and root skills
included) for each agent. Every scan-state tool takes an optional ``agent``
argument so work is attributed to the calling agent, as in the CLI.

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

from strix.agents.prompt import render_system_prompt
from strix.config import load_settings
from strix.core.agents import AgentCoordinator
from strix.core.inputs import build_root_task, build_scan_targets, build_scope_context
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
from strix.tools.coverage.tools import (
    hydrate_coverage_from_disk,
    list_coverage,
    record_coverage,
    update_coverage,
)
from strix.tools.finish.tool import _coverage_summary
from strix.tools.notes.tools import (
    create_note,
    delete_note,
    get_note,
    hydrate_notes_from_disk,
    list_notes,
    update_note,
)
from strix.tools.proxy.tools import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
from strix.tools.reporting.tool import (
    create_dependency_report,
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from strix.tools.test_objects.tools import (
    hydrate_test_objects_from_disk,
    register_test_object,
    seed_provisioned_accounts,
)
from strix.tools.threat_model.tools import (
    amend_threat_model,
    get_threat_model,
    hydrate_threat_models_from_disk,
    save_threat_model,
)
from strix.tools.todo.tools import (
    create_todo,
    delete_todo,
    hydrate_todos_from_disk,
    list_todos,
    mark_todo_done,
    mark_todo_pending,
    update_todo,
)


logger = logging.getLogger("strix.mcp_server")

SERVER_NAME = "strix"
_AGENT_ID = "mcp-client"
_MAX_OUTPUT_CHARS = 30_000
_DEFAULT_EXEC_TIMEOUT_S = 120
_MAX_EXEC_TIMEOUT_S = 1800
_HOST_GATEWAY_HOSTNAME = "host.docker.internal"
_ROOT_AGENT_ID = "root"
_ROOT_AGENT_NAME = "Root Agent"
_SCAN_MODES = ("quick", "standard", "deep")
_LIVE_STATUSES = {"running", "waiting"}

SERVER_INSTRUCTIONS = """\
Strix pentest toolkit. You are the pentest agent; these tools give you a Kali-like
Docker sandbox with security tooling, an intercepting HTTP proxy (Caido), a
skill library with testing methodology, and structured vulnerability reporting.

Workflow (mirrors `strix --scan-mode <mode>`):
1. start_scan(targets=[...], scan_mode="deep"|"standard"|"quick") — only
   targets the user is authorized to test. Local directories are mounted at
   /workspace/<name>; git repos are cloned. The caller becomes the root agent.
2. get_agent_prompt() — the CLI's real root system prompt for this scan
   (scan-mode, whitebox and coordination skills, scope, task) plus how its
   tool names map onto this MCP. Follow it as your operating instructions.
3. Delegate like the CLI: register_agent(name, task, skills) for each
   specialist, then run each one as a client subagent that first calls
   get_agent_prompt(agent=<id>) and passes agent=<id> on every strix call.
   Specialists end with agent_finish; check view_agent_graph.
4. sandbox_exec for recon/exploitation (nmap, ffuf, sqlmap, nuclei, katana,
   httpx, python3, agent-browser, ...); HTTP(S) goes through Caido
   (list_requests / view_request / repeat_request).
5. Track work with todos, notes, record_coverage and the threat model; file
   only validated findings with create_vulnerability_report
   (create_dependency_report for known-CVE dependencies). Automatic LLM
   dedupe is off over MCP: call list_reports before filing.
6. finish_scan — refuses while registered agents are still running; returns
   coverage gaps; writes the final report and stops the sandbox.
"""

_TOOL_MAPPING = """## Running inside strix-mcp (read first)

You are running through the Strix MCP server, not the Strix CLI. The
methodology below is the CLI's own and applies unchanged; only the tool
plumbing differs. Map every tool the prompt mentions like this:

- `exec_command` / `write_stdin` -> `sandbox_exec` (non-interactive `sh -lc`).
  For long jobs start them with `nohup ... > /tmp/x.log 2>&1 &` and poll.
- `apply_patch` -> `sandbox_write_file`, or `sed`/`python3` via `sandbox_exec`.
- `load_skill` -> `load_skill` (same skill library).
- `create_agent` -> call `register_agent(name, task, skills, parent=<your id>)`,
  then launch a client subagent of type `strix-agent` whose prompt gives it the
  returned agent id, its task and skills. Launch independent agents in
  parallel/background, exactly as the CLI would.
- `wait_for_agents` -> wait for the client subagents' completion notices;
  `view_agent_graph` shows who is still running.
- `send_message_to_agent` -> the client's agent-messaging tool (SendMessage).
- `stop_agent` -> the client's task-stop tool, then
  `agent_finish(agent=<id>, success=false, ...)` on its behalf.
- `agent_finish` -> `agent_finish(agent=<your id>, result_summary, ...)`, then
  end your turn with the same summary as your final answer.
- `finish_scan` -> `finish_scan` (root only).
- `web_search` / `web_get_contents` -> the client's own web search / fetch tools.
- `think` -> reason normally. `wait_for_user` -> ask the user in chat (root only).
- Every other Strix tool keeps its name. Pass `agent=<your agent id>` on every
  Strix call that accepts it, so todos, notes, coverage and reports are
  attributed to you.
- Automatic duplicate detection for reports is disabled over MCP. Call
  `list_reports` before `create_vulnerability_report` and do not refile a
  root cause that already has a report; use `update_vulnerability_report`.
"""


@dataclass
class _ScanSession:
    run_name: str
    targets_info: list[dict[str, Any]]
    local_sources: list[dict[str, Any]]
    bundle: dict[str, Any]
    report_state: ReportState
    scan_mode: str = "deep"
    is_whitebox: bool = False
    proxy: bool = True
    root_task: str = ""
    scope_context: dict[str, Any] = field(default_factory=dict)
    coordinator: AgentCoordinator = field(default_factory=AgentCoordinator)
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
    scan_mode: str = "deep",
    skills: list[str] | None = None,
) -> str:
    """Start a pentest: create the run directory and bring up the Docker sandbox.

    Only scan targets the user is authorized to test. The caller becomes the
    root agent (id ``root``); call get_agent_prompt next.

    Args:
        targets: URLs, domains, IPs, git repo URLs, or local directories.
        run_name: Optional run name (directory under ./strix_runs/).
        instruction: Optional scope notes / instructions saved with the run.
        proxy: Route sandbox HTTP(S) through the Caido proxy (default true).
        scan_mode: "quick", "standard" or "deep" (default), as in the CLI.
        skills: Optional extra skills for the root agent, as `strix --skills`.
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
        mode = (scan_mode or "deep").strip().lower()
        if mode not in _SCAN_MODES:
            return f"start_scan: scan_mode must be one of {', '.join(_SCAN_MODES)}."
        root_skills = list(skills or [])
        if root_skills:
            err = validate_requested_skills(root_skills)
            if err:
                return f"start_scan: {err}"

        probe = [{"type": "web_application", "details": {}, "original": t} for t in targets]
        name = (run_name or "").strip() or generate_run_name(probe)
        targets_info = await asyncio.to_thread(_build_targets, targets, name)
        local_sources = collect_local_sources(targets_info)

        report_state = ReportState(name)
        report_state.hydrate_from_run_dir()
        scan_config: dict[str, Any] = {
            "scan_id": name,
            "targets": targets_info,
            "user_instructions": instruction or "",
            "run_name": name,
            "scan_mode": mode,
            "skills": root_skills,
            "driver": "mcp",
            "non_interactive": False,
            "local_sources": local_sources,
        }
        report_state.set_scan_config(scan_config)
        report_state.save_run_data()
        set_global_report_state(report_state)

        state_dir = runtime_state_dir(report_state.get_run_dir())
        state_dir.mkdir(parents=True, exist_ok=True)
        hydrate_todos_from_disk(state_dir)
        hydrate_notes_from_disk(state_dir)
        hydrate_test_objects_from_disk(state_dir)
        seed_provisioned_accounts(instruction or "")
        hydrate_coverage_from_disk(state_dir)
        hydrate_threat_models_from_disk(state_dir)

        coordinator = AgentCoordinator()
        coordinator.set_snapshot_path(state_dir / "agents.json")
        root_task = build_root_task(scan_config)
        await coordinator.register(
            _ROOT_AGENT_ID, _ROOT_AGENT_NAME, parent_id=None, task=root_task, skills=root_skills
        )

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
            scan_mode=mode,
            is_whitebox=any(t.get("type") == "local_code" for t in targets_info),
            proxy=proxy,
            root_task=root_task,
            scope_context=build_scope_context(scan_config),
            coordinator=coordinator,
            context={
                "caido_client": bundle.get("caido_client"),
                "sandbox_session": bundle.get("session"),
                "agent_id": _ROOT_AGENT_ID,
                "parent_id": None,
                "coordinator": coordinator,
                "scan_targets": build_scan_targets(scan_config),
                "coverage_tools": True,
            },
        )

    run_dir = report_state.get_run_dir()
    lines = [
        f"Scan '{name}' started (scan_mode={mode}). Sandbox is up.",
        f"Artifacts: {run_dir}",
        "Targets:",
        *_describe_targets(targets_info),
        "",
        "Proxy: " + ("Caido intercepting sandbox HTTP(S)" if proxy else "disabled"),
        f"You are the root agent (agent id '{_ROOT_AGENT_ID}').",
        "Next: get_agent_prompt() and follow it.",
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
        f"Scan mode: {scan.scan_mode}; whitebox: {scan.is_whitebox}",
        "Agents:",
        *(f"- {aid} [{v['status']}] {v['name']}" for aid, v in _graph_view(scan).items()),
        f"Findings: {len(reports)}",
    ]
    lines.extend(f"- {r.get('id')} [{r.get('severity')}] {r.get('title')}" for r in reports)
    return "\n".join(lines)


def _render_agent_prompt(scan: _ScanSession, agent_id: str) -> str:
    meta = scan.coordinator.metadata.get(agent_id) or {}
    is_root = agent_id == _ROOT_AGENT_ID
    prompt = render_system_prompt(
        skills=list(meta.get("skills") or []),
        scan_mode=scan.scan_mode,
        is_whitebox=scan.is_whitebox,
        is_root=is_root,
        interactive=True,
        parallel_tool_calls=True,
        system_prompt_context=scan.scope_context,
        report_tool="create_vulnerability_report",
        coverage_tools=True,
        proxy_tools=scan.proxy,
    ).replace("<cache_point>", "")
    if not prompt:
        return "get_agent_prompt: failed to render the Strix system prompt."
    name = scan.coordinator.names.get(agent_id, agent_id)
    parent = scan.coordinator.parent_of.get(agent_id)
    header = [
        _TOOL_MAPPING,
        "## Your identity",
        f'- Agent id: `{agent_id}` (pass `agent="{agent_id}"` on Strix calls)',
        f"- Name: {name}",
        f"- Role: {'root agent' if is_root else f'specialist subagent of `{parent}`'}",
        f"- Scan mode: {scan.scan_mode}; whitebox: {scan.is_whitebox}",
    ]
    task = str(meta.get("task") or "")
    footer = ["", "## Your task", task] if task else []
    return "\n".join([*header, "", "---", "", prompt, *footer])


@function_tool(timeout=30)
async def get_agent_prompt(ctx: RunContextWrapper, agent: str | None = None) -> str:
    """Return the Strix CLI's real system prompt for an agent of this scan.

    It is rendered exactly as the CLI renders it (scan-mode skill, whitebox
    skills, root coordination skill, the agent's requested skills, scope) and
    is preceded by the tool-name mapping for MCP. Treat the result as your
    operating instructions.

    Args:
        agent: Agent id from register_agent; omit for the root agent.
    """
    del ctx
    scan = _require_scan()
    agent_id = (agent or _ROOT_AGENT_ID).strip()
    if agent_id not in scan.coordinator.statuses:
        return f"get_agent_prompt: unknown agent '{agent_id}'. Call register_agent first."
    return _render_agent_prompt(scan, agent_id)


@function_tool(timeout=30)
async def register_agent(
    ctx: RunContextWrapper,
    name: str,
    task: str,
    skills: list[str] | None = None,
    parent: str | None = None,
) -> str:
    """Register a specialist agent in the scan's agent graph (CLI: create_agent).

    After registering, run it as a client subagent that calls
    get_agent_prompt(agent=<id>) first and passes agent=<id> on Strix calls.

    Args:
        name: Short descriptive agent name, e.g. "Checkout Business Logic Agent".
        task: The specific, self-contained task for this agent.
        skills: Up to 5 skill names from list_skills that the agent needs.
        parent: Parent agent id (default: root).
    """
    del ctx
    scan = _require_scan()
    agent_skills = list(skills or [])
    if agent_skills:
        err = validate_requested_skills(agent_skills)
        if err:
            return f"register_agent: {err}"
    parent_id = (parent or _ROOT_AGENT_ID).strip()
    if parent_id not in scan.coordinator.statuses:
        return f"register_agent: unknown parent '{parent_id}'."
    agent_id = f"agent_{uuid.uuid4().hex[:8]}"
    await scan.coordinator.register(
        agent_id, name.strip() or agent_id, parent_id, task=task, skills=agent_skills
    )
    return json.dumps(
        {
            "agent_id": agent_id,
            "name": name,
            "parent": parent_id,
            "skills": agent_skills,
            "next": (
                "Launch a client subagent (type strix-agent) and tell it: its agent id, "
                "to call get_agent_prompt(agent=<id>) first, and its task."
            ),
        },
        indent=2,
    )


@function_tool(timeout=30)
async def agent_finish(
    ctx: RunContextWrapper,
    agent: str,
    result_summary: str,
    findings: list[str] | None = None,
    success: bool = True,
) -> str:
    """Mark a specialist agent finished and record its result (CLI: agent_finish).

    Args:
        agent: The finishing agent's id.
        result_summary: What was tested, what was found, what remains open.
        findings: Titles of reports this agent filed, if any.
        success: False if the agent was stopped or could not complete its task.
    """
    del ctx
    scan = _require_scan()
    if agent == _ROOT_AGENT_ID:
        return "agent_finish: the root agent ends the scan with finish_scan."
    if agent not in scan.coordinator.statuses:
        return f"agent_finish: unknown agent '{agent}'."
    scan.coordinator.metadata.setdefault(agent, {}).update(
        {"result_summary": result_summary, "findings": list(findings or [])}
    )
    await scan.coordinator.set_status(agent, "completed" if success else "stopped")
    return f"Agent {agent} marked {'completed' if success else 'stopped'}."


def _graph_view(scan: _ScanSession) -> dict[str, Any]:
    coord = scan.coordinator
    return {
        aid: {
            "name": coord.names.get(aid, aid),
            "parent": coord.parent_of.get(aid),
            "status": status,
            "skills": (coord.metadata.get(aid) or {}).get("skills", []),
            "result_summary": (coord.metadata.get(aid) or {}).get("result_summary"),
        }
        for aid, status in coord.statuses.items()
    }


@function_tool(timeout=30)
async def view_agent_graph(ctx: RunContextWrapper) -> str:
    """Show every registered agent with its parent, status, skills and result."""
    del ctx
    scan = _require_scan()
    return json.dumps(_graph_view(scan), indent=2)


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
    live = [
        f"{aid} ({scan.coordinator.names.get(aid, aid)})"
        for aid, status in scan.coordinator.statuses.items()
        if aid != _ROOT_AGENT_ID and status in _LIVE_STATUSES
    ]
    if live:
        return (
            "finish_scan refused: these agents are still running: "
            + ", ".join(live)
            + ". Wait for them, or stop them and call agent_finish(success=false)."
        )
    missing = [
        label
        for label, value in (
            ("executive_summary", executive_summary),
            ("methodology", methodology),
            ("technical_analysis", technical_analysis),
            ("recommendations", recommendations),
        )
        if not value.strip()
    ]
    if missing:
        return f"finish_scan refused: empty section(s): {', '.join(missing)}."
    coverage = _coverage_summary(await scan.coordinator.snapshot())
    scan.report_state.update_scan_final_fields(
        executive_summary=executive_summary.strip(),
        methodology=methodology.strip(),
        technical_analysis=technical_analysis.strip(),
        recommendations=recommendations.strip(),
    )
    await scan.coordinator.set_status(_ROOT_AGENT_ID, "completed")
    count = len(scan.report_state.get_existing_vulnerabilities())
    run_dir = await _teardown(status=None)
    return json.dumps(
        {
            "message": f"Scan finished with {count} finding(s).",
            "artifacts": run_dir,
            "files": [
                "penetration_test_report.md",
                "vulnerabilities/",
                "vulnerabilities.json",
                "findings.sarif",
                "run.json",
            ],
            **coverage,
        },
        indent=2,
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
        create_todo,
        list_todos,
        update_todo,
        mark_todo_done,
        mark_todo_pending,
        delete_todo,
        create_note,
        list_notes,
        get_note,
        update_note,
        delete_note,
        register_test_object,
        record_coverage,
        update_coverage,
        list_coverage,
        get_threat_model,
        save_threat_model,
        amend_threat_model,
        create_dependency_report,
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
    get_agent_prompt,
    register_agent,
    agent_finish,
    view_agent_graph,
    finish_scan,
    stop_scan,
]
_SCANLESS_TOOLS = {"start_scan", "list_skills", "load_skill", "scan_status", "stop_scan"}
_NATIVE_TOOL_NAMES = {tool.name for tool in _NATIVE_TOOLS}
_AGENT_ARG = "agent"
_AGENT_ARG_SCHEMA: dict[str, Any] = {
    "type": "string",
    "description": (
        "Your agent id (from start_scan/register_agent). Attributes todos, notes, "
        "coverage and reports to you. Defaults to the root agent."
    ),
}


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
    if tool.name not in _NATIVE_TOOL_NAMES and _AGENT_ARG not in props:
        props[_AGENT_ARG] = dict(_AGENT_ARG_SCHEMA)
        schema["properties"] = props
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
    args = dict(arguments or {})
    context: dict[str, Any] = dict(_SCAN.context) if _SCAN is not None else {"agent_id": _AGENT_ID}
    if tool.name not in _NATIVE_TOOL_NAMES:
        caller = str(args.pop(_AGENT_ARG, "") or "").strip()
        if caller and _SCAN is not None:
            if caller not in _SCAN.coordinator.statuses:
                return f"{tool.name}: unknown agent '{caller}'. Use the id from register_agent."
            context["agent_id"] = caller
            context["parent_id"] = _SCAN.coordinator.parent_of.get(caller)
    raw = json.dumps(_fill_nullable_args(tool, args))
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
