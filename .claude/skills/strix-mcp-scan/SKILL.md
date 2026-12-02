---
name: strix-mcp-scan
description: Run a Strix pentest from inside Claude Code through the strix MCP server, mirroring `strix -n --scan-mode <quick|standard|deep>` — the session acts as the Strix root agent and dispatches `strix-agent` subagents as the CLI's child agents. Uses the Claude subscription instead of an LLM API key. Use when the user asks to pentest or security-scan a codebase, URL, domain, or IP "with the Strix MCP", "via MCP", or with Strix but without an API key.
---

# Strix pentest via MCP (CLI parity)

This drives the same engine as the Strix CLI. The Docker sandbox, Caido proxy, skill library, reporting, SARIF output and `strix_runs/` artifacts are all Strix's own. The difference is that this session plays the root agent and the `strix-agent` subagents play the child agents.

## 1. Prepare the target

- Only scan targets the user is authorized to test.
- Local directories are mounted **live and writable** at `/workspace/<name>`. If the user excludes files (for example "do not read .properties or keys"), do not mount the real directory. Make a filtered copy in the scratchpad (`rsync -a --exclude=...`), list the excluded files by name without reading them, and scan the copy.
- To replace earlier results, delete the old `strix_runs/<run>` directories only when the user asked for that.

## 2. Start as the root agent

1. `mcp__strix__start_scan(targets=[...], scan_mode="deep", run_name=..., instruction=...)`. Put the user's exclusions and constraints in `instruction`; they become the CLI's "Special instructions".
2. `mcp__strix__get_agent_prompt()` returns the CLI's real root system prompt for this scan, plus the MCP tool mapping. Follow it as the root agent would. That includes the threat model, todos, coverage ledger, the delegation strategy from the `root_agent` coordination skill, and the scan-mode depth.

## 3. Delegate like the CLI

For each specialist the root prompt calls for:

1. Call `mcp__strix__register_agent(name, task, skills=[...])` and note the returned `agent_id`.
2. Launch the `strix-agent` subagent with the Agent tool, running in the background so independent agents run in parallel. Its prompt must contain:
   - the agent id;
   - the task, written so it stands on its own: target paths, scope, exclusions, and what is already known or filed;
   - the instruction to call `mcp__strix__get_agent_prompt(agent=<id>)` first.
3. When agents complete, read their summaries and check `mcp__strix__view_agent_graph`. Dispatch follow-up agents for gaps.

Subagents share the same MCP server and scan, so their reports, notes and coverage land in the same run.

## 4. Finish

Follow the real `finish_scan` pre-flight from the root prompt:

1. No agent is still running.
2. `list_coverage` has been reconciled.
3. The threat model has been reviewed and re-saved.
4. Call `mcp__strix__finish_scan(...)` once.

The result lists coverage gaps. If it does, dispatch work for them or record them as `needs_follow_up` before finishing.

Artifacts land in `strix_runs/<run_name>/` under the server's `STRIX_MCP_RUNS_CWD`:
- `penetration_test_report.md`
- `vulnerabilities/`
- `vulnerabilities.json`
- `findings.sarif`
- `run.json`
- `.state/` (agents, todos, notes, coverage, threat model)

## Differences from the CLI to mention to the user

- **No automatic LLM dedupe.** Agents call `list_reports` before filing instead.
- **No token budget tracking.** `llm_usage` in `run.json` stays empty, and usage counts against the Claude plan.
- **Runs inside this session.** Long scans need the session to stay open.
