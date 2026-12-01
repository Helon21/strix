"""Tests for the strix-mcp server (no Docker: the sandbox is faked)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest
from agents.sandbox.types import ExecResult
from mcp.shared.memory import create_connected_server_and_client_session

from strix import mcp_server
from strix.report.state import get_global_report_state, set_global_report_state


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


class _FakeSession:
    def __init__(self) -> None:
        self.commands: list[tuple[Any, ...]] = []
        self.files: dict[str, bytes] = {}

    async def exec(self, *command: Any, timeout: float | None = None) -> ExecResult:
        del timeout
        self.commands.append(command)
        return ExecResult(stdout=b"hello\n", stderr=b"", exit_code=0)

    async def write(self, path: Path, data: Any) -> None:
        self.files[str(path)] = data.read()


@pytest.fixture
def fake_sandbox(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[_FakeSession]:
    session = _FakeSession()
    cleaned: list[str] = []

    async def create_or_reuse(_scan_id: str, **_: Any) -> dict[str, Any]:
        return {"client": None, "session": session, "caido_client": None}

    async def cleanup(scan_id: str) -> None:
        cleaned.append(scan_id)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(mcp_server.session_manager, "create_or_reuse", create_or_reuse)
    monkeypatch.setattr(mcp_server.session_manager, "cleanup", cleanup)
    monkeypatch.setattr(mcp_server, "_resolve_image", lambda: "test-image")
    monkeypatch.setattr(mcp_server, "_SCAN", None)
    yield session
    mcp_server._SCAN = None
    set_global_report_state(None)


def _text(result: Any) -> str:
    return "\n".join(c.text for c in result.content if hasattr(c, "text"))


def test_input_schema_drops_nullable_from_required() -> None:
    tools = mcp_server.all_tools()
    exec_schema = mcp_server.mcp_input_schema(tools["sandbox_exec"])
    assert exec_schema["required"] == ["command"]
    report_schema = mcp_server.mcp_input_schema(tools["create_vulnerability_report"])
    assert "title" in report_schema["required"]
    assert "endpoint" not in report_schema["required"]
    assert "cwe" not in report_schema["required"]


async def test_tools_require_active_scan(fake_sandbox: _FakeSession) -> None:
    server = mcp_server.build_server()
    async with create_connected_server_and_client_session(server) as client:
        listed = await client.list_tools()
        assert {"start_scan", "sandbox_exec", "list_requests"} <= {t.name for t in listed.tools}
        result = await client.call_tool("sandbox_exec", {"command": "id"})
        assert "no active scan" in _text(result)
    assert fake_sandbox.commands == []


async def test_scan_lifecycle_writes_report(fake_sandbox: _FakeSession, tmp_path: Path) -> None:
    target = tmp_path / "target-app"
    target.mkdir()
    (target / "app.py").write_text("print('hi')\n")

    server = mcp_server.build_server()
    async with create_connected_server_and_client_session(server) as client:
        started = _text(
            await client.call_tool("start_scan", {"targets": [str(target)], "run_name": "t1"})
        )
        assert "Scan 't1' started" in started
        assert "/workspace/target-app" in started

        out = _text(await client.call_tool("sandbox_exec", {"command": "echo hello"}))
        assert "exit_code: 0" in out
        assert "hello" in out
        assert fake_sandbox.commands[-1][0].endswith("&& echo hello")

        wrote = _text(
            await client.call_tool(
                "sandbox_write_file", {"path": "/workspace/poc.py", "content": "print(1)"}
            )
        )
        assert "Wrote" in wrote
        assert fake_sandbox.files["/workspace/poc.py"] == b"print(1)"

        await client.call_tool(
            "finish_scan",
            {
                "executive_summary": "s",
                "methodology": "m",
                "technical_analysis": "t",
                "recommendations": "r",
            },
        )

    assert mcp_server._SCAN is None
    assert get_global_report_state() is None
    run_dir = tmp_path / "strix_runs" / "t1"
    assert (run_dir / "run.json").is_file()
    assert (run_dir / "penetration_test_report.md").is_file()


@pytest.mark.usefixtures("fake_sandbox")
async def test_start_scan_rejects_second_scan() -> None:
    server = mcp_server.build_server()
    async with create_connected_server_and_client_session(server) as client:
        await client.call_tool("start_scan", {"targets": ["https://example.com"], "run_name": "a"})
        second = _text(
            await client.call_tool(
                "start_scan", {"targets": ["https://example.com"], "run_name": "b"}
            )
        )
        assert "already active" in second
        stopped = _text(await client.call_tool("stop_scan", {}))
        assert "stopped" in stopped


def test_bridged_tools_accept_agent_argument() -> None:
    tools = mcp_server.all_tools()
    for name in ("create_todo", "record_coverage", "create_note", "create_vulnerability_report"):
        schema = mcp_server.mcp_input_schema(tools[name])
        assert "agent" in schema["properties"], name
        assert "agent" not in schema["required"], name
    assert "agent" not in mcp_server.mcp_input_schema(tools["sandbox_exec"])["properties"]
    expected = {
        "get_agent_prompt",
        "register_agent",
        "agent_finish",
        "view_agent_graph",
        "create_dependency_report",
        "save_threat_model",
        "list_coverage",
        "register_test_object",
    }
    assert expected <= set(tools)


@pytest.mark.usefixtures("fake_sandbox")
async def test_start_scan_validates_scan_mode() -> None:
    server = mcp_server.build_server()
    async with create_connected_server_and_client_session(server) as client:
        bad = _text(
            await client.call_tool(
                "start_scan", {"targets": ["https://example.com"], "scan_mode": "turbo"}
            )
        )
        assert "scan_mode must be one of" in bad
        assert mcp_server._SCAN is None


async def test_agent_graph_prompt_and_finish_gate(
    fake_sandbox: _FakeSession, tmp_path: Path
) -> None:
    del fake_sandbox
    target = tmp_path / "app"
    target.mkdir()
    server = mcp_server.build_server()
    async with create_connected_server_and_client_session(server) as client:
        started = _text(
            await client.call_tool(
                "start_scan", {"targets": [str(target)], "run_name": "g1", "scan_mode": "deep"}
            )
        )
        assert "scan_mode=deep" in started

        root_prompt = _text(await client.call_tool("get_agent_prompt", {}))
        assert "Running inside strix-mcp" in root_prompt
        assert "Role: root agent" in root_prompt
        assert "whitebox: True" in root_prompt

        reg = _text(
            await client.call_tool(
                "register_agent",
                {"name": "IDOR Agent", "task": "Test object access", "skills": ["idor"]},
            )
        )
        agent_id = reg.split('"agent_id": "')[1].split('"')[0]

        child_prompt = _text(await client.call_tool("get_agent_prompt", {"agent": agent_id}))
        assert "specialist subagent of `root`" in child_prompt
        assert "Test object access" in child_prompt

        todo = _text(
            await client.call_tool(
                "create_todo", {"todos": '[{"title": "map endpoints"}]', "agent": agent_id}
            )
        )
        assert "map endpoints" in todo
        unknown = _text(await client.call_tool("list_todos", {"agent": "agent_nope"}))
        assert "unknown agent" in unknown

        sections = {
            "executive_summary": "s",
            "methodology": "m",
            "technical_analysis": "t",
            "recommendations": "r",
        }
        refused = _text(await client.call_tool("finish_scan", sections))
        assert "still running" in refused
        assert mcp_server._SCAN is not None

        done = _text(
            await client.call_tool(
                "agent_finish", {"agent": agent_id, "result_summary": "No IDOR found."}
            )
        )
        assert "completed" in done
        graph = _text(await client.call_tool("view_agent_graph", {}))
        assert "No IDOR found." in graph

        finished = _text(await client.call_tool("finish_scan", sections))
        assert "Scan finished" in finished
        assert "coverage" in finished

    assert (tmp_path / "strix_runs" / "g1" / "penetration_test_report.md").is_file()
