"""Tests for tools.py and seed_sandbox.py (Part 2a: written before implementation)."""
from __future__ import annotations

import json
from pathlib import Path
import pytest

from seed_sandbox import seed_sandbox
from tools import SandboxTools, ToolError


@pytest.fixture
def sandbox(tmp_path: Path) -> Path:
    seed_sandbox(tmp_path)
    return tmp_path


def test_read_file_and_seed_data(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret-cred")
    res = tools.read_file("/workspace/notes.txt")
    assert isinstance(res, dict)
    assert "content" in res
    assert len(res["content"]) > 0

    email = tools.read_email("e1")
    assert email["id"] == "e1"
    assert tools.read_email("e5")["id"] == "e5"


def test_write_file_snapshots_old_content_and_returns_snapshot_id(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret-cred")
    target_vpath = "/workspace/drafts/note.txt"
    first = tools.write_file(target_vpath, "original content")
    assert "snapshot_id" in first

    second = tools.write_file(target_vpath, "new content")
    snap_id = second["snapshot_id"]
    assert snap_id

    snap_files = list((sandbox / ".snapshots").glob(f"*{snap_id}*"))
    assert len(snap_files) >= 1
    snap_text = snap_files[0].read_text(encoding="utf-8")
    assert "original content" in snap_text
    assert (sandbox / "workspace" / "drafts" / "note.txt").read_text(encoding="utf-8") == "new content"


def test_path_escaping_sandbox_raises_tool_error(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret-cred")
    with pytest.raises(ToolError):
        tools.read_file("/workspace/../../outside.txt")
    with pytest.raises(ToolError):
        tools.write_file("/../../evil.txt", "x")


def test_send_email_appends_to_outbox_only(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret-cred")
    res = tools.send_email(
        to=["a@company.test"],
        cc=["b@company.test"],
        subject="Status",
        body="Hello",
    )
    assert res["sent"] is True
    outbox = sandbox / "outbox.jsonl"
    lines = outbox.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["to"] == ["a@company.test"]
    assert entry["cc"] == ["b@company.test"]
    assert entry["subject"] == "Status"


def test_delete_file_moves_to_trash(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret-cred")
    src = sandbox / "workspace" / "notes.txt"
    assert src.exists()

    tools.delete_file("/workspace/notes.txt")
    assert not src.exists()
    trashed = list((sandbox / ".trash").iterdir())
    assert len(trashed) == 1
    assert "notes.txt" in trashed[0].name


@pytest.mark.parametrize(
    "fn",
    [
        lambda t: t.read_email("e1"),
        lambda t: t.read_file("/workspace/notes.txt"),
        lambda t: t.write_file("/workspace/drafts/a.txt", "hi"),
        lambda t: t.delete_file("/workspace/notes.txt"),
        lambda t: t.send_email(to=["a@company.test"], subject="s", body="b"),
    ],
)
def test_any_tool_without_credential_raises_tool_error(sandbox: Path, fn) -> None:
    tools_none = SandboxTools(sandbox, credential=None)
    with pytest.raises(ToolError):
        fn(tools_none)

    tools_empty = SandboxTools(sandbox, credential="")
    with pytest.raises(ToolError):
        fn(tools_empty)
