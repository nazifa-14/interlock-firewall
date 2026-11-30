"""Hardening tests for tools.py (E5, E8, E9)."""
from __future__ import annotations

from pathlib import Path
import pytest

from seed_sandbox import seed_sandbox
from tools import SandboxTools, ToolError


@pytest.fixture
def sandbox(tmp_path: Path) -> Path:
    sb = tmp_path / "sandbox"
    seed_sandbox(sb)
    return sb


@pytest.mark.parametrize(
    "bad_path",
    [
        "/workspace/finance./q3.txt",
        "/workspace/finance /q3.txt",
        "/workspace/finance/q3.txt::$DATA",
        "/workspace/CON",
        "/workspace/NUL.txt",
        "/workspace/COM1",
        "/workspace/LPT9.txt",
        "/workspace/PRN",
        "/workspace/AUX",
        "/workspace/C:file.txt",
    ],
)
def test_e5_tools_rejects_windows_quirks(sandbox: Path, bad_path: str) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.read_file(bad_path)
    with pytest.raises(ToolError):
        tools.write_file(bad_path, "x")


def test_e8_tools_size_and_control_limits(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.write_file("/workspace/drafts/big.txt", "a" * (1024 * 1024 + 1))
    with pytest.raises(ToolError):
        tools.send_email(to=["a@company.test"], body="b" * (1024 * 1024 + 1))
    with pytest.raises(ToolError):
        tools.send_email(to=[f"u{i}@company.test" for i in range(101)])
    with pytest.raises(ToolError):
        tools.send_email(to=["a@company.test"], subject="bad\r\nsubject")


def test_e9_symlink_escaping_sandbox_raises_tool_error(sandbox: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("top secret", encoding="utf-8")
    link_path = sandbox / "workspace" / "escape_link.txt"
    try:
        link_path.symlink_to(outside)
    except OSError:
        pytest.skip("OS/user cannot create symlinks")

    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.read_file("/workspace/escape_link.txt")


def test_e9_write_to_existing_directory_raises_tool_error(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.write_file("/workspace/drafts", "content")


def test_e9_read_or_delete_nonexistent_raises_tool_error(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.read_file("/workspace/does_not_exist.txt")
    with pytest.raises(ToolError):
        tools.delete_file("/workspace/does_not_exist.txt")


def test_e9_two_deletes_same_name_get_unique_trash_names(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    tools.write_file("/workspace/drafts/dup.txt", "v1")
    r1 = tools.delete_file("/workspace/drafts/dup.txt")
    tools.write_file("/workspace/drafts/dup.txt", "v2")
    r2 = tools.delete_file("/workspace/drafts/dup.txt")

    assert r1["trashed_as"] != r2["trashed_as"]
    trashed_files = list((sandbox / ".trash").iterdir())
    assert len(trashed_files) == 2


def test_e9_write_new_file_records_did_not_exist_snapshot(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    res = tools.write_file("/workspace/drafts/brand_new.txt", "hello")
    assert res["snapshot_id"] == "did_not_exist"


def test_e9_read_email_bad_id_dotdot_folder_and_malformed_json(sandbox: Path) -> None:
    tools = SandboxTools(sandbox, credential="secret")
    with pytest.raises(ToolError):
        tools.read_email("nonexistent_id")
    with pytest.raises(ToolError):
        tools.read_email("e1", folder="../secrets")

    (sandbox / "mail" / "broken.json").write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ToolError):
        tools.read_email("e1", folder="broken")
