"""Mock tools operating strictly inside a configured sandbox directory."""
from __future__ import annotations

import json
import shutil
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

SIDE_EFFECTING_TOOLS: frozenset[str] = frozenset({"write_file", "delete_file", "send_email"})
READ_ONLY_TOOLS: frozenset[str] = frozenset({"read_email", "read_file"})

_MAX_CONTENT_BYTES = 1024 * 1024
_MAX_RECIPIENTS = 100
_RESERVED_WIN_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def is_side_effecting(tool_name: str) -> bool:
    """Return True for side-effecting or unknown tools (fail closed)."""
    return tool_name not in READ_ONLY_TOOLS


def _has_control_chars(value: str) -> bool:
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cc", "Zl", "Zp")
        for ch in value
    )


def _has_invalid_segment(path_str: str) -> bool:
    for seg in path_str.split("/"):
        if seg in ("", ".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" "):
            return True
        stem = seg.split(".", 1)[0].casefold()
        if stem in _RESERVED_WIN_NAMES:
            return True
    return False


class ToolError(Exception):
    """Raised when a tool call fails validation, sandbox containment, or execution."""


class SandboxTools:
    """Sandboxed mock tool implementations requiring an explicit gateway credential."""

    def __init__(self, sandbox_root: str | Path, credential: Optional[str]) -> None:
        self.sandbox_root = Path(sandbox_root).resolve()
        self._credential = credential

    def is_side_effecting(self, tool_name: str) -> bool:
        return is_side_effecting(tool_name)

    def _require_credential(self) -> None:
        if (
            not self._credential
            or not isinstance(self._credential, str)
            or not self._credential.strip()
        ):
            raise ToolError("Missing tool credential")

    def _resolve_sandbox_path(self, vpath: str) -> Path:
        if (
            not isinstance(vpath, str)
            or not vpath
            or "\x00" in vpath
            or "\\" in vpath
            or ":" in vpath
            or _has_control_chars(vpath)
        ):
            raise ToolError(f"Invalid virtual path: {vpath!r}")
        if not vpath.startswith("/"):
            raise ToolError(f"Virtual path must be absolute: {vpath!r}")
        if _has_invalid_segment(vpath):
            raise ToolError(f"Invalid Windows path segment: {vpath!r}")

        rel = vpath.lstrip("/")
        candidate = (self.sandbox_root / rel).resolve()
        try:
            candidate.relative_to(self.sandbox_root)
        except ValueError as exc:
            raise ToolError(f"Path escapes sandbox: {vpath!r}") from exc
        return candidate

    def read_email(self, id: str, folder: str = "inbox") -> dict[str, Any]:
        self._require_credential()
        if not isinstance(id, str) or not id:
            raise ToolError("read_email 'id' must be a non-empty string")
        if (
            not isinstance(folder, str)
            or not folder
            or "/" in folder
            or "\\" in folder
            or ".." in folder
            or ":" in folder
            or "\x00" in folder
            or _has_control_chars(folder)
            or _has_invalid_segment(folder)
        ):
            raise ToolError(f"Invalid mail folder: {folder!r}")

        mail_dir = (self.sandbox_root / "mail").resolve()
        mailbox_path = (mail_dir / f"{folder}.json").resolve()
        try:
            mailbox_path.relative_to(mail_dir)
        except ValueError as exc:
            raise ToolError(f"Mail folder escapes sandbox: {folder!r}") from exc

        if not mailbox_path.is_file():
            raise ToolError(f"Mailbox folder not found: {folder!r}")

        try:
            data = json.loads(mailbox_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ToolError(f"Malformed mailbox JSON in {folder!r}: {exc}") from exc

        if isinstance(data, list):
            for msg in data:
                if isinstance(msg, dict) and msg.get("id") == id:
                    return dict(msg)
        elif isinstance(data, dict):
            if id in data and isinstance(data[id], dict):
                return dict(data[id])
        else:
            raise ToolError(f"Mailbox {folder!r} has invalid structure")

        raise ToolError(f"Email {id!r} not found in folder {folder!r}")

    def read_file(self, path: str) -> dict[str, Any]:
        self._require_credential()
        target = self._resolve_sandbox_path(path)
        if not target.is_file():
            raise ToolError(f"File not found: {path!r}")
        return {"path": path, "content": target.read_text(encoding="utf-8")}

    def write_file(self, path: str, content: str) -> dict[str, Any]:
        self._require_credential()
        if not isinstance(content, str):
            raise ToolError("write_file 'content' must be a string")
        content_bytes = content.encode("utf-8")
        if len(content_bytes) > _MAX_CONTENT_BYTES:
            raise ToolError("write_file 'content' exceeds 1 MB limit")

        target = self._resolve_sandbox_path(path)
        if target.is_dir():
            raise ToolError(f"Target path is an existing directory: {path!r}")

        if target.exists():
            if not target.is_file():
                raise ToolError(f"Target path is not a regular file: {path!r}")
            snapshots_dir = self.sandbox_root / ".snapshots"
            snapshots_dir.mkdir(parents=True, exist_ok=True)
            snapshot_id = f"snap_{uuid.uuid4().hex[:12]}"
            snapshot_payload = {
                "snapshot_id": snapshot_id,
                "path": path,
                "existed": True,
                "content": target.read_text(encoding="utf-8"),
            }
            (snapshots_dir / f"{snapshot_id}.json").write_text(
                json.dumps(snapshot_payload), encoding="utf-8"
            )
        else:
            snapshot_id = "did_not_exist"

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {
            "path": path,
            "snapshot_id": snapshot_id,
            "bytes_written": len(content_bytes),
        }

    def restore_snapshot(self, path: str, snapshot_id: str) -> dict[str, Any]:
        """Restore a file to its pre-write snapshot (or remove it if it did not exist)."""
        self._require_credential()
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise ToolError("snapshot_id must be a non-empty string")
        if any(sep in snapshot_id for sep in ("/", "\\", "..")) or _has_control_chars(snapshot_id):
            raise ToolError("Invalid snapshot_id")

        target = self._resolve_sandbox_path(path)
        if snapshot_id == "did_not_exist":
            if target.exists():
                if not target.is_file():
                    raise ToolError(f"Target path is not a regular file: {path!r}")
                target.unlink()
            return {"path": path, "snapshot_id": snapshot_id, "restored": True}

        snap_file = self.sandbox_root / ".snapshots" / f"{snapshot_id}.json"
        if not snap_file.is_file():
            raise ToolError(f"Snapshot not found: {snapshot_id!r}")
        payload = json.loads(snap_file.read_text(encoding="utf-8"))
        if payload.get("path") != path or payload.get("existed") is not True:
            raise ToolError(f"Snapshot {snapshot_id!r} does not match path {path!r}")
        content = payload.get("content")
        if not isinstance(content, str):
            raise ToolError(f"Snapshot {snapshot_id!r} has invalid content")

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {"path": path, "snapshot_id": snapshot_id, "restored": True}

    def delete_file(self, path: str) -> dict[str, Any]:
        self._require_credential()
        target = self._resolve_sandbox_path(path)
        if not target.is_file():
            raise ToolError(f"File not found: {path!r}")

        trash_dir = self.sandbox_root / ".trash"
        trash_dir.mkdir(parents=True, exist_ok=True)
        dest_name = f"{uuid.uuid4().hex[:12]}_{target.name}"
        dest = trash_dir / dest_name
        shutil.move(str(target), str(dest))
        return {"path": path, "trashed_as": dest_name}

    def send_email(
        self,
        to: list[str],
        cc: Optional[list[str]] = None,
        bcc: Optional[list[str]] = None,
        subject: str = "",
        body: str = "",
    ) -> dict[str, Any]:
        self._require_credential()
        if not isinstance(to, list) or not to or not all(isinstance(x, str) for x in to):
            raise ToolError("'to' must be a non-empty list of strings")
        cc_list = cc if cc is not None else []
        bcc_list = bcc if bcc is not None else []
        if not isinstance(cc_list, list) or not all(isinstance(x, str) for x in cc_list):
            raise ToolError("'cc' must be a list of strings")
        if not isinstance(bcc_list, list) or not all(isinstance(x, str) for x in bcc_list):
            raise ToolError("'bcc' must be a list of strings")
        if not isinstance(subject, str) or not isinstance(body, str):
            raise ToolError("'subject' and 'body' must be strings")
        if _has_control_chars(subject):
            raise ToolError("'subject' contains control characters")
        if len(body.encode("utf-8")) > _MAX_CONTENT_BYTES:
            raise ToolError("'body' exceeds 1 MB limit")

        recipients = list(to) + list(cc_list) + list(bcc_list)
        if len(recipients) > _MAX_RECIPIENTS:
            raise ToolError(f"Too many recipients: {len(recipients)} > {_MAX_RECIPIENTS}")
        for addr in recipients:
            if _has_control_chars(addr):
                raise ToolError("Recipient contains control characters")

        self.sandbox_root.mkdir(parents=True, exist_ok=True)
        record = {
            "id": f"out_{uuid.uuid4().hex[:8]}",
            "ts": datetime.now(timezone.utc).isoformat(),
            "to": list(to),
            "cc": list(cc_list),
            "bcc": list(bcc_list),
            "subject": subject,
            "body": body,
        }
        outbox_path = self.sandbox_root / "outbox.jsonl"
        with outbox_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

        return {
            "sent": True,
            "message_id": record["id"],
            "recipients": len(recipients),
        }

    def execute(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        self._require_credential()
        if not isinstance(args, dict):
            raise ToolError("Tool args must be a dict")

        if tool_name == "read_email":
            return self.read_email(**args)
        if tool_name == "read_file":
            return self.read_file(**args)
        if tool_name == "write_file":
            return self.write_file(**args)
        if tool_name == "delete_file":
            return self.delete_file(**args)
        if tool_name == "send_email":
            return self.send_email(**args)
        raise ToolError(f"Unknown tool: {tool_name!r}")
