# SPDX-License-Identifier: Apache-2.0
"""Identify the operator's session by its exact cgroup v2 path.

A scope is a marker, not a privilege boundary: an operator who can reach their
user manager can make a scope with the same name. The kernel uid is the boundary.
"""
import re
import uuid

OPERATOR_SCOPE_PREFIX = "item17-operator-"
_UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
_SCOPE = re.compile(rf"(?:tmux-spawn-|{OPERATOR_SCOPE_PREFIX}){_UUID}\.scope")


def operator_unit() -> str:
    return f"{OPERATOR_SCOPE_PREFIX}{uuid.uuid4()}.scope"


def is_session_scope(cgroup: str, uid: int) -> bool:
    parent = f"/user.slice/user-{uid}.slice/user@{uid}.service/"
    return cgroup.startswith(parent) and _SCOPE.fullmatch(cgroup, len(parent)) is not None


def session_cgroup(text: str, uid: int) -> bool:
    """Only the unified hierarchy identifies the session."""
    return any(line.startswith("0::") and is_session_scope(line[3:], uid) for line in text.splitlines())
