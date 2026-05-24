"""Pydantic models for compromise-hunter."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]


class ProcessRow(BaseModel):
    pid: int
    ppid: int
    user: str
    etime: str
    cmd: str


class NetworkRow(BaseModel):
    proto: str
    state: str
    local: str = ""
    remote: str = ""
    process: str = ""


class UserRow(BaseModel):
    name: str
    tty: str = ""
    last_login: str = ""


class PersistenceRow(BaseModel):
    kind: Literal[
        "cron",
        "systemd",
        "user-cron",
        "scheduled-task",
        "registry-run",
        "service",
    ]
    owner: str
    path: str
    content_preview: str = ""
    mtime: datetime | None = None


class FilesystemRow(BaseModel):
    path: str
    size_bytes: int = 0
    mtime: datetime | None = None
    owner: str = ""


class HostSnapshot(BaseModel):
    hostname: str = ""
    kernel: str = ""
    collected_at: datetime
    authorized_reason: str
    processes: list[ProcessRow] = Field(default_factory=list)
    network: list[NetworkRow] = Field(default_factory=list)
    users: list[UserRow] = Field(default_factory=list)
    persistence: list[PersistenceRow] = Field(default_factory=list)
    filesystem: list[FilesystemRow] = Field(default_factory=list)


class Finding(BaseModel):
    category: str
    severity: Severity = "info"
    title: str
    evidence: str = ""
    recommended_action: str = ""


class AnalysisResult(BaseModel):
    snapshot_hostname: str
    analyzed_by: str
    findings: list[Finding] = Field(default_factory=list)
    summary: str = ""
