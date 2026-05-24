"""Linux host snapshot collector. Read-only."""
from __future__ import annotations

import shutil
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from compromise_hunter.collectors.base import Collector
from compromise_hunter.models import (
    FilesystemRow,
    HostSnapshot,
    NetworkRow,
    PersistenceRow,
    ProcessRow,
    UserRow,
)


class LinuxCollector(Collector):
    name = "linux"

    def collect(self, authorized_reason: str) -> HostSnapshot:
        return HostSnapshot(
            hostname=socket.gethostname(),
            kernel=self._run_text(["uname", "-r"]).strip(),
            collected_at=datetime.now(UTC),
            authorized_reason=authorized_reason,
            processes=self._collect_processes(),
            network=self._collect_network(),
            users=self._collect_users(),
            persistence=self._collect_persistence(),
            filesystem=self._collect_filesystem(),
        )

    def _run_text(self, argv: list[str]) -> str:
        if not shutil.which(argv[0]):
            return ""
        try:
            result = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
        except (subprocess.TimeoutExpired, OSError):
            return ""
        return result.stdout

    def _collect_processes(self) -> list[ProcessRow]:
        text = self._run_text(["ps", "-eo", "pid,ppid,user,etime,cmd", "--no-headers"])
        rows: list[ProcessRow] = []
        for line in text.splitlines():
            parts = line.strip().split(None, 4)
            if len(parts) < 5:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
            except ValueError:
                continue
            rows.append(
                ProcessRow(
                    pid=pid,
                    ppid=ppid,
                    user=parts[2],
                    etime=parts[3],
                    cmd=parts[4],
                )
            )
        return rows

    def _collect_network(self) -> list[NetworkRow]:
        text = self._run_text(["ss", "-tunap"])
        rows: list[NetworkRow] = []
        lines = text.splitlines()
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            rows.append(
                NetworkRow(
                    proto=parts[0],
                    state=parts[1],
                    local=parts[3],
                    remote=parts[4],
                    process=parts[-1] if len(parts) > 5 else "",
                )
            )
        return rows

    def _collect_users(self) -> list[UserRow]:
        rows: list[UserRow] = []
        text = self._run_text(["who"])
        for line in text.splitlines():
            parts = line.split()
            if not parts:
                continue
            rows.append(
                UserRow(
                    name=parts[0],
                    tty=parts[1] if len(parts) > 1 else "",
                )
            )
        return rows

    def _collect_persistence(self) -> list[PersistenceRow]:
        rows: list[PersistenceRow] = []
        crontab_root = Path("/etc/crontab")
        if crontab_root.is_file():
            try:
                content = crontab_root.read_text(encoding="utf-8", errors="ignore")[:500]
                rows.append(
                    PersistenceRow(
                        kind="cron",
                        owner="root",
                        path=str(crontab_root),
                        content_preview=content,
                        mtime=_mtime(crontab_root),
                    )
                )
            except OSError:
                pass
        cron_dirs = [
            Path("/etc/cron.d"),
            Path("/etc/cron.hourly"),
            Path("/etc/cron.daily"),
            Path("/etc/cron.weekly"),
        ]
        for cron_dir in cron_dirs:
            if not cron_dir.is_dir():
                continue
            try:
                for entry in cron_dir.iterdir():
                    if entry.is_file():
                        rows.append(
                            PersistenceRow(
                                kind="cron",
                                owner="root",
                                path=str(entry),
                                mtime=_mtime(entry),
                            )
                        )
            except OSError:
                continue
        return rows

    def _collect_filesystem(self) -> list[FilesystemRow]:
        rows: list[FilesystemRow] = []
        for base in (Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")):
            if not base.is_dir():
                continue
            try:
                for entry in base.iterdir():
                    if not entry.is_file():
                        continue
                    try:
                        size = entry.stat().st_size
                    except OSError:
                        continue
                    rows.append(
                        FilesystemRow(
                            path=str(entry),
                            size_bytes=size,
                            mtime=_mtime(entry),
                        )
                    )
            except OSError:
                continue
        return rows


def _mtime(path: Path) -> datetime | None:
    try:
        ts = path.stat().st_mtime
    except OSError:
        return None
    return datetime.fromtimestamp(ts, tz=UTC)
