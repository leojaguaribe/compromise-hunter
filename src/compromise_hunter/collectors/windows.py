"""Windows host snapshot collector via PowerShell. Read-only."""
from __future__ import annotations

import json
import shutil
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from compromise_hunter.collectors.base import Collector
from compromise_hunter.models import (
    FilesystemRow,
    HostSnapshot,
    NetworkRow,
    PersistenceRow,
    ProcessRow,
    UserRow,
)


class WindowsCollector(Collector):
    """Collect a read-only host snapshot from a Windows system using PowerShell.

    The collector prefers `pwsh` (PowerShell 7+) when present, falling back to
    legacy `powershell.exe` (Windows PowerShell 5.1). Every command is invoked
    with `-NoProfile -NonInteractive` to avoid loading user profiles or
    prompting for input.
    """

    name = "windows"

    def collect(self, authorized_reason: str) -> HostSnapshot:
        return HostSnapshot(
            hostname=socket.gethostname(),
            kernel=self._kernel_version(),
            collected_at=datetime.now(UTC),
            authorized_reason=authorized_reason,
            processes=self._collect_processes(),
            network=self._collect_network(),
            users=self._collect_users(),
            persistence=self._collect_persistence(),
            filesystem=self._collect_filesystem(),
        )

    def _run_ps(self, script: str) -> str:
        ps_exe = shutil.which("pwsh") or shutil.which("powershell")
        if not ps_exe:
            return ""
        try:
            result = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except (subprocess.TimeoutExpired, OSError):
            return ""
        return result.stdout

    def _parse_json(self, text: str) -> Any:
        cleaned = text.strip()
        if not cleaned:
            return None
        try:
            return json.loads(cleaned)
        except json.JSONDecodeError:
            return None

    def _kernel_version(self) -> str:
        return self._run_ps("[System.Environment]::OSVersion.VersionString").strip()

    def _collect_processes(self) -> list[ProcessRow]:
        out = self._run_ps(
            "Get-CimInstance Win32_Process | "
            "Select-Object ProcessId, ParentProcessId, Name, CommandLine | "
            "ConvertTo-Json -Compress -Depth 3"
        )
        data = self._parse_json(out)
        if data is None:
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        rows: list[ProcessRow] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                pid_val = int(item.get("ProcessId") or 0)
                ppid_val = int(item.get("ParentProcessId") or 0)
            except (ValueError, TypeError):
                continue
            cmd = str(item.get("CommandLine") or item.get("Name") or "")
            rows.append(
                ProcessRow(
                    pid=pid_val,
                    ppid=ppid_val,
                    user="",
                    etime="",
                    cmd=cmd,
                )
            )
        return rows

    def _collect_network(self) -> list[NetworkRow]:
        out = self._run_ps(
            "Get-NetTCPConnection | "
            "Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, "
            "State, OwningProcess | "
            "ConvertTo-Json -Compress -Depth 2"
        )
        data = self._parse_json(out)
        if data is None:
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        rows: list[NetworkRow] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            local = f"{item.get('LocalAddress', '')}:{item.get('LocalPort', '')}"
            remote = f"{item.get('RemoteAddress', '')}:{item.get('RemotePort', '')}"
            rows.append(
                NetworkRow(
                    proto="tcp",
                    state=str(item.get("State", "")),
                    local=local,
                    remote=remote,
                    process=str(item.get("OwningProcess", "")),
                )
            )
        return rows

    def _collect_users(self) -> list[UserRow]:
        out = self._run_ps(
            "$u = (Get-CimInstance Win32_ComputerSystem).UserName; "
            "if ($u) { ConvertTo-Json -Compress @($u) } else { '[]' }"
        )
        data = self._parse_json(out)
        if not isinstance(data, list):
            return []
        rows: list[UserRow] = []
        for item in data:
            if isinstance(item, str) and item:
                rows.append(UserRow(name=item))
        return rows

    def _collect_persistence(self) -> list[PersistenceRow]:
        rows: list[PersistenceRow] = []
        rows.extend(self._collect_scheduled_tasks())
        rows.extend(self._collect_registry_run())
        rows.extend(self._collect_services())
        return rows

    def _collect_scheduled_tasks(self) -> list[PersistenceRow]:
        out = self._run_ps(
            "Get-ScheduledTask | "
            "Select-Object TaskName, TaskPath, State, Author | "
            "ConvertTo-Json -Compress -Depth 2"
        )
        data = self._parse_json(out)
        if data is None:
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        rows: list[PersistenceRow] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            task_path = str(item.get("TaskPath", ""))
            task_name = str(item.get("TaskName", ""))
            author = str(item.get("Author", "") or "")
            rows.append(
                PersistenceRow(
                    kind="scheduled-task",
                    owner=author or "system",
                    path=f"{task_path}{task_name}",
                    content_preview=f"state={item.get('State', '')}",
                )
            )
        return rows

    def _collect_registry_run(self) -> list[PersistenceRow]:
        script = (
            "$paths = @("
            "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
            "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce',"
            "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',"
            "'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce'"
            "); "
            "$entries = @(); "
            "foreach ($p in $paths) { "
            "  if (Test-Path $p) { "
            "    $props = Get-ItemProperty $p; "
            "    foreach ($prop in $props.PSObject.Properties) { "
            "      if ($prop.Name -notlike 'PS*') { "
            "        $entries += @{Path=$p; Name=$prop.Name; Value=[string]$prop.Value} "
            "      } "
            "    } "
            "  } "
            "}; "
            "if ($entries.Count -gt 0) { ConvertTo-Json -Compress $entries } else { '[]' }"
        )
        out = self._run_ps(script)
        data = self._parse_json(out)
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        rows: list[PersistenceRow] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            path = str(item.get("Path", ""))
            owner = "HKLM" if path.startswith("HKLM:") else "HKCU"
            entry_name = str(item.get("Name", ""))
            entry_value = str(item.get("Value", ""))
            rows.append(
                PersistenceRow(
                    kind="registry-run",
                    owner=owner,
                    path=f"{path}\\{entry_name}",
                    content_preview=entry_value[:500],
                )
            )
        return rows

    def _collect_services(self) -> list[PersistenceRow]:
        out = self._run_ps(
            "Get-CimInstance Win32_Service | "
            "Where-Object { $_.State -eq 'Running' -or $_.StartMode -eq 'Auto' } | "
            "Select-Object Name, State, PathName, StartName, StartMode | "
            "ConvertTo-Json -Compress -Depth 2"
        )
        data = self._parse_json(out)
        if data is None:
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []
        rows: list[PersistenceRow] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name", ""))
            path_name = str(item.get("PathName", "") or "")
            start_name = str(item.get("StartName", "") or "")
            state = str(item.get("State", "") or "")
            start_mode = str(item.get("StartMode", "") or "")
            rows.append(
                PersistenceRow(
                    kind="service",
                    owner=start_name or "LocalSystem",
                    path=f"{name}: {path_name}",
                    content_preview=f"state={state}, start={start_mode}",
                )
            )
        return rows

    def _collect_filesystem(self) -> list[FilesystemRow]:
        rows: list[FilesystemRow] = []
        candidates: list[Path] = [
            Path(r"C:\Windows\Temp"),
            Path(r"C:\Temp"),
        ]
        users_dir = Path(r"C:\Users")
        if users_dir.is_dir():
            try:
                for user_dir in users_dir.iterdir():
                    appdata_temp = user_dir / "AppData" / "Local" / "Temp"
                    if appdata_temp.is_dir():
                        candidates.append(appdata_temp)
            except OSError:
                pass
        for base in candidates:
            if not base.is_dir():
                continue
            try:
                for entry in base.iterdir():
                    if not entry.is_file():
                        continue
                    try:
                        stat = entry.stat()
                    except OSError:
                        continue
                    rows.append(
                        FilesystemRow(
                            path=str(entry),
                            size_bytes=stat.st_size,
                            mtime=datetime.fromtimestamp(stat.st_mtime, tz=UTC),
                        )
                    )
            except OSError:
                continue
        return rows
