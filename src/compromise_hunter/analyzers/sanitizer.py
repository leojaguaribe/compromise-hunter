"""Snapshot sanitizer for cloud analyzer providers.

When the operator sends a `HostSnapshot` to a third-party API (Anthropic
analyzer by default), the snapshot can carry sensitive data:

- Process command lines often contain credentials in arguments
  (`--password=...`, `Bearer <token>`, `aws_secret_access_key=...`, etc).
- File paths under `/home/<user>/` and `C:\\Users\\<user>\\` carry the
  interactive username, which is PII under LGPD (Lei 13.709/2018) art.
  5 and equivalent EU/UK frameworks.
- Hostnames may identify the organization.
- Persistence entries can carry decoded paths to private keys, kdbx
  vaults, browser profiles.

The sanitizer masks these by default. The operator can opt out per run
with `--allow-cloud-pii`, in which case the snapshot is sent as is. The
opt-out is recorded in the analysis summary so the audit trail shows it.
"""
from __future__ import annotations

import re
from copy import deepcopy

from compromise_hunter.models import HostSnapshot

CREDENTIAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(--?password)[=\s]\S+", re.IGNORECASE), r"\1=<REDACTED_CRED>"),
    (re.compile(r"(--?pass)[=\s]\S+", re.IGNORECASE), r"\1=<REDACTED_CRED>"),
    (re.compile(r"(--?token)[=\s]\S+", re.IGNORECASE), r"\1=<REDACTED_CRED>"),
    (re.compile(r"\bBearer\s+\S+", re.IGNORECASE), "Bearer <REDACTED_CRED>"),
    (
        re.compile(r"(aws_secret_access_key)[=\s]\S+", re.IGNORECASE),
        r"\1=<REDACTED_CRED>",
    ),
    (
        re.compile(r"(aws_access_key_id)[=\s]\S+", re.IGNORECASE),
        r"\1=<REDACTED_CRED>",
    ),
    (re.compile(r"\b(api[_-]?key)[=:\s]+\S+", re.IGNORECASE), r"\1=<REDACTED_CRED>"),
    (re.compile(r"\b(secret)[=:\s]+\S+", re.IGNORECASE), r"\1=<REDACTED_CRED>"),
    (re.compile(r"AKIA[0-9A-Z]{12,}"), "<REDACTED_AWS_KEY>"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"), "<REDACTED_ANTHROPIC_KEY>"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "<REDACTED_API_KEY>"),
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"glpat-[A-Za-z0-9_-]{20,}"), "<REDACTED_GL_TOKEN>"),
)

PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/home/([^/\s]+)"), r"/home/<USER>"),
    (re.compile(r"/Users/([^/\s]+)"), r"/Users/<USER>"),
    (
        re.compile(r"([A-Za-z]:[\\/])Users[\\/]([^\\/\s]+)", re.IGNORECASE),
        r"\1Users\\<USER>",
    ),
)


def sanitize_text(text: str) -> str:
    """Apply credential masking and PII path masking to a single string."""
    out = text
    for pattern, replacement in CREDENTIAL_PATTERNS:
        out = pattern.sub(replacement, out)
    for pattern, replacement in PATH_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def sanitize_snapshot(snapshot: HostSnapshot) -> HostSnapshot:
    """Return a deep copy of `snapshot` with credentials and PII masked.

    The original is left untouched so the local heuristic analyzer and
    the local Markdown reporter still see the real data. Only the copy
    leaves the host.
    """
    clone = deepcopy(snapshot)
    clone.hostname = "<REDACTED_HOSTNAME>"
    for process in clone.processes:
        process.cmd = sanitize_text(process.cmd)
        process.user = sanitize_text(process.user)
    for net in clone.network:
        net.local = sanitize_text(net.local)
        net.remote = sanitize_text(net.remote)
        net.process = sanitize_text(net.process)
    for user in clone.users:
        user.name = sanitize_text(user.name)
        user.tty = sanitize_text(user.tty)
        user.last_login = sanitize_text(user.last_login)
    for entry in clone.persistence:
        entry.path = sanitize_text(entry.path)
        entry.content_preview = sanitize_text(entry.content_preview)
        entry.owner = sanitize_text(entry.owner)
    for fs in clone.filesystem:
        fs.path = sanitize_text(fs.path)
        fs.owner = sanitize_text(fs.owner)
    return clone
