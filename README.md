# compromise-hunter

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

A small, opinionated assistant for **authorized** triage of suspected host compromise on Linux and Windows. Collects deterministic host snapshots (processes, network, persistence, users, suspicious filesystem activity), analyzes them with an offline heuristic ruleset by default or with Anthropic Claude as an opt-in second pass, and emits a Markdown report ready for a responder's notebook.

Built for blue-team operators and incident responders who need to close the gap between "ran a bunch of commands" and "narrative of what happened on this host" without copy-pasting between five terminals.

## What v0.3.0 ships

- **Linux collector** with five categories: processes (`ps`), network sockets (`ss`), users (`who`), persistence (cron + systemd), recent files in `/tmp`, `/var/tmp`, `/dev/shm`.
- **Windows collector** with five categories via PowerShell: processes (`Get-CimInstance Win32_Process`), network sockets (`Get-NetTCPConnection`), users (`Win32_ComputerSystem.UserName`), persistence (scheduled tasks, registry Run/RunOnce keys at HKLM and HKCU, services with `Auto` start or `Running` state), recent files in `C:\Windows\Temp`, `C:\Temp`, and per-user `AppData\Local\Temp`.
- **Auto-platform detection** in the CLI. `comp-hunter run-all` picks the right collector for the host. Override with `--platform linux` or `--platform windows`.
- **Pydantic models** for the host snapshot and the analysis findings. `PersistenceRow.kind` accepts `cron`, `systemd`, `user-cron`, `scheduled-task`, `registry-run`, and `service`.
- **Analyzers**: `heuristic` (default, offline) with rules for both platforms, `anthropic` (opt-in, requires `ANTHROPIC_API_KEY`), and **`cve-correlation`** (new in v0.3.0) that cross-references the snapshot against a CVE card catalog from `cve-zerolag` or any compatible source.
- **Markdown reporter** with executive summary, findings table, evidence appendix.
- **CLI** `comp-hunter` with `collect`, `analyze`, `report`, `run-all`. `--cards-dir <path>` is now supported when `--analyzer cve-correlation` is selected.
- **Hard scope gate**: every active command refuses to run unless `--authorized "<short justification>"` is passed.

## Roadmap

- **v0.4.0**: timeline reconstruction from collected mtimes and journal entries; correlation analyzer extended with CPE-style version matching for higher precision.

## Quick start

```bash
git clone https://github.com/leojaguaribe/compromise-hunter.git
cd compromise-hunter
python -m venv .venv && source .venv/bin/activate
pip install -e .

comp-hunter --help
```

Run an end-to-end triage on a host you own (lab VM, a CTF target, a system you operate). The CLI auto-detects the platform.

Linux:

```bash
comp-hunter run-all --authorized "lab VM, ROE ref. 2026-05-24" --output report.md
```

Windows (PowerShell, prefers `pwsh` then falls back to legacy `powershell.exe`):

```powershell
comp-hunter run-all --authorized "lab VM" --output report.md
```

To force a platform explicitly:

```bash
comp-hunter run-all --authorized "lab" --platform windows --output report.md
```

To cross-reference the snapshot against the `cve-zerolag` card catalog:

```bash
# Clone the catalog once:
git clone https://github.com/leojaguaribe/cve-zerolag.git /opt/cve-zerolag

# Then point the analyzer at the cards directory:
comp-hunter run-all --authorized "lab" --analyzer cve-correlation --cards-dir /opt/cve-zerolag/cards --output report.md
```

The correlation is substring-based (vendor + product keywords vs snapshot strings) and produces candidate findings, not confirmed exposure. Verify the exact version of each match before treating as actionable.

With Anthropic Claude as the second analyzer pass:

```bash
export ANTHROPIC_API_KEY=sk-ant-...
pip install -e ".[anthropic]"
comp-hunter run-all --authorized "lab VM" --analyzer anthropic --output report.md
```

## Authorized use is a hard gate

Without `--authorized "<reason>"`, every active command stops with an explicit error. The reason string is recorded in the report metadata. This is not security theater; it is the audit trail that lets you defend the engagement scope later.

## Disclaimer

DFIR tooling. Designed for hosts the operator owns or is engaged to triage under a Rules of Engagement. The tool only **reads** state; it does not modify, quarantine, or remediate. Full legal context in [DISCLAIMER.md](DISCLAIMER.md).

## License

MIT. See [LICENSE](LICENSE).

## Author

Leonardo Jaguaribe. Cybersecurity instructor with the Brazilian Army. OSCP, preparing OSEP. Contributing to the global movement of AI doctrine in cybersecurity, adapted to the doctrine each company, public agency, or defense organism already operates.
