# compromise-hunter

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

A small, opinionated assistant for **authorized** triage of suspected host compromise on Linux. Collects deterministic host snapshots (processes, network, persistence, users, suspicious filesystem activity), analyzes them with an offline heuristic ruleset by default or with Anthropic Claude as an opt-in second pass, and emits a Markdown report ready for a responder's notebook.

Built for blue-team operators and incident responders who need to close the gap between "ran a bunch of commands" and "narrative of what happened on this host" without copy-pasting between five terminals.

## What v0.1.0 ships

- **Linux collector** with five categories: processes, network sockets, users and login history, persistence (cron and systemd), recently-modified files in `/tmp`, `/var/tmp`, `/dev/shm`.
- **Pydantic models** for the host snapshot and the analysis findings.
- **Analyzers**: `heuristic` (default, offline) and `anthropic` (opt-in, requires `ANTHROPIC_API_KEY`).
- **Markdown reporter** with executive summary, findings table, evidence appendix.
- **CLI** `comp-hunter` with `collect`, `analyze`, `report`, `run-all`.
- **Hard scope gate**: every active command refuses to run unless `--authorized "<short justification>"` is passed.

## Roadmap

- **v0.2.0**: Windows collector (Get-Process, Get-NetTCPConnection, scheduled tasks, registry Run keys).
- **v0.3.0**: integration with `cve-zerolag` to correlate observed service versions against the CVE card catalog.
- **v0.4.0**: timeline reconstruction from collected mtimes and journal entries.

## Quick start

```bash
git clone https://github.com/leojaguaribe/compromise-hunter.git
cd compromise-hunter
python -m venv .venv && source .venv/bin/activate
pip install -e .

comp-hunter --help
```

Run an end-to-end triage on a host you own (lab VM, a CTF target, a system you operate):

```bash
comp-hunter run-all --authorized "lab VM, ROE ref. 2026-05-24" --output report.md
```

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
