# Changelog

All notable changes to this project will be documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] (2026-05-24, privacy hardening)

### Added

- `src/compromise_hunter/analyzers/sanitizer.py`: snapshot sanitizer that masks credential patterns (`--password=`, `Bearer <token>`, `aws_secret_access_key`, AKIA, sk-ant, sk-, ghp_, glpat-, generic `api[_-]?key=`), user paths (`/home/<user>/`, `/Users/<user>/`, `C:\Users\<user>\`), and hostname.
- `AnthropicAnalyzer` now sanitizes the snapshot before sending it to the Anthropic API by default. Operators can override with `--allow-cloud-pii` when they have explicit data-sharing authorization. The analysis summary always declares which mode ran (privacy note appended).
- CLI `analyze` and `run-all` accept `--allow-cloud-pii`.
- `SECURITY.md` with coordinated disclosure policy.

### Tests

- Three new tests cover sanitization of process command credentials, sanitization of Windows / Linux user paths, and sanitization of Anthropic API key patterns. Total smoke suite now 22 tests.

### Why

Closes an audit finding from 2026-05-24 where snapshot data containing credentials in command lines and PII in user paths was forwarded verbatim to Anthropic. Sanitization is on by default; opt-out is logged.

## [0.3.0] (2026-05-24, third release on same day)

### Added

- `correlation/` package: `CveCard` Pydantic model, `load_cards()` loader for YAML-frontmatter Markdown cards, `correlate()` substring matcher across snapshot processes and persistence entries.
- `analyzers/cve_correlation.py` with `CveCorrelationAnalyzer`. Cross-references the host snapshot against a CVE card catalog (compatible with `cve-zerolag`'s `cards/` schema). Produces `cve-correlation` category findings with the matched keyword, the source row, and the CVE metadata.
- CLI `analyze` and `run-all` gain `--analyzer cve-correlation` plus `--cards-dir <path>`.
- `pyyaml` added as a runtime dependency; `types-PyYAML` added to the dev extra.
- Smoke suite extended to 19 tests (added empty-dir behavior and synthetic-card correlation tests).

### Honesty note

The correlation is substring-based: a match means the observed string mentions a product or vendor declared in a card, not that the host is exploitable. The Finding's recommended action explicitly tells the responder to verify the exact version before treating as actionable. v0.4.0 will move toward CPE-style version matching for higher precision.

### Constraints inherited from v0.2.0

- Authorized scope is a hard gate on every active command.
- Read-only by design across both Linux and Windows collectors.
- Anthropic analyzer remains opt-in.

## [0.2.0] (2026-05-24, second release on same day)

### Added

- `WindowsCollector` under `src/compromise_hunter/collectors/windows.py`. Read-only PowerShell wrappers covering five categories: processes (`Get-CimInstance Win32_Process`), network sockets (`Get-NetTCPConnection`), users (logged-on user from `Win32_ComputerSystem`), persistence (scheduled tasks via `Get-ScheduledTask`, registry Run/RunOnce keys at HKLM and HKCU, services via `Get-CimInstance Win32_Service` filtered to Auto-start or Running), and recent files in `C:\Windows\Temp`, `C:\Temp`, and per-user `AppData\Local\Temp`.
- `detect_collector` factory in `src/compromise_hunter/collectors/__init__.py` that picks the right collector based on `sys.platform`, with an optional override accepting `linux`, `linux2`, `win32`, or `windows`.
- CLI `collect` and `run-all` commands now expose `--platform [auto|linux|windows]`, defaulting to `auto`.
- `PersistenceRow.kind` Literal extended to include `scheduled-task`, `registry-run`, and `service` for Windows persistence categories.
- Heuristic analyzer extended with Windows rules: process executing from temporary directories (`C:\Windows\Temp`, `C:\Temp`, `AppData\Local\Temp`, `C:\Users\Public`), and service with non-standard binary path (anything outside `System32`, `SysWOW64`, `Program Files`, `Program Files (x86)`).
- Smoke suite extended with 8 new tests covering `detect_collector` overrides, Windows persistence kinds, and Windows-flavored heuristic rules.

### Constraints inherited from v0.1.0

- Hard scope gate (`--authorized "<reason>"`) on every active command.
- Read-only by design across both Linux and Windows collectors.
- Anthropic analyzer remains opt-in via `--analyzer anthropic` plus `ANTHROPIC_API_KEY`.

## [0.1.0] (2026-05-24, first public release)

### Added

- Repository scaffolding: `README`, `LICENSE` (MIT), `CONTRIBUTING`, `DISCLAIMER`, `CLAUDE.md` constitution, `CHANGELOG`, `.gitignore`, `.gitleaks.toml`, `pyproject.toml`.
- Pydantic models in `src/compromise_hunter/models.py`: `ProcessRow`, `NetworkRow`, `UserRow`, `PersistenceRow`, `FilesystemRow`, `HostSnapshot`, `Finding`, `AnalysisResult`.
- Linux collector under `src/compromise_hunter/collectors/linux.py` with five categories.
- Analyzer base under `src/compromise_hunter/analyzers/base.py`.
- Heuristic analyzer (default, offline) under `src/compromise_hunter/analyzers/heuristic.py`.
- Anthropic analyzer (opt-in) under `src/compromise_hunter/analyzers/anthropic.py`.
- Markdown reporter under `src/compromise_hunter/reporters/markdown.py`.
- CLI under `src/compromise_hunter/cli.py` with subcommands `collect`, `analyze`, `report`, `run-all`.
- Smoke test suite in `tests/test_smoke.py` (mocks subprocess to remain platform-portable).
- Example report under `examples/sample-host-report.md`.

### Constraints in v0.1.0

- Linux only. Windows collector ships in v0.2.0.
- Heuristic analyzer covers a small starting set of patterns; expansion via PRs is expected.
- Anthropic analyzer is wired but not exercised in CI (requires API credentials).
