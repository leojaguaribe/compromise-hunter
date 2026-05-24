# Changelog

All notable changes to this project will be documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
