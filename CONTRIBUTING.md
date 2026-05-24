# Contributing

Thanks for considering a contribution. Read this short guide first.

## Scope

The project covers **read-only triage of suspected host compromise**. Contributions that fit:

- New collector for a platform not yet covered (Windows in v0.2.0, macOS later).
- New collector category (kernel modules, browser artifacts, container runtime state).
- New analyzer (a different heuristic ruleset, a different AI provider, integration with YARA scans).
- New reporter (HTML, JSON for ticketing systems, plain-text for terminals).
- Improvements to scope gating (alternative authorization confirmation flows).

Out of scope:

- Anything that modifies host state (quarantine, kill process, remove persistence). Use specialized IR tooling for that.
- Cloud-side controls (Falcon, Defender, Sentinel APIs). Different repository, different threat model.
- Threat intelligence feeds beyond what `cve-zerolag` ingests (NVD, EPSS, KEV).

## How to add a collector

1. Open an issue with the platform, the category, and the commands you intend to invoke.
2. Wait for a thumbs-up before writing code.
3. Submit a PR with: the collector module under `src/compromise_hunter/collectors/`, a Pydantic model contribution if needed, smoke tests, an example output redacted under `examples/`.

## Style

- Python 3.11+, type hints required.
- `ruff check` and `mypy --strict` must pass.
- `pytest` must pass on the smoke suite (which mocks subprocess calls).
- Commit messages in present tense, imperative form.

## Tests

```bash
pip install -e ".[dev]"
ruff check src/ tests/
mypy --strict src/
pytest
```

## Code of conduct

Be technical, be specific, be respectful.
