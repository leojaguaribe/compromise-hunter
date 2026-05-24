# CLAUDE.md, compromise-hunter constitution

## Project identity

`compromise-hunter` is a public, MIT-licensed Python tool for authorized triage of suspected host compromise. Hosted at `https://github.com/leojaguaribe/compromise-hunter`.

## Mission

Cut the time from "I think this host was hit" to "here is the narrative and the evidence" by combining deterministic collection, offline heuristic analysis, and opt-in AI second-pass.

## Stack

- Python 3.11+ (target).
- `click` for CLI.
- `pydantic` for typed snapshots and findings.
- Standard library `subprocess` for read-only host commands.
- Optional: `anthropic` for AI analyzer.

## Conventions

- Every collector lives under `src/compromise_hunter/collectors/` and implements `Collector.collect() -> CategorySnapshot`.
- Every analyzer lives under `src/compromise_hunter/analyzers/` and implements `Analyzer.analyze(snapshot: HostSnapshot) -> AnalysisResult`.
- Every reporter lives under `src/compromise_hunter/reporters/` and implements `Reporter.render(snapshot, analysis) -> str`.
- The CLI never invokes a collector without an `--authorized` reason string. The reason is recorded in the report metadata.

## Hard rules

1. **Authorized scope is a hard gate.** No `--authorized "<reason>"`, no execution. Encoded in the CLI; cannot be bypassed by environment variables or config files.
2. **Read-only.** No subprocess call writes to host state. Audit reviewers can confirm with one grep.
3. **No fabricated findings.** Heuristic analyzer flags only conditions it observed; AI analyzer cites only fields present in the snapshot.
4. **AI analyzer is opt-in.** Default is the offline heuristic. Anthropic provider requires explicit flag and API key.
5. **No exfiltration.** Snapshot data stays local unless the operator chooses to ship it to Anthropic via the AI analyzer (which is documented in the disclaimer).
6. **English-first.**

## Definition of done (per release)

- Build: `pip install -e .` succeeds.
- Lint: `ruff check src/ tests/` clean.
- Types: `mypy --strict src/` clean.
- Tests: `pytest` passes the smoke suite (which mocks subprocess to remain platform-portable).
- Example snapshot and example report in `examples/`.
- README updated for the release.

## Project boundaries

- No write-side IR (quarantine, isolate, patch). Different category of tool.
- No active scanning (no nmap, no curl against external hosts).
- No agent or daemon mode. Run on demand.
- No long-term storage of snapshots. The operator decides where to file them.
