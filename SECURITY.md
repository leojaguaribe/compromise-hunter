# Security Policy

## Reporting a vulnerability

Found a security issue in **this repository's own code or configuration** (not a vulnerability in a host you triaged)? Please report it responsibly.

- **Private GitHub Security Advisory**: https://github.com/leojaguaribe/compromise-hunter/security/advisories/new (preferred)
- **Email**: leojaguaribe@gmail.com (PGP key available on request)

Do not open public issues for security findings before coordinated disclosure.

## In scope

- Bugs in the collectors (Linux or Windows) that could write to host state, escalate privileges, or execute unintended code (the tool is supposed to be read-only).
- Bugs in the CLI scope gate (`--authorized`) that allow active commands to run without the reason string.
- Anthropic analyzer paths that leak host data (PII, credentials, paths) without sanitization or without operator opt-in.
- Snapshot artifacts that retain credentials or tokens from process command lines.
- Documentation that misleads users into legally risky actions (e.g., LGPD compliance gaps in the Anthropic analyzer path).

## Out of scope

- Vulnerabilities in target hosts you triaged with this tool. Those belong to the host owner, not to this repository.
- Vulnerabilities in upstream dependencies (`anthropic`, `click`, `pydantic`, `pyyaml`). File with the upstream maintainer.
- Theoretical attacks without a reproduction path.
- Use of this tool against third-party hosts without authorization (that is a crime, not a vulnerability in this repository).

## Coordinated disclosure timeline

- **Acknowledgement**: within 7 days of report.
- **Triage**: within 14 days.
- **Fix**: target 90 days from acknowledgement, sooner for critical issues.
- **Publication**: after fix is released and consumers have had a reasonable upgrade window.

If 90 days pass without a fix and the issue is reproducible and high-severity, the reporter is free to publish.

## Supported versions

Only the latest minor release line receives security fixes. Earlier releases are not patched.

## Acknowledgement

Contributors who report valid issues are credited in the release notes and in the GitHub Security Advisory unless they prefer to remain anonymous.
