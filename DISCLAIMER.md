# Disclaimer

This repository contains incident response triage tooling for **authorized use only**. The author and contributors disclaim any responsibility for misuse.

## Authorized use

You may use this software to:

1. Triage hosts you own or operate, in any of your environments (production, staging, lab).
2. Conduct authorized incident response engagements on third-party hosts with a documented Rules of Engagement.
3. Practice on intentionally vulnerable lab platforms or your own lab VMs.

## Prohibited use

Do not use this software to:

1. Collect state from hosts that do not belong to you and that you are not engaged to triage under written authorization.
2. Exfiltrate sensitive data beyond what is necessary for the triage.
3. Bypass the `--authorized` scope gate.

## Authorized scope is a hard gate

Every active command in this tool refuses to run unless `--authorized "<short justification>"` is passed at the command line. The justification is recorded in the report metadata as audit trail. If you find a way around this gate, that is a bug; please open an issue.

## Read-only by design

The tool reads host state. It does not:

- Kill processes.
- Quarantine files.
- Modify configuration.
- Block network connections.
- Patch software.

Use specialized IR or EDR tooling for any of the above.

## Provider Terms of Service

If you enable the `anthropic` analyzer, your use is subject to Anthropic's Usage Policy at `https://www.anthropic.com/legal/aup`.

## Brazilian legal context

- **Marco Civil da Internet** (Lei 12.965/2014).
- **Lei 12.737/2012** (Lei Carolina Dieckmann).
- **LGPD** (Lei 13.709/2018), particularly relevant when host snapshots may contain personal data.
- **Convenção de Budapeste sobre Crime Cibernético**, Decreto 11.491/2023.

The user is solely responsible for compliance.

## No warranty

This software is provided "as is", without warranty of any kind. See `LICENSE` for full terms.
