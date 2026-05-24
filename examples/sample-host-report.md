# Sample compromise-hunter report

This is a sample report produced by `comp-hunter run-all --authorized "lab VM, sample"` against a fictitious host. Used in the README and in writeups to illustrate the expected output format. Values are illustrative, not from a real engagement.

---

# Compromise Triage Report

- Host: `lab-host-01`
- Kernel: `6.6.0-lab`
- Collected at: `2026-05-24T16:00:00+00:00`
- Authorized reason: `lab VM, sample`
- Analyzer: `heuristic`

## Executive summary

Heuristic analysis of lab-host-01 produced 2 findings.

## Findings

| Severity | Category | Title | Recommendation |
|---|---|---|---|
| high | processes | Process executing from temporary path (PID 12345) | Verify binary hash, capture memory, check parent process tree. |
| medium | persistence | Recently modified persistence entry: /etc/cron.d/freshly-added | Validate change against change management records; rollback if unauthorized. |

### Evidence per finding

**Finding 1**: Process executing from temporary path (PID 12345)

```
root	/tmp/probe-001
```

**Finding 2**: Recently modified persistence entry: /etc/cron.d/freshly-added

```
mtime=2026-05-23T22:14:01+00:00, kind=cron
```

## Snapshot appendix

### Processes (1)

- PID 12345 (root): `/tmp/probe-001`

### Network sockets (0)

### Users (1)

- alice on pts/0

### Persistence entries (1)

- cron /etc/cron.d/freshly-added

### Recent filesystem (0)
