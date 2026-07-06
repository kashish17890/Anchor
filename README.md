# Anchor

Automated Linux hardening scanner and remediation toolkit. Anchor audits a
running Linux system against **26 individual hardening checks across 8
security categories**, modeled on CIS Benchmark-style controls, and produces
a scored report (text, JSON, or HTML). It can optionally auto-remediate
fixable findings with a `--dry-run` preview mode.

Built as part of ongoing coursework in Secure System Design and System
Hardening & Data Security.

## Why this exists

Manually auditing a Linux box against a hardening checklist (SSH config,
firewall state, password policy, file permissions, kernel network
parameters, patch hygiene, logging) is repetitive and error-prone. Anchor
turns that checklist into code: every check is a small, testable, read-only
Python class that inspects real system state and reports PASS/FAIL/WARN
with the exact evidence it found and, where possible, the exact fix.

## Architecture

```
anchor/
├── models.py          # CheckResult, Severity, Status, ScanReport dataclasses
├── utils.py           # safe file reads + subprocess wrappers (read-only helpers)
├── core.py            # discovers & runs all checks, aggregates a ScanReport
├── report.py           # renders a ScanReport as text / JSON / HTML
├── cli.py              # argparse CLI: scan, list-checks, --apply, --dry-run
└── checks/
    ├── ssh.py               # SSH-01..05  – sshd_config hardening
    ├── firewall.py          # FW-01..03   – ufw presence/state/default policy
    ├── password_policy.py   # PW-01..03   – login.defs + PAM password rules
    ├── file_permissions.py  # FP-01..04   – /etc/passwd, /etc/shadow, etc.
    ├── users.py              # USR-01..03  – UID 0 duplicates, empty passwords, shells
    ├── kernel.py             # KRN-01..05  – sysctl network hardening params
    ├── updates.py            # UPD-01      – unattended-upgrades config
    └── logging_audit.py      # LOG-01..02  – auditd / rsyslog presence
```

**Design principle:** every `run()` method is strictly read-only. Any
system-modifying code lives in a separate `remediate()` method on the same
check class, and `remediate()` is *only ever invoked* when the CLI is run
with `--apply` (never during a plain `scan`). `--apply --dry-run` shows
every change that would be made without touching the filesystem.

Each check returns a `CheckResult`: a status (PASS/FAIL/WARN/ERROR/SKIPPED),
a severity (CRITICAL → INFO), the literal evidence read from the system, and
a human-readable remediation string. A `ScanReport` aggregates all results
and computes a **hardening score** — pass rate over all checks that
actually executed (excluding SKIPPED/ERROR, so a system missing a component
like `ufw` isn't unfairly scored on checks that couldn't run).

## Installation

```bash
git clone https://github.com/kashish17890/anchor.git
cd anchor
pip install -e .
```

## Usage

```bash
anchor list-checks                        # see all 26 checks and their IDs
anchor scan                                # full scan, text report to stdout
anchor scan --format json -o report.json   # machine-readable output
anchor scan --format html -o report.html   # shareable HTML report
anchor scan --category "SSH Configuration" # scope to one category
sudo anchor scan --apply --dry-run         # preview every fix, change nothing
sudo anchor scan --apply                   # apply every fixable remediation
```

Exit code is `1` if any check fails and `0` otherwise, so `anchor scan` can
be dropped straight into a CI pipeline as a security gate.

## Sample results

Real scan run against a bare Ubuntu 24.04 container (see `sample-output/`
for the full text/JSON/HTML reports):

```
Hardening Score: 50.0%  (9 pass / 9 fail / 0 warn / 5 error / 3 skipped, 26 total)
```

Findings included: no firewall installed (FW-01), no password expiry policy
(PW-01: `PASS_MAX_DAYS 99999`), ICMP redirects accepted (KRN-02), and a
non-root system account with an interactive shell (USR-03) — all real,
specific, evidence-backed findings, not generic output.

Applying `--apply` on the Password Policy category actually rewrote
`/etc/login.defs`, changing `PASS_MAX_DAYS` from `99999` to `90` in place —
verified by re-reading the file after the run.

## Testing

17 unit tests covering the scoring model, category filtering, remediation
gating (only fixable + selected checks are touched), and SSH check logic
against mocked config content (root login, password auth, legacy protocol 1,
brute-force rate limiting).

```bash
pip install -r requirements-dev.txt
pytest tests/ -v
```

## Checks implemented (26 total)

| ID | Category | Check |
|---|---|---|
| SSH-01..05 | SSH Configuration | Root login, password auth, protocol version, empty passwords, MaxAuthTries |
| FW-01..03 | Firewall | ufw installed, active, default-deny incoming |
| PW-01..03 | Password Policy | Max password age, minimum length (pam_pwquality), account lockout |
| FP-01..04 | File Permissions | /etc/passwd, /etc/shadow, sshd_config, /etc/gshadow |
| USR-01..03 | User Accounts | Duplicate UID 0, empty password hashes, system account shells |
| KRN-01..05 | Kernel / Network Hardening | Source routing, ICMP redirects, SYN cookies, martian logging, IP forwarding |
| UPD-01 | Patch Management | unattended-upgrades enabled |
| LOG-01..02 | Logging & Auditing | auditd, rsyslog/journald present |

## Roadmap

- CIS Benchmark section-number mapping per check
- Windows/macOS check modules behind the same `BaseCheck` interface
- Scheduled scans with historical score tracking
