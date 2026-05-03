# SSH Brute Force Detector

A command-line tool that parses SSH authentication logs, identifies brute-force
attacker IPs, and generates firewall block commands — all with zero external
dependencies.

> **Language:** Python 3.8+ &nbsp;|&nbsp; **Dependencies:** None (standard library only) &nbsp;|&nbsp; **Platform:** Linux / macOS

---

## The Problem

Every internet-exposed SSH server accumulates thousands of failed login attempts
daily from automated scanners.  Reviewing raw log files manually is tedious, and
production tools like `fail2ban` require daemon configuration and root access just
to get started.

This tool gives you an instant, ranked view of who is attacking your server and
what credentials they are trying — then hands you the exact `iptables` or `ufw`
command to block them.

---

## Who This Is For

| Audience | Use case |
|----------|----------|
| **System administrators** | Quick post-incident triage; identify attackers in seconds |
| **Security students** | Learn how brute-force detection works before studying `fail2ban` internals |
| **Homelab owners** | Lightweight monitoring without installing a daemon |
| **Incident responders** | Parse historical log archives with `--window` to scope an incident |

---

## Project Structure

```
14-ssh-bruteforce-detector/
├── LICENSE
├── README.md
├── .gitignore
├── src/
│   ├── detector.py        ← Log parser + analysis library (importable)
│   ├── main.py            ← CLI entry point
│   └── test_detector.py   ← pytest test suite (40 tests, no mocks needed)
└── docs/
    └── NOTES.md           ← Design decisions and extension points
```

---

## Setup

No dependencies to install.  Python 3.8 or later is the only requirement.

```bash
git clone https://github.com/NullAILab/nullai-ssh-detector.git
cd nullai-ssh-detector/src
python main.py --help
```

---

## Usage

### Basic analysis (auto-detects log path)

```bash
python main.py
```

### Custom log file and threshold

```bash
python main.py --log /var/log/auth.log --threshold 5
```

### Restrict to the last 24 hours

```bash
python main.py --window 24
```

### JSON output (pipe-friendly)

```bash
python main.py --json --top 10 | jq '.[] | {ip, failed_count}'
```

### Show dry-run block commands (default — no changes made)

```bash
python main.py
# [*] Block recommendations:
#   DRY RUN: iptables -A INPUT -s 185.220.101.45 -j DROP
```

### Actually block IPs with iptables (requires root)

```bash
sudo python main.py --block
```

### Use ufw instead of iptables

```bash
sudo python main.py --block --use-ufw
```

### Watch mode — re-analyse every 30 seconds

```bash
python main.py --watch
```

---

## Example Output

```
[*] Parsing /var/log/auth.log...
[*] Found 24,832 SSH events

──────────────────────────────────────────────────────────────────────
  IP Address             Attempts   Unique Users  Last Seen
  ──────────────────────────────────────────────────────────────────
  185.220.101.45           12,847             43  Apr 28 09:14:02
    ↳ Users tried: root, admin, ubuntu, pi … (+39 more)
  45.142.212.100            3,201             18  Apr 28 07:55:11
    ↳ Users tried: root, admin, oracle, postgres … (+14 more)
  91.240.118.12               847              7  Apr 28 06:30:44
    ↳ Users tried: root, test, user1, deploy … (+3 more)

  Total flagged IPs: 3

[*] Block recommendations:
  DRY RUN: iptables -A INPUT -s 185.220.101.45 -j DROP
  DRY RUN: iptables -A INPUT -s 45.142.212.100 -j DROP
  DRY RUN: iptables -A INPUT -s 91.240.118.12 -j DROP
```

---

## CLI Reference

| Flag | Default | Description |
|------|---------|-------------|
| `--log <path>` | auto-detect | Path to auth log file |
| `--threshold <n>` | `10` | Minimum failed attempts to flag an IP |
| `--window <hours>` | `0` (entire log) | Only count events within the last N hours |
| `--top <n>` | `20` | Number of attackers to display |
| `--block` | off (dry-run) | Execute firewall rules (requires root) |
| `--use-ufw` | off | Use `ufw` instead of `iptables` |
| `--json` | off | Output as JSON array |
| `--watch` | off | Re-analyse every 30 s |

---

## Supported Log Formats

| Distribution | Default log path |
|---|---|
| Ubuntu / Debian | `/var/log/auth.log` |
| RHEL / CentOS / Fedora | `/var/log/secure` |
| Other / custom | `--log <path>` |

Recognised syslog patterns:

```
Failed password for root from 1.2.3.4 port 12345 ssh2
Failed password for invalid user bob from 1.2.3.4 port 12346 ssh2
Invalid user alice from 1.2.3.4 port 12347
Accepted publickey for ubuntu from 10.0.0.2 port 54321 ssh2
Received disconnect from 1.2.3.4 port 12350:11:
```

Both IPv4 and IPv6 source addresses are supported.

---

## Running the Tests

```bash
cd src
pip install pytest          # one-time; no other dependencies needed
pytest test_detector.py -v
```

Expected output: **40 passed**.

The test suite covers:
- All three syslog event types (failed, accepted, disconnect)
- Both `Invalid user` and `Failed password for invalid user` patterns
- Threshold filtering and descending sort
- Time-window (`--window`) logic
- JSON serialisation correctness
- IPv4 and IPv6 in firewall helpers (dry-run only — no root required)
- Graceful handling of missing / empty / unreadable files

---

## Using `detector.py` as a Library

```python
from detector import parse_log, analyse, block_ip_iptables

events    = parse_log("/var/log/auth.log")
attackers = analyse(events, threshold=5, window_hours=24)

for attacker in attackers:
    print(attacker.ip, attacker.failed_count, attacker.unique_users)
    print(block_ip_iptables(attacker.ip, dry_run=True))
```

---

## Extending the Tool

The library is designed to be composable.  Common extension points:

- **More log formats** — add a new compiled regex and match it in `parse_log()`
- **Rate-based detection** — `LogEvent.parsed_time` is already populated; add a
  `analyse_rate()` function that flags IPs exceeding X attempts per minute
- **Persistence / reporting** — `AttackerStats.to_dict()` produces a
  JSON-serialisable dict; write results to a database or send to a webhook
- **Email / Slack alerts** — wrap `analyse()` in a cron job and compare the new
  flagged set against a previously stored set to alert on new attackers only

---

## How It Compares to fail2ban

`fail2ban` is the production choice for active, automated blocking.  This tool
is intentionally different:

| | This tool | fail2ban |
|---|---|---|
| Installation | `git clone` | package manager + config |
| Operation | on-demand CLI | background daemon |
| Blocking | dry-run by default | automatically modifies firewall |
| Log formats | SSH only | 100+ jails |
| Use case | audit, triage, learning | automated ongoing protection |

---

## Learning Objectives

- [ ] Understand the `syslog` format used by `sshd`
- [ ] Understand how count-based brute-force detection works
- [ ] Understand the difference between `iptables` and `ufw` rule insertion
- [ ] Understand why `fail2ban` combines a count threshold *and* a time window
- [ ] Understand why disabling password authentication (SSH keys only) eliminates this entire attack surface

---

## References

- [OpenSSH syslog messages](https://www.openssh.com/security.html)
- [fail2ban — production daemon for automated blocking](https://www.fail2ban.org/)
- [iptables man page](https://linux.die.net/man/8/iptables)
- [ufw documentation](https://help.ubuntu.com/community/UFW)
- MITRE ATT&CK: [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/)

---

## License

MIT — see [LICENSE](LICENSE) for full terms and responsible use guidelines.

---

*NullAI Lab — SSH Brute Force Detector*
