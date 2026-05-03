"""
detector.py — SSH brute-force log analyser.

Parses /var/log/auth.log (Ubuntu/Debian) or /var/log/secure (RHEL/CentOS)
and identifies source IPs exhibiting brute-force behaviour against the SSH
daemon.

Detection strategy
------------------
A source IP is flagged when the number of failed authentication attempts
(``Failed password`` and ``Invalid user`` syslog entries) meets or exceeds a
configurable threshold.  An optional time-window argument restricts counting
to events within the last N hours of the most recent log entry, which reduces
noise in long-lived log files.

Firewall integration
--------------------
``block_ip_iptables`` and ``block_ip_ufw`` build the shell command that would
block the IP.  Both operate in dry-run mode by default so that accidental
execution never modifies firewall state without explicit intent.

No external dependencies — standard library only.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional


# ─────────────────────────────────────────────────────────────────────────────
# Regex patterns
# ─────────────────────────────────────────────────────────────────────────────

# Syslog timestamp: "Apr 28 09:14:02" or "Apr  8 09:14:02" (space-padded day)
_TS_PAT = r"(\w{3}\s{1,2}\d{1,2}\s+\d{2}:\d{2}:\d{2})"

# IP address: IPv4 (192.168.1.1) and IPv6 (::1, 2001:db8::1, ::ffff:192.0.2.1)
_IP_PAT = r"([\da-fA-F:\.]+)"

# "Failed password for root from IP" and
# "Failed password for invalid user bob from IP" and
# "Invalid user alice from IP"
_RE_FAILED = re.compile(
    _TS_PAT
    + r".*?"
    + r"(?:Failed password for(?: invalid user)? (\S+)|Invalid user (\S+))"
    + r" from "
    + _IP_PAT
)

# "Accepted password/publickey for user from IP"
_RE_ACCEPTED = re.compile(
    _TS_PAT
    + r".*?Accepted (?:password|publickey) for (\S+) from "
    + _IP_PAT
)

# "Received disconnect from IP"
_RE_DISCONNECT = re.compile(
    r".*?Received disconnect from " + _IP_PAT
)

# Month-name → integer for timestamp parsing
_MONTHS: dict[str, int] = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


# ─────────────────────────────────────────────────────────────────────────────
# Data structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class LogEvent:
    """A single parsed SSH-related syslog entry."""

    timestamp: str
    event_type: str        # "failed" | "accepted" | "disconnect"
    ip: str
    username: str = ""
    parsed_time: Optional[datetime] = field(default=None, repr=False)


@dataclass
class AttackerStats:
    """Aggregated authentication statistics for a single source IP."""

    ip: str
    failed_count: int = 0
    unique_users: set = field(default_factory=set)
    first_seen: str = ""
    last_seen: str = ""
    successful_logins: int = 0

    def to_dict(self) -> dict:
        """Return a JSON-serialisable representation."""
        return {
            "ip":                self.ip,
            "failed_count":      self.failed_count,
            "unique_usernames":  len(self.unique_users),
            "username_samples":  sorted(self.unique_users)[:10],
            "first_seen":        self.first_seen,
            "last_seen":         self.last_seen,
            "successful_logins": self.successful_logins,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Timestamp helpers
# ─────────────────────────────────────────────────────────────────────────────

def _parse_ts(ts_str: str) -> Optional[datetime]:
    """
    Parse a syslog timestamp such as ``"Apr 28 09:14:02"``.

    Auth logs do not embed a year.  We assume the current calendar year and
    step back one year for any date that appears to be in the future — this
    correctly handles log files that span a December → January boundary.

    Returns ``None`` on any parse failure so callers can skip bad lines
    gracefully.
    """
    try:
        parts = ts_str.split()
        month = _MONTHS.get(parts[0])
        if month is None:
            return None
        day = int(parts[1])
        h, m, s = map(int, parts[2].split(":"))
        now = datetime.now()
        dt  = datetime(now.year, month, day, h, m, s)
        # If the date is more than one day in the future, it belongs to last year.
        if dt > now + timedelta(days=1):
            dt = dt.replace(year=now.year - 1)
        return dt
    except (IndexError, ValueError):
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Log parsing
# ─────────────────────────────────────────────────────────────────────────────

def parse_log(path: str) -> list[LogEvent]:
    """
    Parse an SSH auth log file into structured events.

    Lines that do not match any known syslog pattern are silently skipped.
    The function never raises — a missing or unreadable file returns an empty
    list so callers do not need to guard against ``FileNotFoundError``.

    Args:
        path: Absolute path to the auth log file.

    Returns:
        List of :class:`LogEvent` objects in the order they appear in the file.
    """
    events: list[LogEvent] = []
    try:
        with open(path, "r", errors="replace") as fh:
            for line in fh:
                m = _RE_FAILED.search(line)
                if m:
                    ts_str = m.group(1)
                    user   = m.group(2) or m.group(3) or ""
                    ip     = m.group(4)
                    events.append(LogEvent(
                        timestamp=ts_str,
                        event_type="failed",
                        ip=ip,
                        username=user,
                        parsed_time=_parse_ts(ts_str),
                    ))
                    continue

                m = _RE_ACCEPTED.search(line)
                if m:
                    ts_str = m.group(1)
                    events.append(LogEvent(
                        timestamp=ts_str,
                        event_type="accepted",
                        ip=m.group(3),
                        username=m.group(2),
                        parsed_time=_parse_ts(ts_str),
                    ))
                    continue

                m = _RE_DISCONNECT.search(line)
                if m:
                    events.append(LogEvent(
                        timestamp="",
                        event_type="disconnect",
                        ip=m.group(1),
                    ))

    except (FileNotFoundError, PermissionError):
        pass

    return events


# ─────────────────────────────────────────────────────────────────────────────
# Analysis
# ─────────────────────────────────────────────────────────────────────────────

def analyse(
    events: list[LogEvent],
    threshold: int = 10,
    window_hours: int = 0,
) -> list[AttackerStats]:
    """
    Identify brute-force sources from a parsed event list.

    Args:
        events:       Output of :func:`parse_log`.
        threshold:    Minimum failed-attempt count to flag an IP as an attacker.
        window_hours: When > 0, restrict counting to events within this many
                      hours of the *most recent* event in the log.  Pass ``0``
                      (the default) to analyse the entire file with no cutoff.

    Returns:
        List of :class:`AttackerStats` sorted by ``failed_count`` descending.
    """
    # Determine time-window cutoff relative to the newest event
    cutoff: Optional[datetime] = None
    if window_hours > 0:
        latest = max(
            (ev.parsed_time for ev in events if ev.parsed_time),
            default=None,
        )
        if latest:
            cutoff = latest - timedelta(hours=window_hours)

    stats: dict[str, AttackerStats] = {}

    for ev in events:
        # Skip events older than the cutoff when a window is active
        if cutoff and ev.parsed_time and ev.parsed_time < cutoff:
            continue

        if ev.event_type == "failed":
            if ev.ip not in stats:
                stats[ev.ip] = AttackerStats(ip=ev.ip, first_seen=ev.timestamp)
            s = stats[ev.ip]
            s.failed_count += 1
            s.last_seen = ev.timestamp
            if ev.username:
                s.unique_users.add(ev.username)

        elif ev.event_type == "accepted":
            if ev.ip not in stats:
                stats[ev.ip] = AttackerStats(ip=ev.ip)
            stats[ev.ip].successful_logins += 1

    flagged = [s for s in stats.values() if s.failed_count >= threshold]
    flagged.sort(key=lambda x: -x.failed_count)
    return flagged


# ─────────────────────────────────────────────────────────────────────────────
# Firewall integration
# ─────────────────────────────────────────────────────────────────────────────

def block_ip_iptables(ip: str, dry_run: bool = True) -> str:
    """
    Block an IP address with ``iptables``.

    In dry-run mode (default) the command is formatted and returned but never
    executed.  Live mode (``dry_run=False``) requires root privileges; the
    function returns a ``"BLOCKED:"`` or ``"ERROR:"`` prefixed string so
    callers can log or display the outcome uniformly.
    """
    cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
    if dry_run:
        return f"DRY RUN: {' '.join(cmd)}"
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        return f"BLOCKED: {' '.join(cmd)}"
    except subprocess.CalledProcessError as exc:
        return f"ERROR: {exc.stderr.decode().strip()}"
    except FileNotFoundError:
        return "ERROR: iptables not found — are you on a Linux system with iptables installed?"


def block_ip_ufw(ip: str, dry_run: bool = True) -> str:
    """
    Block an IP address with ``ufw`` (Ubuntu/Debian firewall frontend).

    Behaviour mirrors :func:`block_ip_iptables` for return-value consistency.
    """
    cmd = ["ufw", "deny", "from", ip, "to", "any"]
    if dry_run:
        return f"DRY RUN: {' '.join(cmd)}"
    try:
        subprocess.run(cmd, check=True, capture_output=True)
        return f"BLOCKED: {' '.join(cmd)}"
    except subprocess.CalledProcessError as exc:
        return f"ERROR: {exc.stderr.decode().strip()}"
    except FileNotFoundError:
        return "ERROR: ufw not found — are you on a Linux system with ufw installed?"


# ─────────────────────────────────────────────────────────────────────────────
# Utility
# ─────────────────────────────────────────────────────────────────────────────

def default_log_path() -> str:
    """
    Return the most likely SSH auth log path for the running OS.

    Checks known locations in priority order and falls back to the Ubuntu/Debian
    default when none are found (e.g. when running on a system without syslog).
    """
    candidates = [
        "/var/log/auth.log",   # Ubuntu / Debian
        "/var/log/secure",     # RHEL / CentOS / Fedora
        "/var/log/messages",   # Some minimal distros
    ]
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    return "/var/log/auth.log"
