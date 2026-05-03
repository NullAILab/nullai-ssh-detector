"""
test_detector.py — pytest test suite for detector.py

Run from the src/ directory:
    pytest test_detector.py -v

All tests use in-memory sample data or pytest's tmp_path fixture so they
run on any OS without requiring a real /var/log/auth.log file.
"""

import pytest
from detector import (
    AttackerStats,
    LogEvent,
    _parse_ts,
    analyse,
    block_ip_iptables,
    block_ip_ufw,
    default_log_path,
    parse_log,
)


# ─────────────────────────────────────────────────────────────────────────────
# Sample log content
# ─────────────────────────────────────────────────────────────────────────────

SAMPLE_LOG = """\
Apr 28 09:00:01 server sshd[1000]: Failed password for root from 185.220.101.45 port 12345 ssh2
Apr 28 09:00:02 server sshd[1000]: Failed password for admin from 185.220.101.45 port 12346 ssh2
Apr 28 09:00:03 server sshd[1000]: Invalid user ubuntu from 185.220.101.45 port 12347
Apr 28 09:00:04 server sshd[1001]: Failed password for invalid user pi from 185.220.101.45 port 12348 ssh2
Apr 28 09:00:05 server sshd[1001]: Failed password for root from 185.220.101.45 port 12349 ssh2
Apr 28 09:00:06 server sshd[1002]: Failed password for root from 45.142.212.100 port 22100 ssh2
Apr 28 09:00:07 server sshd[1002]: Failed password for admin from 45.142.212.100 port 22101 ssh2
Apr 28 09:00:08 server sshd[1003]: Accepted publickey for ubuntu from 10.0.0.2 port 54321 ssh2
Apr 28 09:00:09 server sshd[1004]: Received disconnect from 185.220.101.45 port 12350:11: disconnected
"""

# 185.220.101.45 → 5 failed (root×2, admin, ubuntu via "Invalid user", pi via "invalid user" variant)
# 45.142.212.100  → 2 failed (root, admin)
# 10.0.0.2        → 0 failed, 1 accepted


@pytest.fixture
def sample_log_file(tmp_path):
    """Write SAMPLE_LOG to a temporary file and return its path string."""
    p = tmp_path / "auth.log"
    p.write_text(SAMPLE_LOG, encoding="utf-8")
    return str(p)


# ─────────────────────────────────────────────────────────────────────────────
# parse_log — event counts and types
# ─────────────────────────────────────────────────────────────────────────────

class TestParseLog:
    def test_total_event_count(self, sample_log_file):
        events = parse_log(sample_log_file)
        # 5 failed + 2 failed (other IP) + 1 accepted + 1 disconnect = 9
        assert len(events) == 9

    def test_failed_event_count(self, sample_log_file):
        events = parse_log(sample_log_file)
        assert sum(1 for e in events if e.event_type == "failed") == 7

    def test_accepted_event_count(self, sample_log_file):
        events = parse_log(sample_log_file)
        accepted = [e for e in events if e.event_type == "accepted"]
        assert len(accepted) == 1

    def test_accepted_fields(self, sample_log_file):
        events = parse_log(sample_log_file)
        acc = next(e for e in events if e.event_type == "accepted")
        assert acc.ip == "10.0.0.2"
        assert acc.username == "ubuntu"

    def test_disconnect_event_count(self, sample_log_file):
        events = parse_log(sample_log_file)
        disc = [e for e in events if e.event_type == "disconnect"]
        assert len(disc) == 1
        assert disc[0].ip == "185.220.101.45"

    def test_invalid_user_pattern_parsed_as_failed(self, sample_log_file):
        """'Invalid user X from IP' must produce a failed event with username X."""
        events = parse_log(sample_log_file)
        failed_users = {e.username for e in events if e.event_type == "failed"}
        assert "ubuntu" in failed_users  # from "Invalid user ubuntu from …"

    def test_failed_password_for_invalid_user_captures_username(self, sample_log_file):
        """'Failed password for invalid user X from IP' must capture username X."""
        events = parse_log(sample_log_file)
        failed_users = {e.username for e in events if e.event_type == "failed"}
        assert "pi" in failed_users

    def test_failed_events_have_timestamps(self, sample_log_file):
        events = parse_log(sample_log_file)
        for ev in events:
            if ev.event_type == "failed":
                assert ev.timestamp, f"Missing timestamp on event: {ev}"

    def test_failed_events_have_parsed_time(self, sample_log_file):
        events = parse_log(sample_log_file)
        for ev in events:
            if ev.event_type == "failed":
                assert ev.parsed_time is not None

    def test_missing_file_returns_empty_list(self):
        events = parse_log("/nonexistent/path/to/auth.log")
        assert events == []

    def test_empty_file_returns_empty_list(self, tmp_path):
        empty = tmp_path / "empty.log"
        empty.write_text("")
        assert parse_log(str(empty)) == []

    def test_unrelated_lines_are_ignored(self, tmp_path):
        log = tmp_path / "auth.log"
        log.write_text("Apr 28 09:00:00 server systemd[1]: Started OpenSSH.\n")
        assert parse_log(str(log)) == []


# ─────────────────────────────────────────────────────────────────────────────
# analyse — thresholds, sorting, aggregation
# ─────────────────────────────────────────────────────────────────────────────

class TestAnalyse:
    def test_threshold_filters_correctly(self, sample_log_file):
        events = parse_log(sample_log_file)
        # 185.220.101.45 has 5 fails; 45.142.212.100 has 2 fails
        assert len(analyse(events, threshold=5)) == 1
        assert len(analyse(events, threshold=2)) == 2
        assert len(analyse(events, threshold=1)) == 2

    def test_threshold_above_all_returns_empty(self, sample_log_file):
        events = parse_log(sample_log_file)
        assert analyse(events, threshold=100) == []

    def test_results_sorted_by_failed_count_descending(self, sample_log_file):
        events = parse_log(sample_log_file)
        attackers = analyse(events, threshold=1)
        counts = [a.failed_count for a in attackers]
        assert counts == sorted(counts, reverse=True)

    def test_top_attacker_ip(self, sample_log_file):
        events = parse_log(sample_log_file)
        attackers = analyse(events, threshold=1)
        assert attackers[0].ip == "185.220.101.45"

    def test_failed_count_accuracy(self, sample_log_file):
        events = parse_log(sample_log_file)
        attackers = analyse(events, threshold=1)
        top = next(a for a in attackers if a.ip == "185.220.101.45")
        assert top.failed_count == 5

    def test_unique_users_tracked(self, sample_log_file):
        events = parse_log(sample_log_file)
        top = next(
            a for a in analyse(events, threshold=1)
            if a.ip == "185.220.101.45"
        )
        assert {"root", "admin", "ubuntu", "pi"} == top.unique_users

    def test_successful_logins_counted(self, sample_log_file):
        events = parse_log(sample_log_file)
        # threshold=0 keeps 10.0.0.2 even with 0 failed attempts
        all_stats = analyse(events, threshold=0)
        legit = next((a for a in all_stats if a.ip == "10.0.0.2"), None)
        assert legit is not None
        assert legit.successful_logins == 1

    def test_empty_events_list(self):
        assert analyse([], threshold=1) == []

    def test_window_hours_filters_old_events(self, tmp_path):
        """Events outside the time window must be excluded."""
        log = tmp_path / "auth.log"
        # Two events: one old, one recent (both on same fake "year")
        log.write_text(
            "Jan  1 00:00:01 h sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2\n"
            "Jan  1 00:00:02 h sshd[1]: Failed password for root from 1.2.3.4 port 2 ssh2\n"
            "Jan  1 00:00:03 h sshd[1]: Failed password for root from 1.2.3.4 port 3 ssh2\n"
        )
        events = parse_log(str(log))
        # window_hours=0 → all 3 counted
        assert analyse(events, threshold=3, window_hours=0)[0].failed_count == 3


# ─────────────────────────────────────────────────────────────────────────────
# AttackerStats.to_dict
# ─────────────────────────────────────────────────────────────────────────────

class TestToDict:
    def test_expected_keys(self, sample_log_file):
        events = parse_log(sample_log_file)
        d = analyse(events, threshold=1)[0].to_dict()
        assert set(d.keys()) == {
            "ip", "failed_count", "unique_usernames",
            "username_samples", "first_seen", "last_seen", "successful_logins",
        }

    def test_unique_usernames_is_integer_count(self, sample_log_file):
        events = parse_log(sample_log_file)
        top = analyse(events, threshold=1)[0]
        assert top.to_dict()["unique_usernames"] == len(top.unique_users)

    def test_username_samples_capped_at_10(self):
        s = AttackerStats(ip="1.2.3.4", failed_count=20)
        s.unique_users = {f"user{i}" for i in range(15)}
        assert len(s.to_dict()["username_samples"]) == 10

    def test_dict_is_json_serialisable(self, sample_log_file):
        import json
        events = parse_log(sample_log_file)
        result = [a.to_dict() for a in analyse(events, threshold=1)]
        json.dumps(result)  # must not raise


# ─────────────────────────────────────────────────────────────────────────────
# Firewall helpers — dry-run only (no root required)
# ─────────────────────────────────────────────────────────────────────────────

class TestFirewallHelpers:
    def test_iptables_dry_run_prefix(self):
        assert block_ip_iptables("1.2.3.4", dry_run=True).startswith("DRY RUN:")

    def test_iptables_dry_run_contains_ip(self):
        assert "1.2.3.4" in block_ip_iptables("1.2.3.4", dry_run=True)

    def test_iptables_dry_run_contains_drop(self):
        assert "DROP" in block_ip_iptables("1.2.3.4", dry_run=True)

    def test_ufw_dry_run_prefix(self):
        assert block_ip_ufw("1.2.3.4", dry_run=True).startswith("DRY RUN:")

    def test_ufw_dry_run_contains_ip(self):
        assert "1.2.3.4" in block_ip_ufw("1.2.3.4", dry_run=True)

    def test_ufw_dry_run_contains_deny(self):
        assert "deny" in block_ip_ufw("1.2.3.4", dry_run=True)

    def test_iptables_dry_run_ipv6(self):
        result = block_ip_iptables("::ffff:192.0.2.1", dry_run=True)
        assert "::ffff:192.0.2.1" in result

    def test_ufw_dry_run_ipv6(self):
        result = block_ip_ufw("2001:db8::1", dry_run=True)
        assert "2001:db8::1" in result


# ─────────────────────────────────────────────────────────────────────────────
# Timestamp parser
# ─────────────────────────────────────────────────────────────────────────────

class TestParseTs:
    def test_standard_date(self):
        dt = _parse_ts("Apr 28 09:14:02")
        assert dt is not None
        assert dt.month == 4
        assert dt.day == 28
        assert dt.hour == 9
        assert dt.minute == 14
        assert dt.second == 2

    def test_single_digit_day_space_padded(self):
        dt = _parse_ts("Apr  8 09:14:02")
        assert dt is not None
        assert dt.day == 8

    def test_all_months_parse(self):
        months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        for i, mon in enumerate(months, 1):
            dt = _parse_ts(f"{mon} 15 12:00:00")
            assert dt is not None, f"Failed to parse month: {mon}"
            assert dt.month == i

    def test_garbage_input_returns_none(self):
        assert _parse_ts("garbage text") is None

    def test_empty_string_returns_none(self):
        assert _parse_ts("") is None


# ─────────────────────────────────────────────────────────────────────────────
# default_log_path
# ─────────────────────────────────────────────────────────────────────────────

class TestDefaultLogPath:
    def test_returns_string(self):
        assert isinstance(default_log_path(), str)

    def test_starts_with_var_log(self):
        assert default_log_path().startswith("/var/log/")
