"""
main.py — SSH Brute Force Detector CLI

Analyses SSH authentication logs to surface brute-force attacker IPs,
ranked by failed-login count.  Optionally generates firewall block commands
(dry-run by default) and supports a continuous watch mode.

Usage
-----
    python main.py [options]

Options
-------
    --log <path>         Auth log file  (default: auto-detect)
    --threshold <n>      Minimum failed attempts to flag an IP  (default: 10)
    --window <hours>     Only count events within the last N hours  (default: 0 = all)
    --top <n>            Show top N attackers  (default: 20)
    --block              Execute firewall rules (requires root; default is dry-run)
    --use-ufw            Use ufw instead of iptables
    --json               Output results as JSON
    --watch              Re-analyse every 30 seconds  (Ctrl+C to stop)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from detector import (
    AttackerStats,
    analyse,
    block_ip_iptables,
    block_ip_ufw,
    default_log_path,
    parse_log,
)

# ANSI colour codes (gracefully ignored on terminals that don't support them)
_RED    = "\033[91m"
_YELLOW = "\033[93m"
_GREEN  = "\033[92m"
_CYAN   = "\033[96m"
_RESET  = "\033[0m"

_COL_WIDTH = 70


# ─────────────────────────────────────────────────────────────────────────────
# Rendering
# ─────────────────────────────────────────────────────────────────────────────

def _colour_for(count: int) -> str:
    if count >= 1_000:
        return _RED
    if count >= 100:
        return _YELLOW
    return _CYAN


def render_attackers(attackers: list[AttackerStats], top_n: int) -> None:
    """Print a human-readable attacker summary table to stdout."""
    if not attackers:
        print(f"\n{_GREEN}[+] No brute-force activity detected above threshold.{_RESET}")
        return

    print(f"\n{'─' * _COL_WIDTH}")
    print(f"  {'IP Address':<22} {'Attempts':>10} {'Unique Users':>14}  {'Last Seen'}")
    print(f"  {'─' * 22} {'─' * 10} {'─' * 14}  {'─' * 20}")

    for s in attackers[:top_n]:
        col = _colour_for(s.failed_count)
        print(
            f"  {col}{s.ip:<22}{_RESET}"
            f" {s.failed_count:>10,}"
            f" {len(s.unique_users):>14}"
            f"  {s.last_seen}"
        )
        if s.unique_users:
            sample = ", ".join(sorted(s.unique_users)[:4])
            extra  = len(s.unique_users) - 4
            if extra > 0:
                sample += f" … (+{extra} more)"
            print(f"    {_YELLOW}↳ Users tried:{_RESET} {sample}")

    print(f"\n  Total flagged IPs: {len(attackers)}")
    print()


def render_block_recommendations(
    attackers: list[AttackerStats],
    top_n: int,
    *,
    use_ufw: bool,
    dry_run: bool,
) -> None:
    """Print firewall commands (or actually run them if dry_run is False)."""
    block_fn = block_ip_ufw if use_ufw else block_ip_iptables
    print("[*] Block recommendations:")
    for s in attackers[:top_n]:
        result = block_fn(s.ip, dry_run=dry_run)
        print(f"  {result}")


# ─────────────────────────────────────────────────────────────────────────────
# Analysis pipeline
# ─────────────────────────────────────────────────────────────────────────────

def run_analysis(args: argparse.Namespace) -> list[AttackerStats]:
    """Parse the log and return the flagged attacker list."""
    log_path = args.log or default_log_path()
    if not Path(log_path).exists():
        print(f"[!] Log file not found: {log_path}", file=sys.stderr)
        return []

    print(f"[*] Parsing {log_path}...")
    events = parse_log(log_path)
    print(f"[*] Found {len(events):,} SSH events")

    attackers = analyse(events, threshold=args.threshold, window_hours=args.window)
    return attackers


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Detect SSH brute-force attackers from auth log files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("--log",       default="",   help="Auth log path (auto-detected if omitted)")
    p.add_argument("--threshold", type=int, default=10,
                   help="Minimum failed attempts to flag an IP (default: 10)")
    p.add_argument("--window",    type=int, default=0,
                   help="Only count events within the last N hours (0 = entire log)")
    p.add_argument("--top",       type=int, default=20,
                   help="Show top N attackers (default: 20)")
    p.add_argument("--block",     action="store_true",
                   help="Execute firewall rules (requires root). Default is dry-run.")
    p.add_argument("--use-ufw",   action="store_true",
                   help="Use ufw instead of iptables")
    p.add_argument("--json",      action="store_true",
                   help="Output results as JSON")
    p.add_argument("--watch",     action="store_true",
                   help="Re-analyse every 30 seconds (Ctrl+C to stop)")
    return p


def main() -> None:
    args = p = build_parser().parse_args()
    dry_run = not args.block

    if args.watch:
        try:
            while True:
                attackers = run_analysis(args)
                if args.json:
                    print(json.dumps([a.to_dict() for a in attackers[:args.top]], indent=2))
                else:
                    render_attackers(attackers, args.top)
                    if attackers:
                        render_block_recommendations(
                            attackers, args.top,
                            use_ufw=args.use_ufw,
                            dry_run=dry_run,
                        )
                print(f"[*] Next check in 30 s — Ctrl+C to stop\n")
                time.sleep(30)
        except KeyboardInterrupt:
            print("\n[*] Watch mode stopped.")
        return

    # Single-shot analysis
    attackers = run_analysis(args)

    if args.json:
        print(json.dumps([a.to_dict() for a in attackers[:args.top]], indent=2))
        return

    render_attackers(attackers, args.top)

    if attackers:
        render_block_recommendations(
            attackers, args.top,
            use_ufw=args.use_ufw,
            dry_run=dry_run,
        )


if __name__ == "__main__":
    main()
