# Architecture Notes — SSH Brute Force Detector

## Log format

`/var/log/auth.log` (Ubuntu/Debian) and `/var/log/secure` (RHEL/CentOS) follow the
syslog format:

```
Apr 28 09:14:02 hostname sshd[12345]: Failed password for root from 192.168.1.1 port 54321 ssh2
Apr 28 09:14:03 hostname sshd[12345]: Invalid user admin from 192.168.1.1 port 54322
Apr 28 09:14:04 hostname sshd[12345]: Accepted publickey for ubuntu from 10.0.0.2 port 22
```

The regex anchors on the three-word timestamp (`\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}`) and
uses a non-greedy `.*?` to skip the hostname/process fields, since those vary by
syslog configuration (some prepend a hostname, some don't).

## Detection logic

The current implementation uses a simple threshold: any IP with >= N failed attempts
is flagged. More sophisticated detection would add:

- **Time-window sliding**: only count events in the last X hours rather than the full log
- **Rate limiting**: flag IPs with > M attempts per minute (burst detection)
- **Distributed detection**: multiple IPs sharing the same /24 CIDR may be coordinated

`fail2ban` (the production equivalent) uses both a count threshold and a time window.
It also parses many more log formats (nginx, apache, postfix) via a jail system.

## Blocking integration

Both `iptables` and `ufw` integrations are **dry-run by default**. To block for real:
- Must be run as root (or with `sudo`)
- `iptables -A INPUT -s <IP> -j DROP` appends to the INPUT chain
- `ufw deny from <IP> to any` adds a UFW rule

Neither is idempotent: running twice inserts a duplicate rule. A production tool
would check `iptables -L -n` or `ufw status` before inserting.

## Watch mode

`--watch` re-reads and re-parses the entire log file every 30 seconds. This is
correct for most log files that grow by appending. For high-volume servers,
a tail-based approach (tracking file position with `f.seek()`) would be more
efficient. The 30-second interval was chosen to match `fail2ban`'s default
`findtime` granularity.

## IPv6

The current regex `[\d.]+` matches IPv4 only. Modern SSH logs also record IPv6 addresses
(`::ffff:192.168.1.1` mapped form or full IPv6). Extending the IP pattern to
`[\da-fA-F:.]+` would handle both families.
