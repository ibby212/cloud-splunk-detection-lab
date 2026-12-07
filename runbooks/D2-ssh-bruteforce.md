# Runbook: D2 SSH brute force

| | |
| --- | --- |
| Severity | Medium |
| MITRE | T1110.001 (password guessing) |
| Data source | index=linux, sourcetype=linux_secure (auth.log) |
| Rule | [detections/D2_ssh_bruteforce.spl](../detections/D2_ssh_bruteforce.spl) |

## What this alert means
One source IP produced 10 or more failed SSH logins inside a 5-minute window. That is
password guessing, not a user fumbling a password once or twice.

## Triage (do these in order)
1. Note `src_ip`, `target` (the host) and `failures` from the alert.
2. Did any attempt succeed? Search for a success from the same IP:
   `index=linux sourcetype=linux_secure "Accepted password" src_ip=<ip>`.
   A success after many failures is a likely compromise, raise to High.
3. Which accounts were targeted? `index=linux sourcetype=linux_secure src_ip=<ip> | rex "for (?<acct>\w+)" | stats count by acct`.
   `root` and many invalid users means untargeted scanning; one real account means a focused attempt.
4. Is `src_ip` internal or external? An internal source may mean an already-compromised host.

## Is it a false positive?
- A misconfigured app or backup job with an old password can hammer SSH. Check whether the
  IP belongs to a known internal service and whether the account is a service account.
- A vulnerability scanner during a scheduled scan window. Confirm with the team that owns it.

## Containment (confirmed malicious)
1. Block `src_ip` at the firewall or host (for example `ufw deny from <ip>`).
2. If any login succeeded: isolate the host, reset that account, and check for new SSH keys
   in `~/.ssh/authorized_keys` and new cron jobs.
3. Harden: disable password auth and require keys, and consider fail2ban.
