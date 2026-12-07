# Incident response runbooks (Tier-1)

One runbook per detection. Each tells a first-line (Tier-1) analyst what the alert
means, how to confirm it is real, what a false positive looks like, and the first
containment steps. They assume no prior knowledge of the detection's internals.

Scenario note: this is a lab. Mail logs, EDR and a ticketing system are not wired in,
so steps that would use them are written as conditions ("if ...").

- [D1 Suspicious PowerShell](D1-suspicious-powershell.md)
- [D2 SSH brute force](D2-ssh-bruteforce.md)
- [D3 Shell from an unusual parent](D3-unusual-parent-shell.md)
