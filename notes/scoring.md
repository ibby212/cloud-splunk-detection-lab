# Detection scoring

Measured by `scripts/validate_detections.py`, which runs each detection over its
attack window (from `runs/art-runs.csv`) and over a quiet baseline window.

| Detection | MITRE | Attack runs | Detected (true positive) | Missed (false negative) | Baseline false positives |
| --- | --- | --- | --- | --- | --- |
| D1 Suspicious PowerShell | T1059.001, T1027 | 2 | 2 | 0 | 0 (after tuning) |
| D2 SSH brute force | T1110.001 | 1 | 1 | 0 | 0 |
| D3 Shell from unusual parent | T1047, T1059.003 | 3 | 3 | 0 | 0 |

Full run log: `runs/art-runs.csv`. Script output: `runs/validation-output.txt`.

## D1 tuning (before and after)
Before tuning, D1 also matched the lab's own setup script, which runs
`C:\lab\install_win_endpoint.ps1` with -ExecutionPolicy Bypass. That is benign and
known. Baseline false positives dropped from several to 0 once it was excluded.

The first exclusion was too wide: `NOT CommandLine="*\lab\*"` skipped any command
line containing `\lab\`, so an attacker could hide from D1 by running from any folder
with that name (for example `C:\Users\Public\lab\`). I found this while writing the
[risk assessment](https://github.com/ibby212/iso27001-ebios-risk-assessment).

Fixed 2026-12-08. The rule now allowlists only that one script, run with `-File`, and
only when the same command line has no encoding, download, `-Command` or hidden-window
option. Checked against these command lines before committing:

| Command line | Result |
| --- | --- |
| `-ExecutionPolicy Bypass -File C:\lab\install_win_endpoint.ps1 -Indexer ...` | suppressed (benign) |
| Atomic Red Team T1059.001 tests 15 and 16 (`-e` / `-EncodedCommand`) | alerts |
| `-ExecutionPolicy Bypass -File C:\Users\Public\lab\payload.ps1` | alerts (old bypass) |
| `-enc ...` with `C:\lab\` in the arguments | alerts |
| `-Command "IEX(...DownloadString(...)) # -File C:\lab\install_win_endpoint.ps1"` | alerts |
| `-w hidden ... -File C:\lab\install_win_endpoint.ps1` | alerts |
| `-File C:\lab\install_win_endpoint.ps1.evil.ps1` | alerts |

The table above was checked against the regex, not in Splunk. The scores at the top
come from the first version of the rule. Re-run `validate_detections.py` at the next
lab session to confirm the new rule in Splunk.

What is still open: someone with admin rights could edit the allowlisted script
itself. That is handled outside the rule, by allowing only administrators to write
to `C:\lab`.
