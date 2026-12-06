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
Before tuning, D1 also matched the lab's own build automation, which runs signed
.ps1 files from C:\lab with -ExecutionPolicy Bypass. That is benign and known, so
the final rule excludes that path (`NOT CommandLine="*\lab\*"`). The attacker's
encoded commands still match. A real analyst whitelists known admin automation the
same way. Baseline false positives dropped from several to 0.
