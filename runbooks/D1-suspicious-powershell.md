# Runbook: D1 Suspicious PowerShell

| | |
| --- | --- |
| Severity | High |
| MITRE | T1059.001 (PowerShell), T1027 (obfuscation) |
| Data source | index=sysmon, Event ID 1 (process creation) |
| Rule | [detections/D1_suspicious_powershell.spl](../detections/D1_suspicious_powershell.spl) |

## What this alert means
PowerShell started with options that legitimate users almost never type: a base64
`-EncodedCommand`, a download-and-run cradle (`DownloadString`, `IEX`), `-ExecutionPolicy
Bypass`, or a hidden window. Attackers use these to hide what the command does and to run
code straight from the internet without saving a file.

## Triage (do these in order)
1. Open the alert and read the `CommandLine` field. That is the exact command that ran.
2. Look at `ParentImage`. A shell started by Office, a script host or the WMI service is
   far more suspicious than one a user launched from the desktop (see [D3](D3-unusual-parent-shell.md)).
3. If the command is base64, decode it to see the real intent:
   `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String("<blob>"))`.
4. Check `host` and `User`. Is this a person who writes PowerShell (an admin), or a
   standard user who should never produce this?
5. Pivot: `index=sysmon host=<host> | transaction ProcessGuid` to see what the process
   did next (network connections, child processes, files created).

## Is it a false positive?
- Admin automation and software deployment tools sometimes use `-ExecutionPolicy Bypass`
  on their own scripts. The rule allowlists only the lab's setup script
  (`C:\lab\install_win_endpoint.ps1` run with `-File`), and still alerts if that command
  line also has an encoding, download or hidden-window option.
- If you confirm a new benign source, add a precise exclusion (exact script path run
  with `-File`, never a folder name) to the rule and note it in the rule header. Do not remove the whole check.

## Containment (confirmed malicious)
1. If it downloaded a second stage: isolate the host from the network.
2. Capture the decoded command and any URLs or IPs it contacted; add them as blocks.
3. Reset the user's credentials from a clean device.
4. Preserve the Sysmon events for the host before reimaging.
