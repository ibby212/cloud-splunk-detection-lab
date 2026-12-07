# Runbook: D3 Shell from an unusual parent

| | |
| --- | --- |
| Severity | High |
| MITRE | T1047 (WMI), T1059.003 (Windows command shell) |
| Data source | index=sysmon, Event ID 1 (process creation) |
| Rule | [detections/D3_unauthorized_shell_spawn.spl](../detections/D3_unauthorized_shell_spawn.spl) |

## What this alert means
A command shell (`cmd.exe` or `powershell.exe`) was started by a process that almost never
opens a shell on purpose: the WMI service (`WmiPrvSE.exe`), the IIS worker (`w3wp.exe`),
Office apps (`winword.exe`, `excel.exe`), or a script host (`wscript.exe`, `cscript.exe`,
`mshta.exe`). This pattern is a hallmark of remote execution (WMI), a malicious document
(Office spawning a shell), or a web shell (IIS spawning a shell).

## Triage (do these in order)
1. Read `ParentImage` (the suspicious launcher) and `CommandLine` (what the shell ran).
2. `WmiPrvSE.exe` as parent means something used WMI to start a process, often from another
   machine. Check for a remote source.
3. `winword.exe`/`excel.exe` as parent means a document ran code. Find the document:
   recent files for that user, and the mail that delivered it if mail logs exist.
4. `w3wp.exe` as parent points at a web shell. Review recent writes to the web root.
5. Pivot on the child: `index=sysmon host=<host> ParentProcessGuid=<guid>` to see network
   connections and files it created.

## Is it a false positive?
- Some legitimate management or monitoring tools use WMI to run commands. Confirm the source
  is a known admin host and the command is expected; if so, exclude that exact parent-command
  pair and note it.
- Office add-ins rarely spawn shells; treat an Office parent as suspicious until proven otherwise.

## Containment (confirmed malicious)
1. Isolate the host from the network.
2. If WMI from another host: identify and isolate the source too.
3. If a malicious document: pull it from every mailbox and block the sender (if mail is wired in).
4. If a web shell: take the web app offline, find and remove the shell file, preserve it first.
5. Reset affected credentials from a clean device; preserve Sysmon events before reimaging.
