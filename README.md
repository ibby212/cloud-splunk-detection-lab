# Glasshouse: cloud and endpoint detection lab

A small SOC (Security Operations Center) built on AWS. Windows and Linux machines
send their logs to a Splunk SIEM, simulated attacks are run against them, and three
detections catch the attacks and raise alerts. Everything here is reproducible from
the scripts and configs in this repository.

**New to these terms? Start with the beginner guide: [English](guide/en.md) or [French](guide/fr.md).**

## What it proves

| Detection | Attack it catches | MITRE technique | Data source | Result |
| --- | --- | --- | --- | --- |
| D1 Suspicious PowerShell | Encoded or download-and-run PowerShell | T1059.001, T1027 | Windows Sysmon | Fires, 0 false positives after tuning |
| D2 SSH brute force | Many failed SSH logins from one IP | T1110.001 | Linux auth.log | Fires on 40 attempts in a minute |
| D3 Shell from unusual parent | A shell started by WMI, Office or a script host | T1047, T1059.003 | Windows Sysmon | Fires on WMI process creation |

Attacks are run with [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam)
(a library of small, mapped attack tests) and `hydra`. Every run is logged in
[runs/art-runs.csv](runs/art-runs.csv) and scored by
[scripts/validate_detections.py](scripts/validate_detections.py). Scores:
[notes/scoring.md](notes/scoring.md).

## Evidence

All three detections firing as alerts:

![Triggered Alerts in Splunk](evidence/S3-07-triggered-alerts.jpg)

The triage dashboard an analyst opens first:

![SOC triage dashboard](evidence/S4-01-triage-dashboard.jpg)

A shell started by the WMI service, caught by D3:

![D3: powershell.exe with parent WmiPrvSE.exe](evidence/S3-05-d3-wmi-parent.jpg)

More in [evidence/](evidence/): D1 (encoded PowerShell) and D2 (SSH brute force).

## Architecture

| Machine | OS | Role |
| --- | --- | --- |
| splunk01 | Ubuntu 22.04 | Splunk indexer, search head, web UI, REST API |
| win01 | Windows Server 2022 | Endpoint: Sysmon + Universal Forwarder + attack tests |
| lin01 | Ubuntu 22.04 | Endpoint: SSH brute-force target, auth.log |

All three sit in one AWS VPC in eu-north-1. The endpoints send logs to Splunk on
the private network (port 9997). Splunk's web UI is bound to localhost and reached
only through an SSH tunnel, so it is never exposed to the internet.

## How it was built

1. **Server:** install Splunk, create the `sysmon`, `wineventlog` and `linux` indexes, parse the Sysmon XML into fields.
2. **Endpoints:** [scripts/install_win_endpoint.ps1](scripts/install_win_endpoint.ps1) (Sysmon + forwarder) and [scripts/install_uf_linux.sh](scripts/install_uf_linux.sh) (Linux forwarder, safe to re-run).
3. **Detections:** three SPL searches in [detections/](detections/), saved as scheduled alerts.
4. **Attacks:** Atomic Red Team and hydra, each run logged to the CSV.
5. **Automation:** [scripts/validate_detections.py](scripts/validate_detections.py) scores the detections through Splunk's REST API. It keeps working after the trial ends, because it runs the searches itself instead of relying on alert actions.
6. **Dashboard:** [dashboards/triage.xml](dashboards/triage.xml).
7. **Runbooks:** [runbooks/](runbooks/) tell a Tier-1 analyst how to triage each detection, its false positives, and first containment steps.

## Safe handling

The attack tests run only on `win01`, which is reachable from the internet by one IP
only. Windows Defender's real-time protection stays on; one folder (`C:\AtomicRedTeam`)
is excluded so the test library is not deleted, and that exclusion is recorded in
[notes/build-log.md](notes/build-log.md). No malware leaves the lab. No real
credentials, IPs or account numbers are in this repository.

## Status

Core endpoint SIEM (Sessions 1 to 4) is complete: 2026-12-06. Still to come: AWS CloudTrail
detections, an AI triage assistant, and a backup-and-recovery drill.
