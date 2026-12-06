# The project explained from zero

[Version française](fr.md)

No security background is needed to read this. About twelve minutes.

## The idea

When an attacker gets onto a company's computers, they leave traces: a strange
program starts, someone tries thousands of passwords, a command runs where it never
should. On their own, those traces sit in log files nobody reads.

A **SIEM** (Security Information and Event Management) is the tool that collects logs
from many machines into one place, lets you search them, and raises an **alert** when
something matches a rule you wrote. This project builds a small one and proves it
catches three real attack techniques.

The team that watches a SIEM is the **SOC** (Security Operations Center). This lab is
the daily work of a junior SOC analyst: get the logs flowing, write detections, run
attacks to test them, and show the result on a dashboard.

## The machines

Everything runs on **AWS** (Amazon's cloud), in a private network. Three machines:

| Machine | What it is | Its job |
| --- | --- | --- |
| splunk01 | A Linux server | Runs **Splunk**, the SIEM. Stores the logs and runs the searches |
| win01 | A Windows computer | A pretend employee PC. We attack this one |
| lin01 | A Linux computer | A second target, for the SSH attack |

The two target machines run a small program called a **forwarder** that reads their
logs and sends them to Splunk over the private network. Nothing heavy runs on the
Mac: it only holds the keys and an encrypted tunnel to reach Splunk's web page.

## Seeing what happens on a computer

Windows writes some security events by default, but not enough. So win01 also runs
**Sysmon**, a free Microsoft tool that records detail Windows normally skips: every
program that starts, who started it (the **parent**), and the full command line.

The parent matters. When you open PowerShell yourself, its parent is the Windows
desktop. When malware opens PowerShell, the parent is often something else, like the
WMI service or Microsoft Word. Same program, very different story. Two of the three
detections rest on that idea.

On Linux, the file `/var/log/auth.log` already records every login attempt, so lin01
just forwards it.

## The three detections

A detection is a saved search written in **SPL** (Search Processing Language, Splunk's
query language). If the search returns anything, the alert fires.

### D1: suspicious PowerShell

Attackers hide PowerShell commands by **base64-encoding** them (turning readable text
into a block of letters) so a quick glance shows nothing. They also download and run
scripts straight from the internet, never saving a file.

D1 looks for PowerShell started with those tell-tale options: `-EncodedCommand`,
`DownloadString`, `-ExecutionPolicy Bypass`, a hidden window. The attack test
`T1059.001` runs exactly these, and D1 catches them.

A note on honesty: at first D1 also flagged the lab's own setup scripts, which
legitimately use one of those options. That is a **false positive**: an alert on
something harmless. A real analyst tunes it out by excluding the known-safe program,
which is what the final rule does. The attacker's commands still match.

![D1 catches encoded PowerShell](../evidence/S3-02-d1-encoded-powershell.jpg)

### D2: SSH brute force

**Brute forcing** is trying many passwords quickly, hoping one works. On Linux, each
failure writes a line to `auth.log` with the source IP address.

D2 counts failed logins per source IP in five-minute blocks and fires when one IP
passes ten. One person mistyping their password makes one or two failures, well under
the line. The attack tool `hydra` made 40 in a minute, and D2 caught it.

![D2 catches the brute force](../evidence/S3-04-d2-ssh-bruteforce.jpg)

### D3: a shell started by the wrong parent

This is the parent idea in action. D3 looks for `cmd.exe` or `powershell.exe` whose
parent is a process that almost never opens a shell on purpose: the WMI service, the
web server worker, Word, Excel, or a script host. When one of those starts a shell, it
usually means remote execution or a malicious document.

The attack test `T1047` creates a process through **WMI** (Windows Management
Instrumentation, a built-in remote-control system attackers abuse). D3 caught it: the
new PowerShell's parent was `WmiPrvSE.exe`, the WMI service.

![D3 catches the WMI-spawned shell](../evidence/S3-05-d3-wmi-parent.jpg)

## MITRE ATT&CK

Each detection names a **MITRE ATT&CK** technique, like `T1059.001`. ATT&CK is a free,
numbered catalogue of the things attackers do. Naming the technique lets a SOC say
exactly what it detects and compare coverage. The attack tests are built around the
same numbers, so the test and the detection line up.

## From attack to alert

1. Write the detection as an SPL search and run it by hand to check the logic.
2. Save it as a **scheduled alert**: Splunk re-runs it every five minutes and records
   a hit in the **Triggered Alerts** list.
3. Run the attack, and log the exact time in a CSV so the result can be checked later.
4. Confirm the alert fired.

All three firing at once:

![All three detections in Triggered Alerts](../evidence/S3-07-triggered-alerts.jpg)

## Checking the work automatically

`validate_detections.py` is a small Python script. For every attack in the log, it asks
Splunk (through its **REST API**, the programming interface behind the web page) whether
the right detection returned results in that attack's time window, then counts false
positives over a quiet period. It reported: every attack detected, nothing missed, zero
false positives. This is the difference between saying "it works" and measuring it.

## The dashboard

An analyst starting a shift does not want to type six searches. A **dashboard** is one
page of saved searches: how many alerts fired, which detection, which machine, and the
exact commands. It is the page you would actually open first.

![The triage dashboard](../evidence/S4-01-triage-dashboard.jpg)

## Keeping it safe

The attack tests run only on win01, which only one IP address can reach from the
internet. Windows Defender stays on; one folder is excluded so it does not delete the
test library, and that is written down. Splunk's web page is bound to the machine
itself and reached through an encrypted tunnel, never opened to the internet. No
malware and no real passwords leave the lab.

## Small dictionary

| Word | Meaning |
| --- | --- |
| SIEM | The tool that collects logs and raises alerts (here, Splunk) |
| SOC | The team that watches the SIEM |
| Forwarder | The small agent on each machine that ships its logs to Splunk |
| Sysmon | A Microsoft tool that records detailed Windows activity |
| Parent process | The program that started another program |
| SPL | Splunk's search language |
| Alert | A saved search that fires when it matches |
| Index | A named store of logs inside Splunk (sysmon, linux, ...) |
| MITRE ATT&CK | A numbered catalogue of attacker techniques |
| False positive | An alert on something harmless |
| Brute force | Trying many passwords quickly |
| Base64 | A way to turn text into a block of letters, used to hide commands |
| REST API | The programming interface behind Splunk's web page |
| VPC | A private network inside AWS |

## Could you answer these?

- Why does D3 care about the parent of a process, not just the process?
- Why did D1 flag a harmless script at first, and how was that fixed?
- What stops one person's mistyped password from triggering D2?
- Why is Splunk's web page only reachable through a tunnel?
- What does the validation script measure that a single screenshot does not?
