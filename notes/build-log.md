# Build log

Symptom then fix, two lines each. This is the honest record of what broke.

## Day 0 = 2026-12-06 (Splunk installed)
- Splunk Enterprise 10.6.2.5 on splunk01. 60-day trial clock starts today. All alert screenshots must exist by **2027-01-25**.
- Web UI bound to 127.0.0.1 only, reached over an SSH tunnel. Port 8000 is never open to the internet.

## Problems and fixes
- Symptom: Sysmon events arrived but EventCode and CommandLine were empty fields.
  Fix: the events use sourcetype XmlWinEventLog:Microsoft-Windows-Sysmon/Operational. Added REPORT- field extractions in props.conf/transforms.conf targeting that sourcetype, pulling EventID and each <Data Name='x'> pair.
