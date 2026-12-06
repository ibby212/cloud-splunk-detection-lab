#!/usr/bin/env python3
"""Score the Splunk detections against the Atomic Red Team run log.

For every row in runs/art-runs.csv, ask Splunk (over the REST API) whether the
expected detection returned results inside that run's time window. Then run each
detection over a quiet baseline window to count false positives.

This keeps working after Splunk's 60-day trial ends, because it runs the searches
itself instead of relying on alert actions.

Credentials come from the environment, never hard-coded:
    SPLUNK_USER=admin SPLUNK_PASS='...' python3 scripts/validate_detections.py
Run it with an SSH tunnel open: ssh -L 8089:localhost:8089 ubuntu@<splunk01>
"""
import csv, json, os, sys
from datetime import datetime, timezone
import urllib.request, urllib.parse, ssl, base64

HOST = os.environ.get("SPLUNK_HOST", "https://localhost:8089")
USER = os.environ["SPLUNK_USER"]
PASS = os.environ["SPLUNK_PASS"]
BASELINE = (os.environ.get("BASELINE_START"), os.environ.get("BASELINE_END"))
DETECTIONS = {
    "D1": "detections/D1_suspicious_powershell.spl",
    "D2": "detections/D2_ssh_bruteforce.spl",
    "D3": "detections/D3_unauthorized_shell_spawn.spl",
}
CTX = ssl._create_unverified_context()  # self-signed cert; traffic stays in the SSH tunnel

def load_spl(path):
    with open(path) as f:
        return " ".join(l.strip() for l in f if l.strip() and not l.lstrip().startswith("#"))

def epoch(ts):
    return int(datetime.fromisoformat(ts).replace(tzinfo=timezone.utc).timestamp())

def count_results(spl, earliest, latest):
    body = urllib.parse.urlencode({
        "search": spl if spl.lstrip().startswith("|") else "search " + spl,
        "earliest_time": earliest, "latest_time": latest, "output_mode": "json"}).encode()
    req = urllib.request.Request(HOST + "/services/search/jobs/export", data=body,
        headers={"Authorization": "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode()})
    n = 0
    for line in urllib.request.urlopen(req, context=CTX, timeout=120):
        d = json.loads(line)
        if "result" in d and not d.get("preview"):
            n += 1
    return n

spl = {d: load_spl(p) for d, p in DETECTIONS.items()}
print(f"{'run':6}{'technique':14}{'det':5}{'result':8}events")
hits = misses = 0
with open("runs/art-runs.csv") as f:
    for run in csv.DictReader(f):
        start = epoch(f"{run['date_utc']}T{run['start_utc']}") - 60
        end = epoch(f"{run['date_utc']}T{run['end_utc']}") + 600
        n = count_results(spl[run["expected_detection"]], str(start), str(end))
        ok = "HIT" if n else "MISS"
        hits += n > 0; misses += n == 0
        print(f"{run['run_id']:6}{run['technique']:14}{run['expected_detection']:5}{ok:8}{n}")
print(f"\nhits {hits}  misses {misses}")
if all(BASELINE):
    print("\nbaseline false positives (quiet window, no attacks):")
    b0, b1 = epoch(BASELINE[0]), epoch(BASELINE[1])
    for d in spl:
        print(f"  {d}: {count_results(spl[d], str(b0), str(b1))}")
