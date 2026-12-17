#!/usr/bin/env python3
"""Builds findings.json from report/report.md (made by fill_report.py).

Run inside the wireshark-pcap-investigation folder:
  python3 build_findings.py --analyst "SHIVLING JANGAM"
Optional: --severity High|Medium|Low   (default is chosen from the verdict)
"""
import argparse, json, re, shutil
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--analyst", default="SHIVLING JANGAM")
ap.add_argument("--severity", default="")
args = ap.parse_args()

REPORT = Path("report/report.md")
OUT = Path("findings.json")
if not REPORT.exists():
    raise SystemExit("report/report.md not found. Run fill_report.py first.")

text = REPORT.read_text(encoding="utf-8")
title = (re.search(r"^# (.+)$", text, re.M) or [None, "Network Traffic Analysis"])[1].strip()

# split into sections by "## n. Name"
secs = {}
for m in re.finditer(r"^## (\d+)\. .*?\n(.*?)(?=^## \d+\. |\Z)", text, re.M | re.S):
    secs[int(m.group(1))] = m.group(2).strip()


def table_rows(block):
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if line.startswith("|") and not re.match(r"^\|[\s\-|]+\|$", line):
            cells = [c.strip() for c in line.strip("|").split("|")]
            rows.append(cells)
    return rows[1:] if rows else []   # drop header row


def bullets(block):
    return [re.sub(r"^[-*]\s+", "", l.strip()) for l in block.splitlines() if re.match(r"^\s*[-*]\s+", l)]


def numbered(block):
    return [re.sub(r"^\d+\.\s+", "", l.strip()) for l in block.splitlines() if re.match(r"^\s*\d+\.\s+", l)]


scope = bullets(secs.get(2, ""))
exercise = next((b.split(":", 1)[1].strip() for b in scope if b.startswith("Exercise:")), "unknown")
exercise = exercise.replace(", malware-traffic-analysis.net", "")
verdict_m = re.search(r"Verdict:\s*(.+?)\.?\s*$", secs.get(1, ""), re.M)
verdict = verdict_m.group(1).strip().rstrip(".") if verdict_m else "Not stated"
sev = args.severity
if not sev:
    v = verdict.lower()
    sev = "High" if "malicious" in v else ("Medium" if "suspicious" in v else "Low")

who = {r[0]: r[1] for r in table_rows(secs.get(3, "")) if len(r) >= 2}

what = " ".join(b.rstrip(".") + "." for b in bullets(secs.get(4, "")))

when_rows = table_rows(secs.get(5, ""))
timeline = []
for r in when_rows:
    if len(r) < 2:
        continue
    ev = "04-http-requests-and-tls.txt" if "HTTP" in r[1] else ("00-capture-info.txt" if "Capture" in r[1] else "evidence folder")
    timeline.append({"time_utc": r[0], "event": r[1], "evidence": ev})
http_t = [t for t in timeline if "HTTP" in t["event"]]
start = next((t["time_utc"] for t in timeline if "Capture starts" in t["event"]), "not recorded")
end = next((t["time_utc"] for t in timeline if "Capture ends" in t["event"]), "not recorded")
if http_t:
    when = f"First suspicious HTTP activity at {http_t[0]['time_utc']}; last at {http_t[-1]['time_utc']}. Capture ran from {start} to {end}."
else:
    when = f"Capture ran from {start} to {end}. A suspicious destination has not been selected in the report yet."

how = " ".join(numbered(secs.get(6, ""))) or "Not determined."

iocs = [{"type": r[0], "value": r[1], "context": r[2] if len(r) > 2 else ""} for r in table_rows(secs.get(7, "")) if len(r) >= 2]

data = {
    "case": {"title": title, "source": f"malware-traffic-analysis.net exercise: {exercise}",
             "analyst": args.analyst, "verdict": verdict.capitalize(), "severity": sev},
    "who": who, "what": what, "when": when, "how": how, "timeline": timeline, "iocs": iocs,
}
if OUT.exists():
    shutil.copy(OUT, "findings.json.bak")
OUT.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print("Wrote findings.json")
if "pending" in json.dumps(data).lower():
    print("Note: the report still says 'pending'. Re-run fill_report.py with --domain/--ip first.")
