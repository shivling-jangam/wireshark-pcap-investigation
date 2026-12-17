#!/usr/bin/env python3
"""Builds report/report.md from the text files in evidence/ (made by collect_evidence.sh).

Run from inside the wireshark-pcap-investigation folder:
  python3 fill_report.py --analyst "Your Name"
After you pick the suspicious domain / IP:
  python3 fill_report.py --analyst "Your Name" --domain evil.example --ip 1.2.3.4 --verdict malicious
"""
import argparse, csv, datetime, ipaddress, re, shutil, subprocess
from collections import Counter
from pathlib import Path

ROOT = Path.cwd()
EV = ROOT / "evidence"
REPORT = ROOT / "report" / "report.md"

ap = argparse.ArgumentParser()
ap.add_argument("--analyst", default="Analyst")
ap.add_argument("--exercise", default="2026-10-01 Natureforce")
ap.add_argument("--pcap", default="2026-10-01-traffic-analysis-exercise.pcap")
ap.add_argument("--victim", default="", help="override victim IP")
ap.add_argument("--domain", default="", help="suspicious domain you chose")
ap.add_argument("--ip", default="", help="suspicious server IP you chose")
ap.add_argument("--verdict", default="suspicious (to be confirmed with threat intelligence)")
args = ap.parse_args()


def defang(v):
    return v.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")


def read_ev(prefix):
    for p in sorted(EV.glob(prefix + "*.txt")):
        return p.read_text(encoding="utf-8", errors="replace")
    return ""


def glob_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def priv_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private and not a.is_unspecified and not a.is_multicast and not str(a) == "255.255.255.255"
    except ValueError:
        return False


def csv_rows(text):
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
    return list(csv.reader(lines))


# ---------- 00 capture info
info = read_ev("00-")
def grab(label):
    m = re.search(label + r":\s+(.*)", info)
    return m.group(1).strip() if m else "not recorded"
packets = grab("Number of packets")
first_pkt = grab("First packet time")
last_pkt = grab("Last packet time")
m = re.search(r"\b([0-9a-f]{64})\b", info)
pcap_sha = m.group(1) if m else "not recorded"

# ---------- 01 conversations -> likely victim
ext = Counter()
for line in read_ev("01-").splitlines():
    m = re.match(r"^(\S+)\s+<->\s+(\S+)\s+(.*)$", line)
    if not m:
        continue
    a, b, rest = m.groups()
    nums = re.findall(r"(\d+)\s+[\d.,]+\s*(?:bytes|kB|MB|GB)", rest)
    if len(nums) < 3:
        continue
    total = int(nums[2])
    if priv_ip(a) and glob_ip(b):
        ext[a] += total
    elif priv_ip(b) and glob_ip(a):
        ext[b] += total

victim_auto = False
victim = args.victim
if not victim and ext:
    victim = ext.most_common(1)[0][0]
    victim_auto = True

# ---------- 02 DHCP
macs, hosts = Counter(), Counter()
for r in csv_rows(read_ev("02-"))[1:]:
    if len(r) >= 3:
        if r[1]:
            macs[r[1]] += 1
        if r[2]:
            hosts[r[2]] += 1

# ---------- 03 Kerberos
users = Counter()
for line in read_ev("03-").splitlines():
    m = re.match(r"^\s*(\d+)\s+(.*)$", line)
    if not m or line.startswith("#"):
        continue
    row = next(csv.reader([m.group(2)]), [])
    if len(row) >= 2 and row[0] != "ip.src" and row[1]:
        users[row[1]] += int(m.group(1))

# ---------- 04 HTTP + TLS
t04 = read_ev("04-")
http_part, _, tls_part = t04.partition("# TLS")
http_rows = [r for r in csv_rows(http_part) if len(r) >= 5 and r[0] != "frame.time_utc"]
sni = Counter()
for line in tls_part.splitlines()[1:]:
    p = line.split()
    if len(p) >= 3 and p[0].isdigit():
        sni[(p[1], p[2])] += int(p[0])
    elif len(p) == 2 and p[0].isdigit():
        sni[(p[1], "")] += int(p[0])

# ---------- 05 responses
resp_rows = [r for r in csv_rows(read_ev("05-")) if len(r) >= 6 and r[0] != "frame.time_utc"]

# ---------- 06 DNS
dns = Counter()
for line in read_ev("06-").splitlines():
    m = re.match(r"^\s*(\d+)\s+(\S+)", line)
    if m and not line.startswith("#"):
        dns[m.group(2)] += int(m.group(1))

dom, sip = args.domain.strip(), args.ip.strip()
chosen = bool(dom or sip)


def is_susp_req(r):
    return (dom and r[3].lower() == dom.lower()) or (sip and r[2] == sip)

susp_reqs = [r for r in http_rows if is_susp_req(r)]
susp_resps = [r for r in resp_rows if sip and r[1] == sip]
susp_tls = sum(c for (ip, name), c in sni.items() if (sip and ip == sip) or (dom and name.lower() == dom.lower()))
susp_dns = dns.get(dom, 0) if dom else 0
file_re = re.compile(r"\.(exe|dll|zip|js|ps1|msi|bat|scr|jar|vbs|hta|iso)(\?|$)", re.I)
file_uris = sorted({r[4] for r in susp_reqs if file_re.search(r[4])})

# tool version
tool = "Wireshark / tshark (version not recorded)"
for path in ["/Applications/Wireshark.app/Contents/MacOS/tshark", "tshark"]:
    try:
        out = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=10).stdout.splitlines()
        if out:
            tool = out[0].strip().rstrip(".")
            break
    except Exception:
        pass

# ---------- build sections
def top(counter, n):
    return ", ".join(f"{defang(k)} ({v})" for k, v in counter.most_common(n)) or "none found"

susp_label = " / ".join(x for x in [defang(dom) if dom else "", defang(sip) if sip else ""] if x)

# Summary
if chosen:
    s = (f"Analysis of {args.pcap} ({packets} packets, {first_pkt} to {last_pkt} UTC) points to host "
         f"{victim or 'not identified'} as the likely infected computer. It communicated with the suspicious "
         f"destination {susp_label}")
    s += f", including {len(susp_reqs)} HTTP request(s) and {susp_tls} TLS connection(s) to it. " if (susp_reqs or susp_tls) else ". "
    s += f"Verdict: {args.verdict}."
else:
    s = (f"Analysis of {args.pcap} ({packets} packets, {first_pkt} to {last_pkt} UTC) identified "
         f"{victim or 'no host'} as the private host with the most traffic to public addresses. "
         f"A suspicious destination has not been selected yet. Verdict: {args.verdict}.")

# Who
mac_txt = ", ".join(f"{m} ({c} DHCP packet(s))" for m, c in macs.most_common(3)) if macs else "Not present in this capture (no DHCP traffic found)"
host_txt = ", ".join(h for h, _ in hosts.most_common(3)) if hosts else "Not present in this capture (no DHCP host name found)"
user_txt = ", ".join(u for u, _ in users.most_common(3)) if users else "Not present in this capture (no Kerberos user account found)"
vic_txt = (victim + (" (auto-detected: private host with the most traffic to public IPs; verify)" if victim_auto else "")) if victim else "Not determined"

# What
cands = Counter()
for r in http_rows:
    cands[r[3]] += 1
for (ip, name), c in sni.items():
    cands[name or ip] += c
what = []
if chosen:
    what.append(f"- Suspicious domain / IP selected by analyst: {susp_label}")
else:
    what.append("- Suspicious domains / IPs: not selected yet. Candidates by volume (review these): " + top(cands, 10))
if file_uris:
    what.append("- Files requested from the suspicious host: " + ", ".join(defang(u) for u in file_uris[:10]))
elif susp_reqs:
    what.append("- HTTP paths requested: " + ", ".join(sorted({defang(r[4]) for r in susp_reqs})[:10]))
else:
    what.append("- Files requested: none found for the selected destination in the HTTP evidence")
if susp_resps:
    what.append("- Server responses: " + "; ".join(f"HTTP {r[3] or '?'} {r[4] or 'type unknown'} {r[5] or '?'} bytes" for r in susp_resps[:5]))
what.append("- File hashes: not computed (files were not exported, for safe handling)")
what.append(f"- Other behavior: {susp_tls} TLS connection(s) and {susp_dns} DNS lookup(s) involving the selected destination" if chosen else "- Other behavior: pending selection of the suspicious destination")

# When
when = [f"| {first_pkt} UTC | Capture starts |"]
seen = set()
shown = []
for r in susp_reqs:
    key = r[4]
    if key not in seen and len(shown) < 5:
        seen.add(key)
        shown.append(r)
for r in shown:
    when.append(f"| {r[0]} | HTTP request from {r[1]} to {defang(r[3] or r[2])}{defang(r[4])} |")
if susp_reqs:
    r = susp_reqs[-1]
    when.append(f"| {r[0]} | Last HTTP request seen to the selected destination |")
when.append(f"| {last_pkt} UTC | Capture ends |")

# How
how = []
if victim:
    how.append(f"{victim} was identified as the busiest private host talking to public addresses.")
if susp_dns:
    how.append(f"The host looked up {defang(dom)} in DNS ({susp_dns} query/queries).")
if susp_reqs:
    how.append(f"It sent {len(susp_reqs)} HTTP request(s) to the selected destination" + (f", including file request(s): {', '.join(defang(u) for u in file_uris[:5])}." if file_uris else "."))
if susp_resps:
    how.append(f"The server answered with {len(susp_resps)} HTTP response(s).")
if susp_tls:
    how.append(f"The host also made {susp_tls} TLS connection(s) to the selected destination.")
if not how:
    how.append("Not determined yet: select the suspicious destination and re-run this script.")
how_txt = "\n".join(f"{i}. {h}" for i, h in enumerate(how, 1))

# IOCs
ioc = []
if dom:
    ioc.append(f"| Domain | {defang(dom)} | Selected as suspicious by analyst |")
if sip:
    ioc.append(f"| IP | {defang(sip)} | Server contacted by victim |")
seen_url = set()
for r in susp_reqs:
    u = defang('http://' + (r[3] or r[2]) + r[4])
    if u not in seen_url and len(seen_url) < 5:
        seen_url.add(u)
        ioc.append(f"| URL | {u} | First HTTP request at {r[0]} |")
ioc.append(f"| SHA256 (pcap) | {pcap_sha} | Hash of the analysed capture file |")
if not chosen:
    ioc.insert(0, "| (pending) | Select the suspicious domain/IP and re-run | |")

mitre = ("- T1105 Ingress Tool Transfer: executable or archive file requested from the selected host over HTTP."
         if file_uris else "- No technique confirmed from this capture (no file download was shown in the HTTP evidence).")

report = f"""# Network Traffic Analysis: {args.exercise}

## 1. Summary
{s}

## 2. Scope and sources
- Exercise: {args.exercise}, malware-traffic-analysis.net
- Capture file: {args.pcap}
- Tools: {tool}, VirusTotal, AbuseIPDB
- Analyst: {args.analyst}
- Report date: {datetime.date.today().isoformat()}

## 3. Who
| Field | Value |
|---|---|
| Victim IP | {vic_txt} |
| MAC address | {mac_txt} |
| Hostname | {host_txt} |
| User account | {user_txt} |

## 4. What
{chr(10).join(what)}

## 5. When
| Time (UTC) | Event |
|---|---|
{chr(10).join(when)}

## 6. How
{how_txt}

## 7. IOCs (defanged)
| Type | Value | Context |
|---|---|---|
{chr(10).join(ioc)}

## 8. MITRE ATT&CK (optional)
{mitre}

## 9. Recommendations
- Isolate the affected host from the network
- Block the IOCs above at the firewall and DNS
- Reset the credentials of the user account involved
- Scan the host for persistence and reimage it if compromise is confirmed

## 10. Lessons learned
- Command-line extraction of DHCP, Kerberos, HTTP, TLS and DNS data speeds up host identification
- Encrypted (HTTPS) traffic hides file contents, so domains, timing and server names become the main evidence
- Findings marked "verify" were detected automatically and must be confirmed against the evidence files
"""

REPORT.parent.mkdir(exist_ok=True)
if REPORT.exists():
    shutil.copy(REPORT, REPORT.with_suffix(".md.bak"))
REPORT.write_text(report, encoding="utf-8")
print(f"Wrote {REPORT}")
if not chosen:
    print("Next: pick the suspicious domain/IP from section 4, then re-run with --domain and/or --ip")
