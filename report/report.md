# Network Traffic Analysis: 2026-10-01 Natureforce

## 1. Summary
Analysis of 2026-10-01-traffic-analysis-exercise.pcap (42 k packets, not recorded to not recorded UTC) points to host 10.10.1.128 as the likely infected computer. It communicated with the suspicious destination THE-DOMAIN[.]com / 1[.]2[.]3[.]4. Verdict: malicious.

## 2. Scope and sources
- Exercise: 2026-10-01 Natureforce, malware-traffic-analysis.net
- Capture file: 2026-10-01-traffic-analysis-exercise.pcap
- Tools: TShark (Wireshark) 5.0.1 (v5.0.1-0-ga9589dc5ca5d), VirusTotal, AbuseIPDB
- Analyst: SHIVLING JANGAM
- Report date: 2026-12-17

## 3. Who
| Field | Value |
|---|---|
| Victim IP | 10.10.1.128 (auto-detected: private host with the most traffic to public IPs; verify) |
| MAC address | 00:22:fb:ec:7e:e7,00:22:fb:ec:7e:e7 (2 DHCP packet(s)), 00:22:fb:ec:7e:e7 (2 DHCP packet(s)) |
| Hostname | DESKTOP-4VGYQX7 |
| User account | bdiaz |

## 4. What
- Suspicious domain / IP selected by analyst: THE-DOMAIN[.]com / 1[.]2[.]3[.]4
- Files requested: none found for the selected destination in the HTTP evidence
- File hashes: not computed (files were not exported, for safe handling)
- Other behavior: 0 TLS connection(s) and 0 DNS lookup(s) involving the selected destination

## 5. When
| Time (UTC) | Event |
|---|---|
| not recorded UTC | Capture starts |
| not recorded UTC | Capture ends |

## 6. How
1. 10.10.1.128 was identified as the busiest private host talking to public addresses.

## 7. IOCs (defanged)
| Type | Value | Context |
|---|---|---|
| Domain | THE-DOMAIN[.]com | Selected as suspicious by analyst |
| IP | 1[.]2[.]3[.]4 | Server contacted by victim |
| SHA256 (pcap) | 287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b | Hash of the analysed capture file |

## 8. MITRE ATT&CK (optional)
- No technique confirmed from this capture (no file download was shown in the HTTP evidence).

## 9. Recommendations
- Isolate the affected host from the network
- Block the IOCs above at the firewall and DNS
- Reset the credentials of the user account involved
- Scan the host for persistence and reimage it if compromise is confirmed

## 10. Lessons learned
- Command-line extraction of DHCP, Kerberos, HTTP, TLS and DNS data speeds up host identification
- Encrypted (HTTPS) traffic hides file contents, so domains, timing and server names become the main evidence
- Findings marked "verify" were detected automatically and must be confirmed against the evidence files
