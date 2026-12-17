#!/bin/bash
# Creates text evidence files from a pcap using tshark (installed with Wireshark).
# Usage:  ./collect_evidence.sh /path/to/file.pcap
# Run it from inside your wireshark-pcap-investigation folder.

PCAP="${1:-$HOME/Documents/pcap-lab/2026-10-01-traffic-analysis-exercise.pcap}"
TSHARK="/Applications/Wireshark.app/Contents/MacOS/tshark"
CAPINFOS="/Applications/Wireshark.app/Contents/MacOS/capinfos"
[ -x "$TSHARK" ] || TSHARK="$(command -v tshark)"
[ -x "$CAPINFOS" ] || CAPINFOS="$(command -v capinfos)"

if [ ! -f "$PCAP" ]; then echo "ERROR: pcap not found: $PCAP"; exit 1; fi
if [ -z "$TSHARK" ] || [ ! -x "$TSHARK" ]; then echo "ERROR: tshark not found. Install Wireshark first."; exit 1; fi

OUT="$(pwd)/evidence"
mkdir -p "$OUT"
FIELDS="-T fields -E header=y -E separator=, -E quote=d"

echo "Reading: $PCAP"
echo "Writing to: $OUT"

{
  echo "# Capture file info"
  echo "# File: $(basename "$PCAP")"
  [ -n "$CAPINFOS" ] && "$CAPINFOS" -c -u -a -e -z "$PCAP" 2>/dev/null
  echo; echo "# SHA256 of pcap"
  shasum -a 256 "$PCAP"
} > "$OUT/00-capture-info.txt"

{
  echo "# IPv4 conversations (sorted by total frames, top 40)"
  "$TSHARK" -r "$PCAP" -q -z conv,ip 2>/dev/null | head -60
} > "$OUT/01-conversations-top.txt"

{
  echo "# DHCP: client MAC and host name"
  "$TSHARK" -r "$PCAP" -Y "dhcp" $FIELDS -e frame.time_utc -e dhcp.hw.mac_addr -e dhcp.option.hostname -e dhcp.option.requested_ip_address 2>/dev/null | head -40
} > "$OUT/02-dhcp-hostname.txt"

{
  echo "# Kerberos user accounts (computer accounts ending in \$ removed)"
  "$TSHARK" -r "$PCAP" -Y 'kerberos.CNameString and !(kerberos.CNameString contains "$")' $FIELDS -e ip.src -e kerberos.CNameString -e kerberos.realm 2>/dev/null | sort | uniq -c | sort -rn | head -40
} > "$OUT/03-kerberos-user.txt"

{
  echo "# HTTP requests (time UTC, source, destination, host, URI)"
  "$TSHARK" -r "$PCAP" -Y "http.request" $FIELDS -e frame.time_utc -e ip.src -e ip.dst -e http.host -e http.request.uri 2>/dev/null | head -200
  echo
  echo "# TLS server names (SNI): count, destination IP, server name"
  "$TSHARK" -r "$PCAP" -Y "tls.handshake.type == 1" -T fields -e ip.dst -e tls.handshake.extensions_server_name 2>/dev/null | sort | uniq -c | sort -rn | head -60
} > "$OUT/04-http-requests-and-tls.txt"

{
  echo "# HTTP responses: content type and size (files offered by servers)"
  "$TSHARK" -r "$PCAP" -Y "http.response" $FIELDS -e frame.time_utc -e ip.src -e ip.dst -e http.response.code -e http.content_type -e http.content_length 2>/dev/null | head -200
} > "$OUT/05-http-responses.txt"

{
  echo "# DNS queries: count and domain name (top 80)"
  "$TSHARK" -r "$PCAP" -Y "dns.flags.response == 0" -T fields -e dns.qry.name 2>/dev/null | sort | uniq -c | sort -rn | head -80
} > "$OUT/06-dns-queries.txt"

echo
echo "Done. Files created:"
ls -1 "$OUT"/*.txt
