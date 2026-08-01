#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║        TRINTECH DIGITAL DEFENSE — NOISE MONITOR         ║
║         Network Traffic Anomaly Detection Tool           ║
╚══════════════════════════════════════════════════════════╝
"""

import subprocess
import sys
import os
import re
import json
import time
from datetime import datetime
from collections import defaultdict, Counter

# ─────────────────────────────────────────────
#  COLORS
# ─────────────────────────────────────────────
R  = "\033[1;31m"   # red
G  = "\033[1;32m"   # green
Y  = "\033[1;33m"   # yellow
C  = "\033[1;36m"   # cyan
M  = "\033[1;35m"   # magenta
W  = "\033[1;37m"   # white
DIM = "\033[2m"
RST = "\033[0m"

BANNER = f"""
{C}╔══════════════════════════════════════════════════════════╗
║        TRINTECH DIGITAL DEFENSE — NOISE MONITOR         ║
║         Network Traffic Anomaly Detection Tool           ║
╚══════════════════════════════════════════════════════════╝{RST}
"""

# ─────────────────────────────────────────────
#  KNOWN SAFE / COMMON IPs (basic whitelist)
# ─────────────────────────────────────────────
PRIVATE_RANGES = [
    r"^10\.",
    r"^192\.168\.",
    r"^172\.(1[6-9]|2[0-9]|3[01])\.",
    r"^127\.",
    r"^0\.0\.0\.0$",
    r"^255\.255\.255\.255$",
    r"^224\.",   # multicast
    r"^239\.",   # multicast
    r"^ff[0-9a-f]{2}:",  # IPv6 multicast
    r"^fe80:",   # IPv6 link-local
]

SUSPICIOUS_PORTS = {
    23:    "Telnet (unencrypted)",
    445:   "SMB (common exploit target)",
    1433:  "MSSQL",
    1434:  "MSSQL UDP",
    3389:  "RDP (Remote Desktop)",
    4444:  "Metasploit default",
    5900:  "VNC (remote access)",
    6666:  "IRC / malware C2",
    6667:  "IRC / malware C2",
    6668:  "IRC / malware C2",
    6669:  "IRC / malware C2",
    8080:  "Alt HTTP (often proxy/botnet)",
    9001:  "Tor default",
    9050:  "Tor SOCKS",
    12345: "NetBus backdoor",
    31337: "Back Orifice backdoor",
}

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def is_private(ip):
    for pattern in PRIVATE_RANGES:
        if re.match(pattern, ip, re.IGNORECASE):
            return True
    return False

def check_tool(tool):
    try:
        subprocess.run(["which", tool], capture_output=True, check=True)
        return True
    except subprocess.CalledProcessError:
        return False

def get_interface():
    """Try to detect a usable network interface."""
    try:
        result = subprocess.run(["ip", "route"], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            if "default" in line:
                parts = line.split()
                idx = parts.index("dev") + 1
                return parts[idx]
    except Exception:
        pass
    # fallback: list interfaces
    try:
        result = subprocess.run(["ip", "link", "show"], capture_output=True, text=True)
        ifaces = re.findall(r"\d+: (\w+):", result.stdout)
        for iface in ifaces:
            if iface != "lo":
                return iface
    except Exception:
        pass
    return None

def prompt_interface():
    detected = get_interface()
    print(f"\n{C}[*]{RST} Detected interface: {W}{detected or 'unknown'}{RST}")
    choice = input(f"{Y}[?]{RST} Use this interface? (Enter to confirm, or type another): ").strip()
    if choice:
        return choice
    return detected or "wlan0"

def prompt_duration():
    raw = input(f"{Y}[?]{RST} Scan duration in seconds {DIM}[default: 60]{RST}: ").strip()
    if not raw:
        return 60
    try:
        val = int(raw)
        if val < 5:
            print(f"{Y}[!]{RST} Minimum 5 seconds. Setting to 5.")
            return 5
        return val
    except ValueError:
        print(f"{Y}[!]{RST} Invalid input. Using default 60 seconds.")
        return 60

def prompt_tool_fallback(primary, fallback):
    print(f"\n{R}[!]{RST} {primary} failed or is unavailable.")
    print(f"{Y}[?]{RST} Fall back to {W}{fallback}{RST} as capture backend?")
    choice = input(f"    Type {G}yes{RST} to continue with {fallback}, or {R}no{RST} to abort: ").strip().lower()
    return choice == "yes"

# ─────────────────────────────────────────────
#  CAPTURE BACKENDS
# ─────────────────────────────────────────────

def capture_tcpdump(interface, duration):
    """Capture packets using tcpdump, return raw output lines."""
    print(f"\n{G}[+]{RST} Starting tcpdump capture on {W}{interface}{RST} for {W}{duration}s{RST}...")
    cmd = [
        "tcpdump", "-i", interface,
        "-nn",          # no hostname/port resolution (faster)
        "-l",           # line-buffered
        "-q",           # quiet
        "--immediate-mode",
        "-G", str(duration),
        "-W", "1",
        "-w", "/tmp/nm_capture.pcap"
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 10)
        # Now read the pcap back as text
        read_cmd = ["tcpdump", "-nn", "-q", "-r", "/tmp/nm_capture.pcap"]
        result = subprocess.run(read_cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0 and not result.stdout:
            raise RuntimeError(result.stderr)
        return result.stdout.splitlines(), None
    except FileNotFoundError:
        return None, "tcpdump not found"
    except subprocess.TimeoutExpired:
        return None, "tcpdump timed out"
    except Exception as e:
        return None, str(e)

def capture_tcpdump_live(interface, duration):
    """Alternative: tcpdump printing to stdout directly (no pcap write)."""
    print(f"\n{G}[+]{RST} Starting tcpdump (live stdout mode) on {W}{interface}{RST} for {W}{duration}s{RST}...")
    cmd = [
        "tcpdump", "-i", interface,
        "-nn", "-l", "-q",
        "-c", "99999"
    ]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        lines = []
        start = time.time()
        while time.time() - start < duration:
            line = proc.stdout.readline()
            if line:
                lines.append(line.strip())
            remaining = duration - (time.time() - start)
            if remaining <= 0:
                break
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return lines, None
    except FileNotFoundError:
        return None, "tcpdump not found"
    except Exception as e:
        return None, str(e)

def capture_tshark(interface, duration):
    """Capture packets using tshark as fallback."""
    print(f"\n{G}[+]{RST} Starting tshark capture on {W}{interface}{RST} for {W}{duration}s{RST}...")
    cmd = [
        "tshark", "-i", interface,
        "-a", f"duration:{duration}",
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "_ws.col.Protocol",
        "-E", "separator=|"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 15)
        if result.returncode != 0 and not result.stdout:
            raise RuntimeError(result.stderr)
        return result.stdout.splitlines(), "tshark"
    except FileNotFoundError:
        return None, "tshark not found"
    except subprocess.TimeoutExpired:
        return None, "tshark timed out"
    except Exception as e:
        return None, str(e)

# ─────────────────────────────────────────────
#  PARSERS
# ─────────────────────────────────────────────

def parse_tcpdump_lines(lines):
    """
    Parse tcpdump -nn -q output into structured records.
    Typical line:
    12:34:56.789012 IP 192.168.1.5.54321 > 8.8.8.8.53: UDP, length 32
    """
    records = []
    ip_pattern = re.compile(
        r"IP(?:6)?\s+([\w\.\:]+?)\.?(\d+)?\s+>\s+([\w\.\:]+?)\.?(\d+)?:"
    )
    for line in lines:
        m = ip_pattern.search(line)
        if m:
            src_ip  = m.group(1)
            src_port = int(m.group(2)) if m.group(2) else None
            dst_ip  = m.group(3)
            dst_port = int(m.group(4)) if m.group(4) else None
            proto = "TCP" if "tcp" in line.lower() or "Flags" in line else \
                    "UDP" if "udp" in line.lower() or "UDP" in line else "OTHER"
            records.append({
                "src_ip": src_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "proto": proto,
                "raw": line
            })
    return records

def parse_tshark_lines(lines):
    """Parse tshark field-separated output."""
    records = []
    for line in lines:
        parts = line.split("|")
        if len(parts) < 7:
            continue
        try:
            src_ip   = parts[1].strip() or None
            dst_ip   = parts[2].strip() or None
            src_port = int(parts[3].strip()) if parts[3].strip() else (
                       int(parts[5].strip()) if parts[5].strip() else None)
            dst_port = int(parts[4].strip()) if parts[4].strip() else (
                       int(parts[6].strip()) if parts[6].strip() else None)
            proto    = parts[7].strip() if len(parts) > 7 else "UNKNOWN"
            if src_ip and dst_ip:
                records.append({
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "proto": proto,
                    "raw": line
                })
        except (ValueError, IndexError):
            continue
    return records

# ─────────────────────────────────────────────
#  ANALYSIS ENGINE
# ─────────────────────────────────────────────

def analyze(records, duration):
    findings = []
    warnings = []

    if not records:
        warnings.append("No packets were captured. Check interface or permissions.")
        return findings, warnings, {}

    total = len(records)

    # ── Traffic volume per IP
    src_counter  = Counter(r["src_ip"] for r in records if r["src_ip"])
    dst_counter  = Counter(r["dst_ip"] for r in records if r["dst_ip"])
    all_ips      = set(src_counter.keys()) | set(dst_counter.keys())

    # ── Connection pairs (src_ip -> dst_ip)
    pair_counter = Counter((r["src_ip"], r["dst_ip"]) for r in records if r["src_ip"] and r["dst_ip"])

    # ── Ports seen
    dst_ports    = [r["dst_port"] for r in records if r["dst_port"]]
    port_counter = Counter(dst_ports)

    # ── Protocols
    proto_counter = Counter(r["proto"] for r in records)

    # ── Stats block
    stats = {
        "total_packets": total,
        "unique_src_ips": len(src_counter),
        "unique_dst_ips": len(dst_counter),
        "top_talkers": src_counter.most_common(5),
        "top_destinations": dst_counter.most_common(5),
        "protocols": dict(proto_counter),
        "packets_per_second": round(total / duration, 2),
    }

    # ─── ANOMALY CHECKS ───

    # 1. High traffic spikes (one IP sending > 30% of all traffic)
    threshold = total * 0.30
    for ip, count in src_counter.items():
        if count >= threshold and count > 10:
            pct = round((count / total) * 100, 1)
            findings.append({
                "severity": "HIGH",
                "type": "Traffic Spike",
                "detail": f"{ip} generated {count} packets ({pct}% of all traffic) — possible flood, scan, or exfil",
                "ip": ip
            })

    # 2. External / unknown IPs
    external_ips = [ip for ip in all_ips if not is_private(ip) and ip != ""]
    if external_ips:
        findings.append({
            "severity": "INFO",
            "type": "External IPs Detected",
            "detail": f"{len(external_ips)} external IP(s) observed in traffic",
            "ips": external_ips[:20]  # cap display
        })

    # 3. Suspicious destination ports
    for port, count in port_counter.items():
        if port and port in SUSPICIOUS_PORTS:
            findings.append({
                "severity": "HIGH",
                "type": "Suspicious Port",
                "detail": f"Port {port} ({SUSPICIOUS_PORTS[port]}) — {count} packet(s)",
                "port": port
            })

    # 4. Repeated connection attempts (same pair > 50 times in scan window)
    for (src, dst), count in pair_counter.items():
        if count > 50:
            findings.append({
                "severity": "MEDIUM",
                "type": "Repeated Connection",
                "detail": f"{src} → {dst}: {count} connections — possible brute force or keep-alive abuse",
                "src": src,
                "dst": dst
            })

    # 5. Broadcast / multicast heavy traffic
    bcast_count = sum(1 for r in records if r.get("dst_ip", "") in
                      ["255.255.255.255", "0.0.0.0"] or
                      (r.get("dst_ip", "") or "").startswith("224.") or
                      (r.get("dst_ip", "") or "").startswith("239."))
    if bcast_count > 50:
        findings.append({
            "severity": "MEDIUM",
            "type": "High Broadcast/Multicast Traffic",
            "detail": f"{bcast_count} broadcast/multicast packets — could indicate discovery sweep or misconfigured device",
        })

    # 6. Non-standard protocols in high volume
    for proto, count in proto_counter.items():
        if proto not in ("TCP", "UDP", "DNS", "HTTP", "HTTPS", "TLS", "ARP", "ICMP", "OTHER", "UNKNOWN"):
            if count > 20:
                findings.append({
                    "severity": "MEDIUM",
                    "type": "Unusual Protocol",
                    "detail": f"Protocol '{proto}' seen {count} times — verify if expected",
                })

    # 7. DNS volume check (possible DNS tunneling or exfil)
    dns_count = sum(1 for r in records if r.get("dst_port") == 53 or r.get("src_port") == 53)
    if dns_count > (total * 0.25) and dns_count > 20:
        findings.append({
            "severity": "MEDIUM",
            "type": "High DNS Volume",
            "detail": f"{dns_count} DNS packets ({round(dns_count/total*100,1)}% of traffic) — possible DNS tunneling or exfiltration",
        })

    # 8. No findings
    if not findings:
        findings.append({
            "severity": "CLEAN",
            "type": "No Anomalies Detected",
            "detail": "Traffic appears normal for the scan window.",
        })

    return findings, warnings, stats

# ─────────────────────────────────────────────
#  REPORT OUTPUT
# ─────────────────────────────────────────────

SEV_COLOR = {
    "HIGH":   R,
    "MEDIUM": Y,
    "INFO":   C,
    "CLEAN":  G,
}

def print_report(findings, warnings, stats, interface, duration, backend):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{C}{'═'*60}{RST}")
    print(f"{W}  NOISE MONITOR REPORT{RST}")
    print(f"{DIM}  {ts} | Interface: {interface} | Backend: {backend} | Duration: {duration}s{RST}")
    print(f"{C}{'═'*60}{RST}\n")

    # Stats block
    print(f"{W}── CAPTURE STATS {'─'*42}{RST}")
    print(f"  Total Packets   : {W}{stats.get('total_packets','N/A')}{RST}")
    print(f"  Packets/sec     : {W}{stats.get('packets_per_second','N/A')}{RST}")
    print(f"  Unique Src IPs  : {W}{stats.get('unique_src_ips','N/A')}{RST}")
    print(f"  Unique Dst IPs  : {W}{stats.get('unique_dst_ips','N/A')}{RST}")
    print(f"  Protocols       : {W}{', '.join(f'{k}:{v}' for k,v in stats.get('protocols',{}).items())}{RST}")

    if stats.get("top_talkers"):
        print(f"\n  {DIM}Top Talkers (source IPs):{RST}")
        for ip, cnt in stats["top_talkers"]:
            flag = f"{R} ◄ HIGH VOLUME{RST}" if cnt > stats["total_packets"] * 0.3 else ""
            print(f"    {W}{ip:<20}{RST} {cnt} pkts{flag}")

    if stats.get("top_destinations"):
        print(f"\n  {DIM}Top Destinations:{RST}")
        for ip, cnt in stats["top_destinations"]:
            ext = f"{Y} [EXTERNAL]{RST}" if not is_private(ip) else ""
            print(f"    {W}{ip:<20}{RST} {cnt} pkts{ext}")

    # Warnings
    if warnings:
        print(f"\n{Y}── WARNINGS {'─'*48}{RST}")
        for w in warnings:
            print(f"  {Y}⚠{RST}  {w}")

    # Findings
    print(f"\n{W}── ANOMALY FINDINGS {'─'*40}{RST}\n")
    for i, f in enumerate(findings, 1):
        sev   = f["severity"]
        color = SEV_COLOR.get(sev, W)
        print(f"  [{color}{sev:6}{RST}] #{i} — {W}{f['type']}{RST}")
        print(f"           {f['detail']}")
        if "ips" in f:
            for ip in f["ips"]:
                print(f"           {DIM}→ {ip}{RST}")
        print()

    print(f"{C}{'═'*60}{RST}\n")

def save_report(findings, warnings, stats, interface, duration, backend):
    ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
    fname = os.path.expanduser(f"~/reports/noise_monitor_{ts}.txt")
    os.makedirs(os.path.expanduser("~/reports"), exist_ok=True)

    with open(fname, "w") as fh:
        fh.write("TRINTECH DIGITAL DEFENSE — NOISE MONITOR REPORT\n")
        fh.write(f"Timestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        fh.write(f"Interface : {interface}\n")
        fh.write(f"Backend   : {backend}\n")
        fh.write(f"Duration  : {duration}s\n\n")

        fh.write("=== CAPTURE STATS ===\n")
        for k, v in stats.items():
            fh.write(f"{k}: {v}\n")

        if warnings:
            fh.write("\n=== WARNINGS ===\n")
            for w in warnings:
                fh.write(f"- {w}\n")

        fh.write("\n=== ANOMALY FINDINGS ===\n")
        for i, f in enumerate(findings, 1):
            fh.write(f"\n[{f['severity']}] #{i} — {f['type']}\n")
            fh.write(f"  {f['detail']}\n")
            if "ips" in f:
                for ip in f["ips"]:
                    fh.write(f"  -> {ip}\n")

    print(f"{G}[+]{RST} Report saved: {W}{fname}{RST}\n")
    return fname

# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    print(BANNER)

    # ── Step 1: Interface
    interface = prompt_interface()

    # ── Step 2: Duration
    duration = prompt_duration()

    # ── Step 3: Determine backend
    has_tcpdump = check_tool("tcpdump")
    has_tshark  = check_tool("tshark")

    if not has_tcpdump and not has_tshark:
        print(f"\n{R}[!]{RST} Neither tcpdump nor tshark is available.")
        print(f"    Install with: {W}sudo apt install tcpdump{RST} or {W}sudo apt install tshark{RST}")
        sys.exit(1)

    print(f"\n{C}[*]{RST} Available backends: "
          f"{'tcpdump ' + G + '✓' + RST if has_tcpdump else 'tcpdump ' + R + '✗' + RST}  "
          f"{'tshark ' + G + '✓' + RST if has_tshark else 'tshark ' + R + '✗' + RST}")

    # ── Step 4: Capture
    lines   = None
    backend = None
    error   = None

    if has_tcpdump:
        lines, error = capture_tcpdump_live(interface, duration)
        if lines is not None and len(lines) > 0:
            backend = "tcpdump"
        else:
            lines = None
            print(f"\n{Y}[!]{RST} tcpdump returned no data. Error: {error}")
            if has_tshark:
                if prompt_tool_fallback("tcpdump", "tshark"):
                    lines, error = capture_tshark(interface, duration)
                    if lines is not None:
                        backend = "tshark"
                    else:
                        print(f"{R}[!]{RST} tshark also failed: {error}")
                        sys.exit(1)
                else:
                    print(f"{Y}[!]{RST} Aborted by user.")
                    sys.exit(0)
            else:
                print(f"{R}[!]{RST} No fallback available. Exiting.")
                sys.exit(1)
    elif has_tshark:
        print(f"{Y}[!]{RST} tcpdump not available. Using tshark directly.")
        lines, error = capture_tshark(interface, duration)
        if lines is not None:
            backend = "tshark"
        else:
            print(f"{R}[!]{RST} tshark failed: {error}")
            sys.exit(1)

    # ── Step 5: Parse
    print(f"{C}[*]{RST} Parsing {len(lines)} captured lines...")
    if backend == "tcpdump":
        records = parse_tcpdump_lines(lines)
    else:
        records = parse_tshark_lines(lines)

    print(f"{G}[+]{RST} Parsed {len(records)} packet records.")

    # ── Step 6: Analyze
    print(f"{C}[*]{RST} Running anomaly analysis...")
    findings, warnings, stats = analyze(records, duration)

    # ── Step 7: Report
    print_report(findings, warnings, stats, interface, duration, backend)
    save_report(findings, warnings, stats, interface, duration, backend)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n\n{Y}[!]{RST} Scan interrupted by user.")
        sys.exit(0)

