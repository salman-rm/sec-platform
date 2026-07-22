/**
 * GET /api/agent/download?uid=...&agentId=...&token=...
 *
 * Serves a pre-configured sec_agent.py with the user's credentials
 * embedded in the script — no manual setup needed.
 *
 * The user clicks "Download Agent" in the UI and gets a ready-to-run
 * script with all telemetry collection modules (v2.0).
 */

export default function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { uid, agentId, token } = req.query;

  if (!uid || !agentId || !token) {
    return res.status(400).json({ error: 'Missing uid, agentId, or token' });
  }

  const apiUrl = process.env.NEXT_PUBLIC_APP_URL || 'http://localhost:3000';

  // Template literal substitutes ${uid}, ${agentId}, ${token}, ${apiUrl} at eval time
  const script = `#!/usr/bin/env python3
"""
SEC Network Agent v2.0
======================
Internal network scanner for the SEC cybersecurity platform.
Scans your local network using Nmap and sends findings via HTTPS.

Requirements:
  Python 3.8+  |  pip install requests psutil  |  nmap (system install)

Optional (deeper CVE detection):
  nuclei — https://github.com/projectdiscovery/nuclei#installation

Usage:
  python sec_agent.py           # Run continuously (every INTERVAL seconds)
  python sec_agent.py --once    # Run once and exit
  python sec_agent.py --help    # Show help

Nmap install:
  Windows: https://nmap.org/download.html
  Mac:     brew install nmap
  Linux:   sudo apt install nmap  |  sudo yum install nmap
"""

import subprocess
import json
import sys
import os
import time
import argparse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import platform
import socket
import uuid

try:
    import requests
except ImportError:
    print("[ERROR] 'requests' library not found.")
    print("        Fix: pip install requests")
    sys.exit(1)

# ── Pre-configured credentials (DO NOT SHARE THIS FILE) ──────────────────────

CONFIG = {
    "uid":      "${uid}",
    "agentId":  "${agentId}",
    "token":    "${token}",
    "api_url":  "${apiUrl}",
    "subnet":   "192.168.1.0/24",   # Change to your local subnet
    "interval": 3600,               # Seconds between scans (default: 1 hour)
}

# ── Port risk classification (mirrors SEC platform logic) ────────────────────

HIGH_RISK_PORTS = {
    23,    # Telnet
    3389,  # RDP
    5900,  # VNC
    4444,  # Metasploit
    1433,  # MSSQL
    1521,  # Oracle DB
    27017, # MongoDB (unauthenticated)
    6379,  # Redis (unauthenticated)
    445,   # SMB
    135,   # RPC
    139,   # NetBIOS
    2375,  # Docker (no TLS)
    2376,  # Docker TLS
    9200,  # Elasticsearch
    9300,  # Elasticsearch cluster
    11211, # Memcached
    7001,  # WebLogic
}

MED_RISK_PORTS = {
    21,    # FTP
    22,    # SSH
    25,    # SMTP
    53,    # DNS
    8080,  # HTTP Alt
    8443,  # HTTPS Alt
    8888,  # HTTP Alt
    110,   # POP3
    143,   # IMAP
    3306,  # MySQL
    5432,  # PostgreSQL
    10000, # Webmin
}

PORT_TO_VULN_TYPE = {
    21:    "port_21_ftp",
    23:    "port_23_telnet",
    80:    "port_80_http_only",
    8080:  "port_8080_http_alt",
    8888:  "port_8080_http_alt",
    445:   "port_445_smb",
    135:   "port_445_smb",
    139:   "port_445_smb",
    3389:  "port_3389_rdp",
    5900:  "port_5900_vnc",
    6379:  "port_6379_redis",
    9200:  "port_9200_elasticsearch",
    9300:  "port_9200_elasticsearch",
    27017: "port_27017_mongodb",
}

def port_risk(port):
    if port in HIGH_RISK_PORTS: return "high"
    if port in MED_RISK_PORTS:  return "medium"
    return "low"

def port_to_vuln_type(port):
    return PORT_TO_VULN_TYPE.get(port)

# ── Nmap scanning ─────────────────────────────────────────────────────────────

def run_nmap(subnet):
    """Run nmap -sV and return XML output as a string."""
    cmd = ["nmap", "-sV", "--open", "-T4", "-oX", "-", subnet]
    print(f"[*] nmap {subnet} ...")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if result.returncode != 0 and not result.stdout.strip():
            print(f"[WARN] nmap stderr: {result.stderr[:300]}")
        return result.stdout
    except FileNotFoundError:
        print("[ERROR] nmap not found.")
        print("        Install: https://nmap.org/download.html")
        return None
    except subprocess.TimeoutExpired:
        print("[WARN] nmap timed out after 5 minutes — partial results may be returned")
        return None

def parse_nmap_xml(xml_str):
    """Parse nmap XML output into a list of finding dicts."""
    if not xml_str or not xml_str.strip():
        return []
    findings = []
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as e:
        print(f"[ERROR] Cannot parse nmap XML: {e}")
        return []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
                break
        if not ip:
            continue

        hostname = ip
        hn = host.find(".//hostname")
        if hn is not None:
            hostname = hn.get("name", ip)

        ports_el = host.find("ports")
        if not ports_el:
            continue

        for port_el in ports_el.findall("port"):
            portid = int(port_el.get("portid", 0))
            if portid == 0:
                continue

            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            svc     = port_el.find("service")
            svc_name = svc.get("name",    "unknown") if svc is not None else "unknown"
            product  = svc.get("product", "")         if svc is not None else ""
            version  = svc.get("version", "")         if svc is not None else ""

            findings.append({
                "assetIp":          ip,
                "assetHostname":    hostname,
                "port":             portid,
                "protocol":         port_el.get("protocol", "tcp"),
                "service":          svc_name,
                "product":          product,
                "version":          version,
                "severity":         port_risk(portid),
                "vulnerabilityType": port_to_vuln_type(portid),
                "cveIfKnown":       None,
                "source":           "nmap",
            })
    return findings

# ── Nuclei (optional) ─────────────────────────────────────────────────────────

def run_nuclei(hosts):
    """Run nuclei if available. Returns extra findings."""
    if not hosts:
        return []
    try:
        subprocess.run(["nuclei", "-version"], capture_output=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []   # nuclei not installed, skip silently

    tmp_hosts = Path("/tmp/sec_agent_hosts.txt")
    tmp_out   = Path("/tmp/sec_agent_nuclei.json")
    tmp_hosts.write_text("\\n".join(f"http://{h}" for h in hosts))

    cmd = ["nuclei", "-l", str(tmp_hosts), "-j", "-o", str(tmp_out),
           "-severity", "critical,high,medium", "-silent"]
    print(f"[*] nuclei on {len(hosts)} host(s) ...")
    try:
        subprocess.run(cmd, timeout=300, capture_output=True)
    except subprocess.TimeoutExpired:
        print("[WARN] nuclei timed out")
        return []

    findings = []
    if not tmp_out.exists():
        return []
    for line in tmp_out.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r    = json.loads(line)
            raw  = r.get("host", "")
            ip   = raw.replace("http://", "").replace("https://", "").split(":")[0]
            port = int(r.get("port", 80))
            sev  = r.get("info", {}).get("severity", "medium")
            cves = r.get("info", {}).get("classification", {}).get("cve-id", [])
            findings.append({
                "assetIp":          ip,
                "assetHostname":    ip,
                "port":             port,
                "protocol":         "tcp",
                "service":          r.get("type", "http"),
                "product":          r.get("info", {}).get("name", ""),
                "version":          "",
                "severity":         "high" if sev == "critical" else sev,
                "vulnerabilityType": r.get("template-id", "cve_high") if sev in ("critical","high") else "cve_high",
                "cveIfKnown":       cves[0] if cves else None,
                "source":           "nuclei",
                "description":      r.get("info", {}).get("description", ""),
            })
        except (json.JSONDecodeError, ValueError, KeyError, IndexError):
            pass
    return findings

# ── Send findings ─────────────────────────────────────────────────────────────

def send_findings(findings):
    url = f"{CONFIG['api_url']}/api/agent/ingest"
    payload = {
        "uid":       CONFIG["uid"],
        "agentId":   CONFIG["agentId"],
        "token":     CONFIG["token"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "findings":  findings,
    }
    print(f"[*] Sending {len(findings)} finding(s) to SEC platform ...")
    try:
        resp = requests.post(url, json=payload, timeout=30)
        if resp.status_code == 200:
            data = resp.json()
            new  = data.get("newFindings", 0)
            sev  = data.get("severity", "none")
            print(f"[OK] Accepted — {new} new finding(s) | severity: {sev}")
        elif resp.status_code == 401:
            print("[ERROR] Authentication failed — check your token in the SEC Agent tab")
        else:
            print(f"[ERROR] Server returned HTTP {resp.status_code}: {resp.text[:200]}")
    except requests.ConnectionError:
        print(f"[ERROR] Cannot reach {url} — check internet/VPN connection")
    except requests.Timeout:
        print("[ERROR] Request timed out after 30s")
    except Exception as e:
        print(f"[ERROR] Unexpected error: {e}")

# ── Suspicious process names (lower-case substrings) ──────────────────────────

SUSPICIOUS_PROCESSES = {
    'mimikatz', 'meterpreter', 'nc.exe', 'ncat', 'netcat',
    'powershell_empire', 'beacon', 'msfconsole',
    'psexec', 'wce', 'fgdump', 'pwdump', 'gsecdump', 'procdump',
}

# ── Sensitive files for FIM ───────────────────────────────────────────────────

SENSITIVE_FILES_WIN = [
    r'C:\\Windows\\System32\\cmd.exe',
    r'C:\\Windows\\System32\\net.exe',
    r'C:\\Windows\\System32\\services.exe',
    r'C:\\Windows\\System32\\svchost.exe',
    r'C:\\Windows\\System32\\drivers\\etc\\hosts',
]

SENSITIVE_FILES_LINUX = [
    '/etc/passwd',
    '/etc/shadow',
    '/etc/hosts',
    '/etc/crontab',
    '/etc/sudoers',
    '/bin/bash',
    '/usr/bin/sudo',
]

BASELINE_FILE = Path(__file__).parent / 'sec_agent_baseline.json'

# ── Generic telemetry sender ──────────────────────────────────────────────────

def send_telemetry(endpoint, data):
    """POST telemetry data to a new agent endpoint."""
    url = f"{CONFIG['api_url']}/api/agent/{endpoint}"
    payload = {
        'uid':       CONFIG['uid'],
        'agentId':   CONFIG['agentId'],
        'token':     CONFIG['token'],
        'timestamp': datetime.now(timezone.utc).isoformat(),
        **data,
    }
    try:
        resp = requests.post(url, json=payload, timeout=30)
        if resp.status_code == 200:
            print(f"[OK] /{endpoint} sent")
        else:
            print(f"[WARN] /{endpoint} → HTTP {resp.status_code}")
    except requests.ConnectionError:
        print(f"[WARN] /{endpoint} — cannot reach server")
    except requests.Timeout:
        print(f"[WARN] /{endpoint} — timed out")
    except Exception as e:
        print(f"[WARN] /{endpoint} — {e}")

# ── SHA256 helper ─────────────────────────────────────────────────────────────

def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

# ── Collection modules ────────────────────────────────────────────────────────

def collect_assets():
    """Collect host asset info using psutil + platform."""
    try:
        import psutil
    except ImportError:
        print("[WARN] psutil not installed — skipping assets (pip install psutil)")
        return None

    try:
        ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        ip = '127.0.0.1'

    mac_int = uuid.getnode()
    mac = ':'.join(hex(mac_int)[2:].upper().zfill(12)[i:i+2] for i in range(0, 12, 2))

    info = {
        'hostname':     socket.gethostname(),
        'os':           platform.system(),
        'os_version':   platform.version(),
        'os_release':   platform.release(),
        'architecture': platform.machine(),
        'ip':           ip,
        'mac':          mac,
        'ram_gb':       round(psutil.virtual_memory().total / 1e9, 1),
        'cpu':          platform.processor(),
        'cpu_cores':    psutil.cpu_count(logical=True),
        'software':     [],
    }

    try:
        disk_path = 'C:\\\\' if platform.system() == 'Windows' else '/'
        du = psutil.disk_usage(disk_path)
        info['disk_gb']      = round(du.total / 1e9, 1)
        info['disk_used_gb'] = round(du.used  / 1e9, 1)
    except Exception:
        pass

    try:
        if platform.system() == 'Windows':
            r = subprocess.run(
                ['powershell', '-Command',
                 'Get-ItemProperty HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\* '
                 '| Select-Object DisplayName,DisplayVersion | ConvertTo-Json -Compress'],
                capture_output=True, text=True, timeout=30
            )
            if r.returncode == 0 and r.stdout.strip():
                items = json.loads(r.stdout)
                if isinstance(items, dict):
                    items = [items]
                info['software'] = [
                    {'name': i.get('DisplayName', ''), 'version': i.get('DisplayVersion', '')}
                    for i in (items or []) if i.get('DisplayName')
                ][:50]
        else:
            r = subprocess.run(['dpkg', '-l'], capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                pkgs = []
                for line in r.stdout.splitlines():
                    if line.startswith('ii '):
                        parts = line.split()
                        if len(parts) >= 3:
                            pkgs.append({'name': parts[1], 'version': parts[2]})
                info['software'] = pkgs[:50]
    except Exception as e:
        info['software_error'] = str(e)

    return info


def collect_processes():
    """Collect running processes and flag suspicious ones."""
    try:
        import psutil
    except ImportError:
        print("[WARN] psutil not installed — skipping processes")
        return None

    procs = []
    for p in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_info', 'status']):
        try:
            info    = p.info
            name    = (info.get('name') or '').lower()
            is_susp = any(s in name for s in SUSPICIOUS_PROCESSES)
            mem_rss = (info.get('memory_info') or type('x', (), {'rss': 0})()).rss
            procs.append({
                'pid':       info.get('pid'),
                'name':      info.get('name', ''),
                'user':      info.get('username', ''),
                'cpu':       round(info.get('cpu_percent') or 0, 1),
                'mem_mb':    round(mem_rss / 1e6, 1),
                'status':    info.get('status', 'running'),
                'suspicious': is_susp,
            })
        except Exception:
            pass

    suspicious = [p for p in procs if p['suspicious']]
    if suspicious:
        print(f"[!] Suspicious process(es): {[p['name'] for p in suspicious]}")

    return {
        'processes':        sorted(procs, key=lambda x: x.get('cpu', 0), reverse=True)[:100],
        'total':            len(procs),
        'suspicious_count': len(suspicious),
    }


def collect_logins():
    """Collect last 50 login events from Windows Event Log or Linux auth.log."""
    logs = []

    if platform.system() == 'Windows':
        try:
            ps_cmd = (
                "Get-WinEvent -LogName Security "
                "-FilterXPath '*[System[(EventID=4624 or EventID=4625)]]' "
                "-MaxEvents 50 -ErrorAction SilentlyContinue "
                "| Select-Object TimeCreated,Id,Message | ConvertTo-Json -Compress"
            )
            r = subprocess.run(['powershell', '-Command', ps_cmd],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0 and r.stdout.strip():
                events = json.loads(r.stdout)
                if isinstance(events, dict):
                    events = [events]
                for ev in (events or []):
                    logs.append({
                        'time':     str(ev.get('TimeCreated', '')),
                        'event_id': ev.get('Id'),
                        'type':     'success' if ev.get('Id') == 4624 else 'failure',
                        'message':  str(ev.get('Message', ''))[:300],
                    })
        except Exception as e:
            logs.append({'error': str(e), 'type': 'error'})
    else:
        for log_path in ['/var/log/auth.log', '/var/log/secure']:
            if not Path(log_path).exists():
                continue
            try:
                r = subprocess.run(['tail', '-n', '500', log_path],
                                   capture_output=True, text=True, timeout=10)
                if r.returncode == 0:
                    for line in r.stdout.splitlines():
                        if any(kw in line for kw in ('Accepted', 'Failed', 'session opened', 'Invalid user')):
                            logs.append({
                                'time':    line[:15],
                                'message': line[:300],
                                'type':    'success' if ('Accepted' in line or 'opened' in line) else 'failure',
                            })
                            if len(logs) >= 50:
                                break
                break
            except Exception as e:
                logs.append({'error': str(e), 'type': 'error'})

    return {'logins': logs[:50], 'count': len(logs)}


def collect_integrity():
    """Hash sensitive files and compare with stored baseline."""
    files    = SENSITIVE_FILES_WIN if platform.system() == 'Windows' else SENSITIVE_FILES_LINUX
    baseline = {}
    if BASELINE_FILE.exists():
        try:
            baseline = json.loads(BASELINE_FILE.read_text(encoding='utf-8'))
        except Exception:
            pass

    results  = []
    new_base = {}
    changes  = 0

    for path in files:
        h = sha256_file(path)
        if h is None:
            results.append({'path': path, 'hash': None, 'status': 'missing', 'prev_hash': None})
            continue
        new_base[path] = h
        if path not in baseline:
            status = 'new'
        elif baseline[path] != h:
            status = 'changed'
            changes += 1
            print(f"[!] File changed: {path}")
        else:
            status = 'ok'
        results.append({'path': path, 'hash': h, 'status': status, 'prev_hash': baseline.get(path)})

    try:
        BASELINE_FILE.write_text(json.dumps(new_base, indent=2), encoding='utf-8')
    except Exception:
        pass

    return {'integrity': results, 'changes_count': changes, 'files_checked': len(results)}


def collect_patches():
    """Collect installed patches (Windows) or pending upgrades (Linux)."""
    patches       = []
    pending_count = 0

    if platform.system() == 'Windows':
        try:
            r = subprocess.run(
                ['powershell', '-Command',
                 'Get-HotFix | Select-Object HotFixID,Description,InstalledOn | ConvertTo-Json -Compress'],
                capture_output=True, text=True, timeout=30
            )
            if r.returncode == 0 and r.stdout.strip():
                items = json.loads(r.stdout)
                if isinstance(items, dict):
                    items = [items]
                for item in (items or [])[:50]:
                    patches.append({
                        'id':           item.get('HotFixID', ''),
                        'description':  item.get('Description', ''),
                        'installed_on': str(item.get('InstalledOn', '')),
                        'status':       'installed',
                    })
        except Exception as e:
            patches.append({'error': str(e), 'status': 'error'})
    else:
        try:
            r = subprocess.run(['apt', 'list', '--upgradable'],
                               capture_output=True, text=True, timeout=30)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    if '/' in line and '[upgradable' in line:
                        patches.append({
                            'id':          line.split('/')[0],
                            'description': 'Pending upgrade',
                            'status':      'pending',
                            'raw':         line[:200],
                        })
                        pending_count += 1
        except Exception as e:
            patches.append({'error': str(e), 'status': 'error'})

    return {'patches': patches[:50], 'total': len(patches), 'pending_count': pending_count}


# ── Main ──────────────────────────────────────────────────────────────────────

def scan_once():
    subnet = CONFIG["subnet"]
    print(f"\\n{'='*55}")
    print(f"  SEC Agent  |  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Scanning:  {subnet}")
    print(f"{'='*55}")

    # ── Nmap + Nuclei ──────────────────────────────────────────────────────────
    xml = run_nmap(subnet)
    findings = parse_nmap_xml(xml) if xml else []
    print(f"[*] nmap found {len(findings)} open port(s)")

    unique_hosts = list({f["assetIp"] for f in findings})
    nuclei_extra = run_nuclei(unique_hosts)
    if nuclei_extra:
        print(f"[*] nuclei found {len(nuclei_extra)} additional finding(s)")
        findings.extend(nuclei_extra)

    # Deduplicate by (ip, port, source)
    seen, deduped = set(), []
    for f in findings:
        key = (f["assetIp"], f["port"], f["source"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    send_findings(deduped)

    # ── Telemetry collection ───────────────────────────────────────────────────
    try:
        host_ip = socket.gethostbyname(socket.gethostname())
    except Exception:
        host_ip = '127.0.0.1'

    print(f"[*] Collecting assets ...")
    assets = collect_assets()
    if assets:
        host_ip = assets.get('ip', host_ip)
        send_telemetry('assets', {'hostIp': host_ip, 'assets': assets})

    print(f"[*] Collecting processes ...")
    processes = collect_processes()
    if processes:
        send_telemetry('processes', {'hostIp': host_ip, 'processes': processes})

    print(f"[*] Collecting login events ...")
    logins = collect_logins()
    if logins:
        send_telemetry('logins', {'hostIp': host_ip, 'logins': logins})

    print(f"[*] Checking file integrity ...")
    integrity = collect_integrity()
    if integrity:
        send_telemetry('integrity', {'hostIp': host_ip, 'integrity': integrity})

    print(f"[*] Collecting patch status ...")
    patches = collect_patches()
    if patches:
        send_telemetry('patches', {'hostIp': host_ip, 'patches': patches})


def main():
    parser = argparse.ArgumentParser(description="SEC Internal Network Agent")
    parser.add_argument("--once", action="store_true", help="Run one scan and exit")
    parser.add_argument("--subnet", help="Override subnet (e.g. 10.0.0.0/24)")
    args = parser.parse_args()

    if args.subnet:
        CONFIG["subnet"] = args.subnet

    interval = CONFIG.get("interval", 3600)

    if args.once:
        scan_once()
        return

    print(f"[OK] SEC Agent started")
    print(f"[OK] Subnet:   {CONFIG['subnet']}")
    print(f"[OK] Interval: {interval}s ({interval//3600}h {(interval%3600)//60}m)")
    print(f"[OK] Platform: {CONFIG['api_url']}")
    print(f"[OK] Press Ctrl+C to stop.\\n")

    while True:
        try:
            scan_once()
            print(f"\\n[*] Next scan in {interval}s — Ctrl+C to stop")
            time.sleep(interval)
        except KeyboardInterrupt:
            print("\\n[OK] Agent stopped.")
            break


if __name__ == "__main__":
    main()
`;

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="sec_agent.py"');
  return res.status(200).send(script);
}
